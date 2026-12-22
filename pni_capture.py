#!/usr/bin/env python3
"""Passive, ingress-only frame parsing and discovery-state aggregation."""
from __future__ import annotations

import copy
import json
import ipaddress
import os
import re
import select
import signal
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from typing import Any
from pathlib import Path

VLAN_ETHERTYPES = {0x8100, 0x88A8, 0x9100}
LLDP_ETHERTYPE = 0x88CC
ARP_ETHERTYPE = 0x0806
IPV4_ETHERTYPE = 0x0800
IPV6_ETHERTYPE = 0x86DD
MAX_TEXT = 255
MAX_EVIDENCE = 64
SYS_CLASS_NET = Path("/sys/class/net")
PERMANENT_MAC_RE = re.compile(r"Permanent address:\s*([0-9a-fA-F:]{17})")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _mac_text(value: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in value)


def _valid_source_mac(value: bytes) -> bool:
    return len(value) == 6 and value != b"\x00" * 6 and value != b"\xff" * 6 and not (value[0] & 1)


def _text(value: bytes) -> str | None:
    result = "".join(ch for ch in value.decode("utf-8", "replace") if ch.isprintable()).strip()
    return result[:MAX_TEXT] or None


def _valid_ip(raw: bytes) -> str | None:
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return None
    if address.is_unspecified or address.is_multicast or address.is_loopback:
        return None
    return str(address)


def _parse_ethernet(frame: bytes) -> tuple[bytes, bytes, int, bytes, list[int]] | None:
    if len(frame) < 14:
        return None
    destination = frame[0:6]
    source = frame[6:12]
    ethertype = struct.unpack_from(">H", frame, 12)[0]
    offset = 14
    vlans: list[int] = []
    while ethertype in VLAN_ETHERTYPES:
        if len(frame) < offset + 4:
            return None
        tci, ethertype = struct.unpack_from(">HH", frame, offset)
        vlans.append(tci & 0x0FFF)
        offset += 4
    return destination, source, ethertype, frame[offset:], vlans


def _parse_lldp(payload: bytes, observed_at: str) -> dict[str, Any] | None:
    fields: dict[str, Any] = {
        "name": None,
        "vendor": None,
        "model": None,
        "chassis_id": None,
        "port_id": None,
        "port_description": None,
        "management_ip": None,
        "vlan": None,
        "protocol": "LLDP",
        "confidence": "unknown",
        "evidence": [],
    }
    offset = 0
    saw_end = False
    while offset + 2 <= len(payload):
        header = struct.unpack_from(">H", payload, offset)[0]
        offset += 2
        kind, length = header >> 9, header & 0x01FF
        if offset + length > len(payload):
            return None
        value = payload[offset:offset + length]
        offset += length
        if kind == 0:
            saw_end = True
            break
        field = None
        parsed: Any = None
        if kind == 1 and len(value) >= 2:
            subtype, identifier = value[0], value[1:]
            parsed = _mac_text(identifier) if subtype == 4 and len(identifier) == 6 else _text(identifier)
            field = "chassis_id"
        elif kind == 2 and len(value) >= 2:
            subtype, identifier = value[0], value[1:]
            parsed = _mac_text(identifier) if subtype == 3 and len(identifier) == 6 else _text(identifier)
            field = "port_id"
        elif kind == 4:
            parsed, field = _text(value), "port_description"
        elif kind == 5:
            parsed, field = _text(value), "name"
        elif kind == 6:
            parsed, field = _text(value), "model"
        elif kind == 8 and len(value) >= 2:
            address_length = value[0]
            if address_length >= 2 and len(value) >= address_length + 1:
                address_subtype = value[1]
                address_raw = value[2:1 + address_length]
                expected = {1: 4, 2: 16}.get(address_subtype)
                if expected == len(address_raw):
                    parsed, field = _valid_ip(address_raw), "management_ip"
        elif kind == 127 and len(value) >= 6 and value[:4] == b"\x00\x80\xc2\x01":
            parsed, field = struct.unpack_from(">H", value, 4)[0], "vlan"
        if field and parsed is not None:
            fields[field] = parsed
            fields["evidence"].append({
                "source": "LLDP ingress",
                "protocol": "LLDP",
                "field": f"switch.{field}",
                "observed_at_utc": observed_at,
            })
    if not saw_end:
        return None
    fields["confidence"] = "observed" if fields["evidence"] else "unknown"
    return fields


def _parse_cdp(payload: bytes, observed_at: str) -> dict[str, Any] | None:
    # CDP is carried in LLC/SNAP with OUI 00:00:0c and PID 0x2000.
    if len(payload) < 12 or payload[:3] != b"\xaa\xaa\x03" or payload[3:6] != b"\x00\x00\x0c" or payload[6:8] != b"\x20\x00":
        return None
    cdp = payload[8:]
    if len(cdp) < 4:
        return None
    version, _ttl, _checksum = struct.unpack_from(">BBH", cdp, 0)
    if version not in (1, 2):
        return None
    offset = 4
    fields: dict[str, Any] = {
        "name": None,
        "vendor": None,
        "model": None,
        "chassis_id": None,
        "port_id": None,
        "port_description": None,
        "management_ip": None,
        "vlan": None,
        "protocol": "CDP",
        "confidence": "unknown",
        "evidence": [],
    }
    while offset + 4 <= len(cdp):
        kind, length = struct.unpack_from(">HH", cdp, offset)
        if length < 4 or offset + length > len(cdp):
            return None
        value = cdp[offset + 4:offset + length]
        offset += length
        field = None
        parsed: Any = None
        if kind == 0x0001:
            parsed, field = _text(value), "name"
        elif kind == 0x0003:
            parsed, field = _text(value), "port_id"
        elif kind == 0x0006:
            parsed, field = _text(value), "model"
        elif kind == 0x000A and len(value) >= 2:
            parsed, field = struct.unpack_from(">H", value)[0], "vlan"
        elif kind == 0x0002:
            parsed = _cdp_ipv4_address(value)
            field = "management_ip" if parsed else None
        if field and parsed is not None:
            fields[field] = parsed
            fields["evidence"].append({
                "source": "CDP ingress",
                "protocol": "CDP",
                "field": f"switch.{field}",
                "observed_at_utc": observed_at,
            })
    fields["confidence"] = "observed" if fields["evidence"] else "unknown"
    return fields


def _cdp_ipv4_address(value: bytes) -> str | None:
    # CDP address TLV: count, protocol type/length/value, address type/length/value.
    if len(value) < 1:
        return None
    count = struct.unpack_from(">I", value, 0)[0] if len(value) >= 4 else 0
    offset = 4
    if count < 1 or count > 32:
        return None
    for _ in range(count):
        if offset + 2 > len(value):
            return None
        protocol_type, protocol_length = value[offset], value[offset + 1]
        offset += 2
        if offset + protocol_length + 2 > len(value):
            return None
        protocol = value[offset:offset + protocol_length]
        offset += protocol_length
        address_length = struct.unpack_from(">H", value, offset)[0]
        offset += 2
        if offset + address_length > len(value):
            return None
        address = value[offset:offset + address_length]
        offset += address_length
        if protocol_type == 1 and protocol == b"\xcc" and address_length == 4:
            return _valid_ip(address)
    return None


def _parse_ipv4(payload: bytes) -> tuple[list[str], list[str]]:
    if len(payload) < 20 or payload[0] >> 4 != 4:
        return [], []
    ihl = (payload[0] & 0x0F) * 4
    total_length = struct.unpack_from(">H", payload, 2)[0]
    if ihl < 20 or total_length < ihl or len(payload) < ihl:
        return [], []
    source = _valid_ip(payload[12:16])
    ipv4 = [source] if source else []
    hostnames: list[str] = []
    if payload[9] == 17 and len(payload) >= ihl + 8:
        source_port, destination_port, udp_length = struct.unpack_from(">HHH", payload, ihl)
        udp_offset = ihl + 8
        if source_port == 68 and destination_port == 67 and udp_length >= 8 + 240 and len(payload) >= ihl + udp_length:
            host = _dhcp_hostname(payload[udp_offset + 240:ihl + udp_length])
            if host:
                hostnames.append(host)
    return ipv4, hostnames


def _dhcp_hostname(options: bytes) -> str | None:
    offset = 0
    while offset < len(options):
        kind = options[offset]
        offset += 1
        if kind == 255:
            break
        if kind == 0:
            continue
        if offset >= len(options):
            return None
        length = options[offset]
        offset += 1
        if offset + length > len(options):
            return None
        value = options[offset:offset + length]
        offset += length
        if kind == 12:
            return _text(value)
        if kind == 81 and len(value) > 3:
            hostname = _text(value[3:])
            if hostname:
                return hostname
    return None


def parse_frame(frame: bytes, ingress_role: str, observed_at: str | None = None) -> dict[str, Any] | None:
    """Return sanitized discovery metadata for one ingress Ethernet frame."""
    if ingress_role not in {"switch0", "edge0"}:
        return None
    parsed = _parse_ethernet(frame)
    if parsed is None:
        return None
    _destination, source, ethertype, payload, vlans = parsed
    if ingress_role == "switch0":
        if ethertype == LLDP_ETHERTYPE:
            switch = _parse_lldp(payload, observed_at or utc_now())
        elif ethertype <= 1500:
            switch = _parse_cdp(payload, observed_at or utc_now())
        else:
            switch = None
        if switch is None:
            return None
        switch["vlan_tags"] = vlans
        switch["source_mac"] = _mac_text(source)
        return {"kind": "switch", "switch": switch, "observed_at_utc": observed_at or utc_now()}

    if ethertype == LLDP_ETHERTYPE or (
        ethertype <= 1500 and payload[:8] == b"\xaa\xaa\x03\x00\x00\x0c\x20\x00"
    ):
        return None
    if not _valid_source_mac(source):
        return None
    ipv4: list[str] = []
    ipv6: list[str] = []
    hostnames: list[str] = []
    protocol = "Ethernet"
    if ethertype == ARP_ETHERTYPE:
        protocol = "ARP"
        if len(payload) >= 28:
            hardware_type, protocol_type, hardware_length, protocol_length = struct.unpack_from(">HHBB", payload)
            if hardware_type == 1 and protocol_type == IPV4_ETHERTYPE and hardware_length == 6 and protocol_length == 4:
                sender_mac = payload[8:14]
                address = _valid_ip(payload[14:18])
                if sender_mac == source and address:
                    ipv4.append(address)
    elif ethertype == IPV4_ETHERTYPE:
        protocol = "IPv4"
        ipv4, hostnames = _parse_ipv4(payload)
        if hostnames:
            protocol = "DHCP"
    elif ethertype == IPV6_ETHERTYPE:
        protocol = "IPv6"
        if len(payload) >= 40 and payload[0] >> 4 == 6:
            address = _valid_ip(payload[8:24])
            if address:
                ipv6.append(address)
    return {
        "kind": "endpoint",
        "mac": _mac_text(source),
        "ipv4": ipv4,
        "ipv6": ipv6,
        "hostnames": hostnames,
        "protocol": protocol,
        "vlan_tags": vlans,
        "observed_at_utc": observed_at or utc_now(),
    }


def _empty_state(session_id: str | None = None, now: str | None = None) -> dict[str, Any]:
    now = now or utc_now()
    return {
        "session_id": session_id or str(uuid.uuid4()),
        "started_at_utc": now,
        "last_updated_utc": None,
        "bridge_state": "down",
        "capture": {"ready": False, "interfaces": {"switch0": None, "edge0": None}, "last_packet_utc": None},
        "switch": {
            "name": None, "vendor": None, "model": None, "chassis_id": None,
            "port_id": None, "port_description": None, "management_ip": None,
            "vlan": None, "protocol": None, "confidence": "unknown", "evidence": [],
        },
        "links": {
            "switch_side": {"interface": "switch0", "carrier": "unknown", "speed_mbps": None,
                             "duplex": None, "rx_bytes": None, "tx_bytes": None, "rx_errors": None, "tx_errors": None},
            "edge_side": {"interface": "edge0", "carrier": "unknown", "speed_mbps": None,
                           "duplex": None, "rx_bytes": None, "tx_bytes": None, "rx_errors": None, "tx_errors": None},
        },
        "endpoints": [],
        "warnings": ["Capture is waiting for ingress observations."],
    }


class DiscoveryState:
    """Aggregate a bounded, sanitized live view; never retain frame bytes."""

    def __init__(
        self,
        session_id: str | None = None,
        now: str | None = None,
        *,
        local_macs: set[str] | None = None,
    ):
        self._state = _empty_state(session_id, now)
        self._endpoints: dict[str, dict[str, Any]] = {}
        hostname = socket.gethostname().strip().casefold()
        self._local_hostname = hostname.split(".", 1)[0]
        self._local_macs = {mac.strip().lower() for mac in (local_macs or set())}

    def reset(self, session_id: str | None = None, now: str | None = None) -> None:
        self._state = _empty_state(session_id, now)
        self._endpoints = {}

    def ingest(self, ingress_role: str, frame: bytes, observed_at: str | None = None) -> bool:
        timestamp = observed_at or utc_now()
        event = parse_frame(frame, ingress_role, timestamp)
        if event is None:
            return False
        if event["kind"] == "switch":
            incoming = event["switch"]
            name = str(incoming.get("name") or "").strip().casefold().split(".", 1)[0]
            source_mac = str(incoming.get("source_mac") or "").strip().lower()
            chassis_id = str(incoming.get("chassis_id") or "").strip().lower()
            if name == self._local_hostname or source_mac in self._local_macs or chassis_id in self._local_macs:
                return False
            self._state["last_updated_utc"] = timestamp
            current = self._state["switch"]
            for key in ("name", "vendor", "model", "chassis_id", "port_id", "port_description", "management_ip", "vlan", "protocol"):
                if incoming.get(key) is not None:
                    current[key] = incoming[key]
            current["confidence"] = incoming["confidence"]
            current["evidence"] = (current["evidence"] + incoming["evidence"])[-MAX_EVIDENCE:]
        else:
            self._state["last_updated_utc"] = timestamp
            mac = event["mac"]
            endpoint = self._endpoints.get(mac)
            if endpoint is None:
                endpoint = {
                    "mac": mac, "ipv4": [], "ipv6": [], "hostnames": [], "vendor_hint": None,
                    "device_type_hint": None, "first_seen_utc": timestamp, "last_seen_utc": timestamp,
                    "confidence": "observed", "evidence": [],
                }
                self._endpoints[mac] = endpoint
            endpoint["last_seen_utc"] = timestamp
            for key in ("ipv4", "ipv6", "hostnames"):
                for value in event.get(key, []):
                    if value not in endpoint[key]:
                        endpoint[key].append(value)
            evidence = {
                "source": "endpoint-side ingress",
                "protocol": event["protocol"],
                "field": "endpoint.mac" if not (event["ipv4"] or event["ipv6"] or event["hostnames"]) else "endpoint.identity",
                "observed_at_utc": timestamp,
            }
            if not endpoint["evidence"] or endpoint["evidence"][-1]["protocol"] != event["protocol"]:
                endpoint["evidence"] = (endpoint["evidence"] + [evidence])[-MAX_EVIDENCE:]
        self._state["endpoints"] = sorted(self._endpoints.values(), key=lambda row: row["mac"])
        self._state["warnings"] = []
        return True

    def snapshot(self) -> dict[str, Any]:
        return copy.deepcopy(self._state)

    def set_runtime(
        self,
        interfaces: dict[str, str],
        bridge_state: str,
        *,
        sys_class_net: Path = SYS_CLASS_NET,
    ) -> None:
        if set(interfaces) != {"switch0", "edge0"} or interfaces["switch0"] == interfaces["edge0"]:
            raise ValueError("Capture runtime requires two distinct resolved interface names")
        self._state["links"] = {
            "switch_side": _read_link_metrics(interfaces["switch0"], sys_class_net=sys_class_net),
            "edge_side": _read_link_metrics(interfaces["edge0"], sys_class_net=sys_class_net),
        }
        self._state["bridge_state"] = bridge_state
        self._state["capture"] = {
            "ready": True,
            "interfaces": dict(interfaces),
            "last_packet_utc": self._state["last_updated_utc"],
            "last_heartbeat_utc": utc_now(),
        }
        if not self._state["last_updated_utc"]:
            self._state["warnings"] = ["Capture is active; no ingress frames have been observed yet."]

    def mark_capture_unready(self, warning: str) -> None:
        self._state["capture"]["ready"] = False
        self._state["warnings"] = [warning[:MAX_TEXT]]


def _read_int(path: Path) -> int | None:
    try:
        return int(path.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return None


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, check=False, timeout=5)


def resolve_interface_by_mac(
    permanent_mac: str,
    *,
    sys_class_net: Path = SYS_CLASS_NET,
    ethtool_path: str | None = None,
) -> str | None:
    """Resolve a configured permanent MAC to its current physical interface name."""
    target = permanent_mac.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", target):
        raise ValueError("Invalid permanent MAC address")
    tool = ethtool_path or shutil.which("ethtool") or "/usr/sbin/ethtool"
    try:
        paths = sorted(sys_class_net.iterdir(), key=lambda item: item.name)
    except OSError:
        return None
    for path in paths:
        if not (path / "device").exists():
            continue
        try:
            result = _run([tool, "-P", path.name])
        except (OSError, subprocess.SubprocessError):
            continue
        match = PERMANENT_MAC_RE.search(result.stdout)
        if result.returncode == 0 and match and match.group(1).lower() == target:
            return path.name
    return None


def _read_link_metrics(interface: str, *, sys_class_net: Path = SYS_CLASS_NET) -> dict[str, Any]:
    root = sys_class_net / interface
    carrier = _read_int(root / "carrier")
    speed = _read_int(root / "speed")
    try:
        duplex = (root / "duplex").read_text(encoding="ascii").strip().lower()
    except OSError:
        duplex = ""
    stats = root / "statistics"
    return {
        "interface": interface,
        "carrier": "up" if carrier == 1 else "down" if carrier == 0 else "unknown",
        "speed_mbps": speed if speed is not None and speed > 0 else None,
        "duplex": duplex if duplex in {"half", "full"} else None,
        "rx_bytes": _read_int(stats / "rx_bytes"),
        "tx_bytes": _read_int(stats / "tx_bytes"),
        "rx_errors": _read_int(stats / "rx_errors"),
        "tx_errors": _read_int(stats / "tx_errors"),
    }


def _atomic_write_json(path: Path, value: dict[str, Any]) -> None:
    """Publish sanitized metadata atomically; never persist packet bytes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.", suffix=".tmp", delete=False
        ) as handle:
            temp_name = handle.name
            handle.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")))
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_name, 0o640)
        os.replace(temp_name, path)
    finally:
        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)


def open_capture_socket(interface: str) -> socket.socket:
    """Bind a raw AF_PACKET socket to exactly one physical interface."""
    if not hasattr(socket, "AF_PACKET"):
        raise RuntimeError("Ingress capture requires Linux AF_PACKET")
    packet_socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    try:
        packet_socket.setblocking(False)
        packet_socket.bind((interface, 0))
    except Exception:
        packet_socket.close()
        raise
    return packet_socket


def is_outgoing_packet(address: tuple[Any, ...]) -> bool:
    """Linux AF_PACKET packet type 4 is locally generated egress."""
    return len(address) >= 3 and address[2] == 4


def _bridge_state(sys_class_net: Path = SYS_CLASS_NET) -> str:
    try:
        value = (sys_class_net / "br0" / "operstate").read_text(encoding="ascii").strip().lower()
    except OSError:
        return "down"
    return value if value in {"up", "down", "unknown", "dormant", "lowerlayerdown"} else "unknown"


def _interface_macs(interfaces: dict[str, str], *, sys_class_net: Path = SYS_CLASS_NET) -> set[str]:
    """Read current interface addresses only to suppress this host's LLDP frames."""
    result: set[str] = set()
    for interface in interfaces.values():
        try:
            address = (sys_class_net / interface / "address").read_text(encoding="ascii").strip().lower()
        except OSError:
            continue
        if re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", address):
            result.add(address)
    return result


class CaptureDaemon:
    """Capture ingress frames from ports resolved by their stored permanent MACs."""

    def __init__(
        self,
        role_macs: dict[str, str],
        *,
        state_path: Path,
        reset_path: Path,
        sys_class_net: Path = SYS_CLASS_NET,
        resolver=resolve_interface_by_mac,
        socket_factory=open_capture_socket,
        select_fn=select.select,
    ):
        if set(role_macs) != {"switch0", "edge0"}:
            raise ValueError("Exactly switch0 and edge0 permanent MACs are required")
        normalized = {role: value.strip().lower() for role, value in role_macs.items()}
        if len(set(normalized.values())) != 2 or any(not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac) for mac in normalized.values()):
            raise ValueError("Capture roles require two distinct valid permanent MAC addresses")
        self.role_macs = normalized
        self.state_path = state_path
        self.reset_path = reset_path
        self.sys_class_net = sys_class_net
        self.resolver = resolver
        self.socket_factory = socket_factory
        self.select_fn = select_fn
        self.state = DiscoveryState()
        self.interfaces: dict[str, str] = {}
        self.sockets: dict[socket.socket, str] = {}
        self._last_reset_id: str | None = None

    def start(self) -> None:
        resolved: dict[str, str] = {}
        for role, mac in self.role_macs.items():
            interface = self.resolver(mac, sys_class_net=self.sys_class_net)
            if not interface:
                raise RuntimeError(f"No physical interface currently reports {mac} for {role}")
            resolved[role] = interface
        if len(set(resolved.values())) != 2:
            raise RuntimeError("Both permanent-MAC roles resolved to the same physical interface")
        self.interfaces = resolved
        self.state = DiscoveryState(local_macs=_interface_macs(resolved, sys_class_net=self.sys_class_net))
        try:
            for role, interface in resolved.items():
                self.sockets[self.socket_factory(interface)] = role
        except Exception:
            self.close()
            raise
        reset_id = self._read_reset_id()
        if reset_id:
            self.state.reset(reset_id)
            self._last_reset_id = reset_id
        self._refresh_runtime()
        self._publish()

    def _read_reset_id(self) -> str | None:
        try:
            value = self.reset_path.read_text(encoding="ascii").strip()
        except OSError:
            return None
        return value if value and len(value) <= 64 else None

    def _refresh_runtime(self) -> None:
        self.state.set_runtime(self.interfaces, _bridge_state(self.sys_class_net), sys_class_net=self.sys_class_net)

    def _publish(self) -> None:
        _atomic_write_json(self.state_path, self.state.snapshot())

    def poll_once(self, timeout: float = 1.0) -> None:
        if not self.sockets:
            self.start()
        readable, _writable, _exceptional = self.select_fn(list(self.sockets), [], [], timeout)
        for packet_socket in readable:
            while True:
                try:
                    frame, address = packet_socket.recvfrom(65535)
                except (BlockingIOError, TimeoutError, socket.timeout):
                    break
                if not is_outgoing_packet(address):
                    self.state.ingest(self.sockets[packet_socket], frame)
        reset_id = self._read_reset_id()
        if reset_id and reset_id != self._last_reset_id:
            self.state.reset(reset_id)
            self._last_reset_id = reset_id
        self._refresh_runtime()
        self._publish()

    def run(self, stop_event: threading.Event) -> None:
        self.start()
        try:
            while not stop_event.is_set():
                self.poll_once(1.0)
        finally:
            self.close()

    def close(self) -> None:
        for packet_socket in list(self.sockets):
            try:
                packet_socket.close()
            except OSError:
                pass
        self.sockets.clear()


def load_config(environ: dict[str, str] | None = None) -> tuple[dict[str, str], Path, Path]:
    values = os.environ if environ is None else environ
    mapping = {
        "switch0": values.get("PNI_SWITCH_MAC", "").strip().lower(),
        "edge0": values.get("PNI_EDGE_MAC", "").strip().lower(),
    }
    if any(not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac) for mac in mapping.values()):
        raise ValueError("PNI_SWITCH_MAC and PNI_EDGE_MAC must be valid permanent MAC addresses")
    if len(set(mapping.values())) != 2:
        raise ValueError("PNI_SWITCH_MAC and PNI_EDGE_MAC must be different")
    state_path = Path(values.get("PNI_LIVE_STATE_PATH", "/var/lib/pi-network-inspector/live/state.json"))
    reset_path = Path(values.get("PNI_RESET_PATH", "/var/lib/pi-network-inspector/live/reset.request"))
    return mapping, state_path, reset_path


def main() -> int:
    try:
        role_macs, state_path, reset_path = load_config()
        daemon = CaptureDaemon(role_macs, state_path=state_path, reset_path=reset_path)
        stop = threading.Event()
        signal_handler = lambda _signum, _frame: stop.set()
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)
        daemon.run(stop)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(f"pni-capture: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
