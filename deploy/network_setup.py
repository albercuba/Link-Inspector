#!/usr/bin/env python3
"""Safely stage and manage the Link Inspector's two-port bridge.

Default mode is a read-only plan. --prepare writes inactive NetworkManager
profiles only. --activate is guarded by capture, link, forwarding and operator
checks. The built-in management interface and its existing profiles are never
modified by this script.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROFILE_NAMES = {
    "pni-br0.nmconnection": "pni-br0",
    "pni-switch0.nmconnection": "pni-switch0",
    "pni-edge0.nmconnection": "pni-edge0",
}
PROFILE_IDS = set(PROFILE_NAMES.values())
NETWORK_MANAGER_DIR = Path("/etc/NetworkManager/system-connections")
STATE_ROOT = Path("/var/lib/pi-network-inspector-network-setup")
STATE_FILE = STATE_ROOT / "state.json"
BACKUP_ROOT = STATE_ROOT / "backups"
SYS_CLASS_NET = Path("/sys/class/net")
CAPTURE_UNIT = "pni-capture.service"
MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")


class SetupError(RuntimeError):
    """An expected preflight or system-operation failure."""


class SetupCancelled(RuntimeError):
    """The operator cancelled before any system changes were made."""


def normalize_mac(value: str) -> str:
    mac = value.strip().lower()
    if not MAC_RE.fullmatch(mac):
        raise ValueError(f"Invalid permanent MAC address: {value!r}")
    if mac == "00:00:00:00:00:00" or mac == "ff:ff:ff:ff:ff:ff":
        raise ValueError(f"Invalid permanent MAC address: {value!r}")
    return mac


def validate_role_mapping(role_macs: dict[str, str]) -> dict[str, str]:
    if set(role_macs) != {"switch0", "edge0"}:
        raise ValueError("Exactly the switch0 and edge0 permanent MACs are required")
    normalized = {role: normalize_mac(mac) for role, mac in role_macs.items()}
    if len(set(normalized.values())) != 2:
        raise ValueError("switch0 and edge0 must use different permanent MAC addresses")
    return normalized


def _profile_text(profile_id: str, connection_type: str, connection_fields: list[str], sections: list[str]) -> str:
    connection = [
        "[connection]",
        f"id={profile_id}",
        f"uuid={uuid.uuid4()}",
        f"type={connection_type}",
        "autoconnect=false",
        *connection_fields,
    ]
    return "\n".join([*connection, "", *sections]).rstrip() + "\n"


def build_profiles(role_macs: dict[str, str]) -> dict[str, str]:
    """Build inactive, unnumbered NetworkManager bridge profiles by MAC."""
    mapping = validate_role_mapping(role_macs)
    bridge = _profile_text(
        "pni-br0",
        "bridge",
        ["interface-name=br0", "autoconnect-ports=0"],
        [
            "[bridge]",
            "stp=false",
            "vlan-filtering=false",
            "",
            "[ipv4]",
            "method=disabled",
            "",
            "[ipv6]",
            "method=disabled",
        ],
    )
    profiles = {"pni-br0.nmconnection": bridge}
    for role, profile_id in (("switch0", "pni-switch0"), ("edge0", "pni-edge0")):
        profiles[f"{profile_id}.nmconnection"] = _profile_text(
            profile_id,
            "802-3-ethernet",
            ["controller=br0", "port-type=bridge"],
            [
                "[ethernet]",
                f"mac-address={mapping[role]}",
                "",
                "[ipv4]",
                "method=disabled",
                "",
                "[ipv6]",
                "method=disabled",
            ],
        )
    return profiles


def activation_blockers(
    *,
    capture_active: bool,
    carrier_by_role: dict[str, bool],
    ipv4_forwarding: int,
    ipv6_forwarding: int,
    management_interface: str | None,
    interface_by_role: dict[str, str],
) -> list[str]:
    blockers: list[str] = []
    if not capture_active:
        blockers.append(f"Required passive capture service {CAPTURE_UNIT} is not active")
    for role in ("switch0", "edge0"):
        if role not in carrier_by_role or not carrier_by_role[role]:
            blockers.append(f"{role} has no carrier")
        if role not in interface_by_role:
            blockers.append(f"{role} is not mapped to an observed interface")
    role_interfaces = [interface_by_role.get("switch0"), interface_by_role.get("edge0")]
    if role_interfaces[0] and role_interfaces[0] == role_interfaces[1]:
        blockers.append("Both logical roles resolve to the same interface")
    if not management_interface:
        blockers.append("Management interface is not identified; use --management-iface after verifying it locally")
    elif management_interface in role_interfaces:
        blockers.append("The management interface resolves to an inspection port")
    if ipv4_forwarding != 0:
        blockers.append("IPv4 forwarding must remain disabled")
    if ipv6_forwarding != 0:
        blockers.append("IPv6 forwarding must remain disabled")
    return blockers


def write_profiles(directory: Path, profiles: dict[str, str]) -> list[Path]:
    """Create only absent profile files, cleaning partial writes on failure."""
    directory.mkdir(parents=True, exist_ok=True)
    destinations = [directory / name for name in profiles]
    existing = [path for path in destinations if path.exists()]
    if existing:
        raise FileExistsError(f"Refusing to overwrite NetworkManager profile: {existing[0]}")
    written: list[Path] = []
    try:
        for path, content in zip(destinations, profiles.values()):
            with path.open("x", encoding="utf-8", newline="\n") as stream:
                written.append(path)
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            if os.name != "nt":
                path.chmod(0o600)
    except Exception:
        for path in written:
            path.unlink(missing_ok=True)
        raise
    return written


def _run(args: list[str], *, check: bool = True, timeout: int = 20) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        if check:
            raise SetupError(f"Could not run {args[0]}: {exc}") from exc
        return subprocess.CompletedProcess(args, 127, "", str(exc))
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise SetupError(f"Command failed ({' '.join(args)}): {detail or result.returncode}")
    return result


def _require_root() -> None:
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise SetupError("This operation needs root; run it with sudo on the Pi")


def _require_linux() -> None:
    if not sys.platform.startswith("linux"):
        raise SetupError("Live NetworkManager operations are supported only on Linux")


def _read_sysctl(name: str) -> int:
    result = _run(["sysctl", "-n", name])
    try:
        return int(result.stdout.strip())
    except ValueError as exc:
        raise SetupError(f"Unexpected value from sysctl {name}") from exc


def discover_permanent_macs() -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    net_dir = Path("/sys/class/net")
    if not net_dir.is_dir():
        raise SetupError("Cannot inspect /sys/class/net; run this on the Pi")
    for interface in sorted(p.name for p in net_dir.iterdir()):
        result = _run(["ethtool", "-P", interface], check=False)
        match = re.search(r"Permanent address:\s*([0-9a-fA-F:]{17})", result.stdout)
        if match:
            mac = match.group(1).lower()
            found.setdefault(mac, []).append(interface)
    return found


def _role_interfaces(role_macs: dict[str, str]) -> dict[str, str]:
    permanent = discover_permanent_macs()
    mapping: dict[str, str] = {}
    for role, mac in role_macs.items():
        interfaces = permanent.get(mac, [])
        if len(interfaces) != 1:
            raise SetupError(f"Expected exactly one interface with permanent MAC {mac} for {role}; found {interfaces or 'none'}")
        mapping[role] = interfaces[0]
    return mapping


def _carrier(interface: str) -> bool:
    try:
        return (Path("/sys/class/net") / interface / "carrier").read_text(encoding="ascii").strip() == "1"
    except OSError:
        return False


def parse_default_route_devices(outputs: list[str]) -> set[str]:
    return {
        match.group(1)
        for output in outputs
        for match in re.finditer(r"(?:^|\s)dev\s+(\S+)", output)
    }


def _default_route_devices() -> set[str]:
    ipv4 = _run(["ip", "route", "show", "default"], check=False).stdout
    ipv6 = _run(["ip", "-6", "route", "show", "default"], check=False).stdout
    return parse_default_route_devices([ipv4, ipv6])


def _default_route_interface() -> str | None:
    devices = _default_route_devices()
    return next(iter(devices)) if len(devices) == 1 else None


def _connection_names() -> set[str]:
    result = _run(["nmcli", "-g", "NAME", "connection", "show"])
    return {line.strip() for line in result.stdout.splitlines() if line.strip()}


def _active_connection(interface: str) -> str | None:
    result = _run(["nmcli", "-g", "GENERAL.CONNECTION", "device", "show", interface], check=False)
    value = result.stdout.strip()
    return None if result.returncode != 0 or value in {"", "--"} else value


def discover_physical_interfaces() -> list[dict[str, Any]]:
    """Inventory physical Ethernet interfaces without changing their state."""
    _require_linux()
    for command in ("ethtool", "ip", "nmcli"):
        if shutil.which(command) is None:
            raise SetupError(f"Required command is missing: {command}")
    if not SYS_CLASS_NET.is_dir():
        raise SetupError("Cannot inspect /sys/class/net; run this on the Pi")
    route_devices = _default_route_devices()
    rows: list[dict[str, Any]] = []
    for path in sorted(SYS_CLASS_NET.iterdir(), key=lambda item: item.name):
        if not (path / "device").exists() or (path / "wireless").exists():
            continue
        try:
            if (path / "type").read_text(encoding="ascii").strip() != "1":
                continue
        except OSError:
            continue
        permanent_result = _run(["ethtool", "-P", path.name], check=False)
        match = re.search(r"Permanent address:\s*([0-9a-fA-F:]{17})", permanent_result.stdout)
        if not match:
            continue
        try:
            permanent_mac = normalize_mac(match.group(1))
        except ValueError:
            continue
        driver_result = _run(["ethtool", "-i", path.name], check=False)
        driver_match = re.search(r"(?m)^driver:\s*(\S+)", driver_result.stdout)
        address_result = _run(["ip", "-o", "address", "show", "dev", path.name], check=False)
        addresses = re.findall(r"\binet6?\s+(\S+)", address_result.stdout)
        rows.append({
            "name": path.name,
            "permanent_mac": permanent_mac,
            "driver": driver_match.group(1) if driver_match else "unknown",
            "carrier": _carrier(path.name),
            "active_connection": _active_connection(path.name),
            "default_route": path.name in route_devices,
            "addresses": addresses,
        })
    if len(rows) < 3:
        raise SetupError(f"Found {len(rows)} physical Ethernet interface(s); management, switch and endpoint roles need three distinct interfaces")
    macs = [row["permanent_mac"] for row in rows]
    if len(macs) != len(set(macs)):
        raise SetupError("Two physical interfaces report the same permanent MAC; refusing ambiguous role selection")
    return rows


def prompt_role_mapping(
    interfaces: list[dict[str, Any]],
    input_fn=input,
    output_fn=print,
) -> tuple[str, dict[str, str]]:
    """Ask the operator to assign management, switch-side and endpoint roles."""
    if len(interfaces) < 3:
        raise SetupError("At least three physical Ethernet interfaces are required")
    names = [row.get("name") for row in interfaces]
    macs = [normalize_mac(str(row.get("permanent_mac", ""))) for row in interfaces]
    if len(names) != len(set(names)) or len(macs) != len(set(macs)):
        raise SetupError("Interface inventory has duplicate names or permanent MACs")
    output_fn("Physical Ethernet interfaces (numbers remain valid only for this session):")
    for index, row in enumerate(interfaces, start=1):
        route = " DEFAULT-ROUTE" if row.get("default_route") else ""
        carrier = "up" if row.get("carrier") else "down"
        connection = row.get("active_connection") or "none"
        addresses = ",".join(row.get("addresses", [])) or "none"
        output_fn(
            f"  {index}: {row['name']}  permanent-MAC={row['permanent_mac']}  driver={row.get('driver', 'unknown')}"
            f"  carrier={carrier}  active-profile={connection}  addresses={addresses}{route}"
        )
    output_fn("Choose three different interfaces. Any remaining interfaces will be left unused.")
    output_fn("Management = Pi administration/SSH; switch side = upstream switch; endpoint side = device under inspection.")
    selected: set[int] = set()

    def select_role(label: str) -> int:
        while True:
            try:
                answer = input_fn(f"Interface number for {label} (or Q to cancel): ").strip()
            except (EOFError, KeyboardInterrupt) as exc:
                raise SetupCancelled("Interface selection cancelled") from exc
            if answer.lower() == "q":
                raise SetupCancelled("Interface selection cancelled")
            try:
                index = int(answer)
            except ValueError:
                output_fn("Enter one of the listed interface numbers, or Q to cancel.")
                continue
            if index < 1 or index > len(interfaces):
                output_fn("That interface number is not in the inventory.")
                continue
            if index in selected:
                output_fn("That interface is already assigned; choose a different interface.")
                continue
            selected.add(index)
            return index

    management_index = select_role("MANAGEMENT (must remain available for administration)")
    switch_index = select_role("SWITCH SIDE (upstream/network switch)")
    edge_index = select_role("ENDPOINT SIDE (device under inspection)")
    management = interfaces[management_index - 1]
    switch = interfaces[switch_index - 1]
    edge = interfaces[edge_index - 1]
    output_fn("Selected roles:")
    output_fn(f"  management: {management['name']} ({management['permanent_mac']}) — preserved, not bridged")
    output_fn(f"  switch0:    {switch['name']} ({switch['permanent_mac']})")
    output_fn(f"  edge0:      {edge['name']} ({edge['permanent_mac']})")
    output_fn("No interface is changed by selecting these roles. Type CONFIRM to accept the mapping.")
    try:
        confirmation = input_fn("Physical labels and roles checked? ")
    except (EOFError, KeyboardInterrupt) as exc:
        raise SetupCancelled("Interface mapping was not confirmed") from exc
    if confirmation.strip() != "CONFIRM":
        raise SetupCancelled("Interface mapping was not confirmed; no changes made")
    return management["name"], {"switch0": switch["permanent_mac"], "edge0": edge["permanent_mac"]}


def _profile_macs() -> dict[str, set[str]]:
    by_mac: dict[str, set[str]] = {}
    for name in _connection_names():
        result = _run(["nmcli", "-g", "802-3-ethernet.mac-address", "connection", "show", name], check=False)
        mac = result.stdout.strip().lower()
        if MAC_RE.fullmatch(mac):
            by_mac.setdefault(mac, set()).add(name)
    return by_mac


def _capture_active() -> bool:
    return _run(["systemctl", "is-active", "--quiet", CAPTURE_UNIT], check=False).returncode == 0


def _inventory(role_macs: dict[str, str], management_interface: str | None = None) -> dict[str, Any]:
    _require_linux()
    for command in ("nmcli", "ethtool", "ip", "sysctl", "systemctl"):
        if shutil.which(command) is None:
            raise SetupError(f"Required command is missing: {command}")
    if _run(["systemctl", "is-active", "--quiet", "NetworkManager"], check=False).returncode != 0:
        raise SetupError("NetworkManager is not active; this script will not guess another network manager")
    interfaces = _role_interfaces(role_macs)
    management = management_interface or _default_route_interface()
    if management and not (Path("/sys/class/net") / management).exists():
        raise SetupError(f"Management interface {management!r} is not present")
    carriers = {role: _carrier(interface) for role, interface in interfaces.items()}
    active = {role: _active_connection(interface) for role, interface in interfaces.items()}
    return {
        "interfaces": interfaces,
        "management_interface": management,
        "carrier_by_role": carriers,
        "active_by_role": active,
        "connection_names": _connection_names(),
        "profile_macs": _profile_macs(),
        "ipv4_forwarding": _read_sysctl("net.ipv4.ip_forward"),
        "ipv6_forwarding": _read_sysctl("net.ipv6.conf.all.forwarding"),
        "capture_active": _capture_active(),
    }


def _check_prepare(inventory: dict[str, Any], role_macs: dict[str, str]) -> None:
    if inventory["management_interface"] is None:
        raise SetupError("No default-route management interface was found; do not guess. Verify locally before preparing profiles")
    blockers = activation_blockers(
        capture_active=True,
        carrier_by_role={"switch0": True, "edge0": True},
        ipv4_forwarding=inventory["ipv4_forwarding"],
        ipv6_forwarding=inventory["ipv6_forwarding"],
        management_interface=inventory["management_interface"],
        interface_by_role=inventory["interfaces"],
    )
    if blockers:
        raise SetupError("Preflight blocked: " + "; ".join(blockers))
    if PROFILE_IDS.intersection(inventory["connection_names"]):
        raise SetupError("A pni bridge profile name already exists; inspect it manually before continuing")
    for role, connection in inventory["active_by_role"].items():
        if connection is not None:
            raise SetupError(f"{role} is already active under NetworkManager profile {connection!r}")
    for role, mac in role_macs.items():
        if mac in inventory["profile_macs"]:
            names = ", ".join(sorted(inventory["profile_macs"][mac]))
            raise SetupError(f"A NetworkManager profile already matches {role} ({mac}): {names}")
    if Path("/sys/class/net/br0").exists():
        raise SetupError("br0 already exists; inspect current bridge state before continuing")


def _snapshot_backup() -> Path:
    STATE_ROOT.mkdir(parents=True, mode=0o700, exist_ok=True)
    BACKUP_ROOT.mkdir(mode=0o700, exist_ok=True)
    if os.name != "nt":
        os.chown(STATE_ROOT, 0, 0)
        os.chown(BACKUP_ROOT, 0, 0)
        STATE_ROOT.chmod(0o700)
        BACKUP_ROOT.chmod(0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = BACKUP_ROOT / stamp
    backup.mkdir(mode=0o700, exist_ok=False)
    if os.name != "nt":
        backup.chmod(0o700)
    snapshots = {
        "nm-connections.txt": _run(["nmcli", "-t", "-f", "NAME,UUID,TYPE", "connection", "show"]).stdout,
        "nm-devices.txt": _run(["nmcli", "device", "status"]).stdout,
        "ip-addresses.json": _run(["ip", "-j", "address"]).stdout,
        "ip-routes.json": _run(["ip", "-j", "route", "show", "table", "all"]).stdout,
        "ip6-routes.json": _run(["ip", "-6", "-j", "route", "show", "table", "all"]).stdout,
        "ipv4-forwarding.txt": str(_read_sysctl("net.ipv4.ip_forward")) + "\n",
        "ipv6-forwarding.txt": str(_read_sysctl("net.ipv6.conf.all.forwarding")) + "\n",
    }
    for filename, contents in snapshots.items():
        (backup / filename).write_text(contents, encoding="utf-8")
        if os.name != "nt":
            (backup / filename).chmod(0o600)
    if NETWORK_MANAGER_DIR.is_dir():
        shutil.copytree(NETWORK_MANAGER_DIR, backup / "system-connections", symlinks=True)
        if os.name != "nt":
            (backup / "system-connections").chmod(0o700)
            for path in (backup / "system-connections").rglob("*"):
                if path.is_symlink():
                    continue
                if path.is_file():
                    path.chmod(0o600)
                elif path.is_dir():
                    path.chmod(0o700)
    return backup


def _extract_uuid(profile_text: str) -> str:
    in_connection = False
    for line in profile_text.splitlines():
        if line.startswith("["):
            in_connection = line == "[connection]"
        elif in_connection and line.startswith("uuid="):
            return str(uuid.UUID(line.partition("=")[2].strip()))
    raise SetupError("Generated profile did not contain a valid UUID")


def _profile_sha256(profile_text: str) -> str:
    return hashlib.sha256(profile_text.encode("utf-8")).hexdigest()


def _write_state(state: dict[str, Any]) -> None:
    STATE_ROOT.mkdir(parents=True, mode=0o700, exist_ok=True)
    if os.name != "nt":
        os.chown(STATE_ROOT, 0, 0)
        STATE_ROOT.chmod(0o700)
    if STATE_FILE.exists():
        raise FileExistsError(f"Refusing to overwrite state manifest: {STATE_FILE}")
    temporary = STATE_ROOT / f".state-{uuid.uuid4()}.tmp"
    try:
        with temporary.open("x", encoding="utf-8") as stream:
            json.dump(state, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        if os.name != "nt":
            temporary.chmod(0o600)
        os.link(temporary, STATE_FILE)
    finally:
        temporary.unlink(missing_ok=True)


def _load_state() -> dict[str, Any]:
    try:
        state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SetupError("No network-setup manifest exists; nothing managed by this script can be rolled back") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise SetupError(f"Cannot read network-setup manifest {STATE_FILE}: {exc}") from exc
    profiles = state.get("profiles") if isinstance(state, dict) else None
    hashes = state.get("profile_sha256") if isinstance(state, dict) else None
    if (
        not isinstance(state, dict)
        or state.get("version") != 1
        or not isinstance(profiles, dict)
        or set(profiles) != set(PROFILE_NAMES)
        or not isinstance(hashes, dict)
        or set(hashes) != set(PROFILE_NAMES)
    ):
        raise SetupError("Network-setup manifest is invalid; refusing to guess what to remove")
    try:
        for profile_uuid in profiles.values():
            uuid.UUID(profile_uuid)
        if any(not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest) for digest in hashes.values()):
            raise ValueError("Invalid profile fingerprint")
        validate_role_mapping(state.get("role_macs", {}))
    except (ValueError, TypeError) as exc:
        raise SetupError("Network-setup manifest contains invalid identifiers; refusing to continue") from exc
    return state


def prepare(
    role_macs: dict[str, str],
    management_interface: str | None = None,
    mapping_confirmed: bool = False,
) -> None:
    if not mapping_confirmed:
        raise SetupError("Profile staging requires --confirm-mapping after physically checking the labeled NICs")
    _require_linux()
    _require_root()
    inventory = _inventory(role_macs, management_interface)
    _check_prepare(inventory, role_macs)
    if STATE_FILE.exists():
        raise SetupError(f"A prior network-setup manifest exists at {STATE_FILE}; rollback or inspect it first")
    profiles = build_profiles(role_macs)
    profile_ids = {name: _extract_uuid(content) for name, content in profiles.items()}
    backup = _snapshot_backup()
    state_written = False
    try:
        _write_state({
            "version": 1,
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "management_interface": inventory["management_interface"],
            "backup_directory": str(backup),
            "profiles": profile_ids,
            "profile_sha256": {name: _profile_sha256(content) for name, content in profiles.items()},
            "role_macs": validate_role_mapping(role_macs),
            "mapping_confirmed": True,
        })
        state_written = True
        paths = write_profiles(NETWORK_MANAGER_DIR, profiles)
        _run(["nmcli", "connection", "reload"])
        for profile_id in PROFILE_IDS:
            _run(["nmcli", "connection", "show", profile_id])
    except Exception:
        for path in locals().get("paths", []):
            path.unlink(missing_ok=True)
        if state_written:
            STATE_FILE.unlink(missing_ok=True)
        _run(["nmcli", "connection", "reload"], check=False)
        raise
    print(f"Prepared three inactive bridge profiles. Existing profiles were not edited. Backup: {backup}")
    print("The bridge is not active; autoconnect is disabled. Capture and a lab test are still required.")


def activate(role_macs: dict[str, str], confirmed: bool, management_interface: str | None = None) -> None:
    _require_linux()
    _require_root()
    if not confirmed:
        raise SetupError("Activation requires the explicit --confirm-lab option")
    state = _load_state()
    management_interface = management_interface or state.get("management_interface")
    if state.get("mapping_confirmed") is not True:
        raise SetupError("The prepared manifest lacks confirmed physical role mapping")
    if validate_role_mapping(state["role_macs"]) != validate_role_mapping(role_macs):
        raise SetupError("Requested role MACs differ from the physically confirmed prepared mapping")
    inventory = _inventory(role_macs, management_interface)
    blockers = activation_blockers(
        capture_active=inventory["capture_active"],
        carrier_by_role=inventory["carrier_by_role"],
        ipv4_forwarding=inventory["ipv4_forwarding"],
        ipv6_forwarding=inventory["ipv6_forwarding"],
        management_interface=inventory["management_interface"],
        interface_by_role=inventory["interfaces"],
    )
    if blockers:
        raise SetupError("Activation refused: " + "; ".join(blockers))
    if not PROFILE_IDS.issubset(inventory["connection_names"]):
        raise SetupError("Prepared NetworkManager profiles are missing; run --prepare first")
    for filename, expected_uuid in state["profiles"].items():
        path = NETWORK_MANAGER_DIR / filename
        if not path.is_file():
            raise SetupError(f"Prepared profile {filename} is missing")
        content = path.read_text(encoding="utf-8")
        if _extract_uuid(content) != expected_uuid or _profile_sha256(content) != state["profile_sha256"][filename]:
            raise SetupError(f"Prepared profile {filename} no longer matches the manifest")
    profile_order = [
        state["profiles"]["pni-br0.nmconnection"],
        state["profiles"]["pni-switch0.nmconnection"],
        state["profiles"]["pni-edge0.nmconnection"],
    ]
    try:
        for profile_uuid in profile_order:
            _run(["nmcli", "connection", "up", "uuid", profile_uuid])
        verify(role_macs, state, management_interface)
    except Exception:
        for profile_uuid in reversed(profile_order):
            _run(["nmcli", "connection", "down", "uuid", profile_uuid], check=False)
        raise
    print("Bridge is active for this boot only; autoconnect remains disabled.")
    print("To stop and remove these profiles, run: sudo python3 deploy/network_setup.py --rollback")


def _bridge_members() -> set[str]:
    result = _run(["bridge", "-j", "link", "show", "master", "br0"])
    try:
        rows = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise SetupError("Could not parse bridge link output") from exc
    return {row.get("ifname", "") for row in rows if row.get("ifname")}


def verify(
    role_macs: dict[str, str],
    state: dict[str, Any] | None = None,
    management_interface: str | None = None,
) -> None:
    interfaces = _role_interfaces(role_macs)
    expected_members = set(interfaces.values())
    actual_members = _bridge_members()
    if actual_members != expected_members:
        raise SetupError(f"Bridge membership mismatch: expected {sorted(expected_members)}, found {sorted(actual_members)}")
    default_routes = _default_route_devices()
    default_route = next(iter(default_routes)) if len(default_routes) == 1 else None
    management = management_interface or default_route
    if not management:
        raise SetupError("Management interface is not identifiable; supply --management-iface after verifying it locally")
    unexpected_routes = default_routes.intersection(expected_members | {"br0"})
    if unexpected_routes:
        raise SetupError(f"Default route unexpectedly uses the bridge or an inspection port: {sorted(unexpected_routes)}")
    if management in expected_members:
        raise SetupError("Management interface is a bridge member")
    for interface in ["br0", *expected_members]:
        result = _run(["ip", "-o", "address", "show", "dev", interface])
        if re.search(r"\binet6?\s", result.stdout):
            raise SetupError(f"Unexpected IP address on {interface}: {result.stdout.strip()}")
    if _read_sysctl("net.ipv4.ip_forward") != 0 or _read_sysctl("net.ipv6.conf.all.forwarding") != 0:
        raise SetupError("Forwarding is enabled; verify that no routing configuration was introduced")
    if not _capture_active():
        raise SetupError(f"Passive capture service {CAPTURE_UNIT} is not active")
    if state is not None:
        recorded = state.get("role_macs", {})
        if validate_role_mapping(recorded) != validate_role_mapping(role_macs):
            raise SetupError("Configured role MACs differ from the prepared manifest")


def rollback() -> None:
    _require_linux()
    _require_root()
    state = _load_state()
    for filename, expected_uuid in state["profiles"].items():
        path = NETWORK_MANAGER_DIR / filename
        if path.exists():
            actual_uuid = _extract_uuid(path.read_text(encoding="utf-8"))
            if actual_uuid != expected_uuid:
                raise SetupError(f"Profile {path} no longer matches this script's manifest; refusing to delete it")
    for filename in ("pni-edge0.nmconnection", "pni-switch0.nmconnection", "pni-br0.nmconnection"):
        profile_uuid = state["profiles"].get(filename)
        if profile_uuid:
            _run(["nmcli", "connection", "down", "uuid", profile_uuid], check=False)
    listed_uuids = {
        value.strip()
        for value in _run(["nmcli", "-g", "UUID", "connection", "show"]).stdout.splitlines()
        if value.strip()
    }
    for filename in PROFILE_NAMES:
        expected_uuid = state["profiles"].get(filename)
        path = NETWORK_MANAGER_DIR / filename
        if expected_uuid and expected_uuid in listed_uuids:
            deleted = _run(["nmcli", "connection", "delete", "uuid", expected_uuid], check=False)
            if deleted.returncode != 0:
                raise SetupError(f"NetworkManager could not delete managed profile {filename}; manifest and files were retained")
            listed_uuids = {
                value.strip()
                for value in _run(["nmcli", "-g", "UUID", "connection", "show"]).stdout.splitlines()
                if value.strip()
            }
            if expected_uuid in listed_uuids:
                raise SetupError(f"Managed profile {filename} still exists after deletion; manifest and files were retained")
        if path.exists():
            path.unlink()
    _run(["nmcli", "connection", "reload"])
    STATE_FILE.unlink()
    print("Removed only the three profiles recorded by this script. Existing NetworkManager profiles and forwarding settings were not changed.")
    print(f"Read-only pre-change backup retained at: {state.get('backup_directory', '(unknown)')}")


def show_plan(role_macs: dict[str, str] | None = None) -> None:
    print("READ-ONLY PLAN — no network or filesystem changes will be made.")
    if role_macs is None:
        print("Physical interface roles are not assumed. --prepare will inventory physical Ethernet interfaces and ask you to select management, switch side, and endpoint side.")
    else:
        mapping = validate_role_mapping(role_macs)
        print("Management interface: preserved; not configured or enslaved by this script.")
        print(f"switch0: permanent MAC {mapping['switch0']} -> pni-switch0 -> br0")
        print(f"edge0:   permanent MAC {mapping['edge0']} -> pni-edge0 -> br0")
    print("br0, switch0 and edge0: IPv4/IPv6 disabled; bridge STP disabled; VLAN filtering disabled.")
    print("All profiles will have autoconnect disabled. --prepare saves a root-only backup and only stages profiles; it does not activate the bridge.")
    print(f"--activate will refuse unless {CAPTURE_UNIT} is active, both links have carrier, forwarding is disabled, the management interface is identified, and --confirm-lab is supplied.")
    print("Packet capture/discovery is provided separately by pni-capture.service; this plan does not configure the laptop management profile or firewall and never activates the bridge.")


def _role_macs_from_args(args: argparse.Namespace) -> dict[str, str] | None:
    if args.switch_mac is None and args.edge_mac is None:
        return None
    if args.switch_mac is None or args.edge_mac is None:
        raise ValueError("Supply both --switch-mac and --edge-mac, or omit both to use interactive selection")
    return validate_role_mapping({"switch0": args.switch_mac, "edge0": args.edge_mac})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--plan", "--dry-run", dest="plan", action="store_true", help="show a read-only plan (default)")
    modes.add_argument("--preflight", action="store_true", help="read-only inventory and safety checks; prompts for roles if MACs are omitted")
    modes.add_argument("--prepare", "--interactive", dest="prepare", action="store_true", help="ask which interfaces are management/switch/endpoint, then offer to stage inactive profiles")
    modes.add_argument("--activate", action="store_true", help="activate the bridge for this boot only")
    modes.add_argument("--verify", action="store_true", help="verify active bridge membership and isolation")
    modes.add_argument("--rollback", action="store_true", help="deactivate bridge and remove only managed profiles")
    parser.add_argument("--switch-mac", help="verified permanent MAC for switch-side NIC (non-interactive mode)")
    parser.add_argument("--edge-mac", help="verified permanent MAC for endpoint-side NIC (non-interactive mode)")
    parser.add_argument("--management-iface", help="observed management interface; selected in the interactive role wizard otherwise")
    parser.add_argument("--confirm-mapping", action="store_true", help="confirm physical NIC labels match supplied permanent MAC assignments")
    parser.add_argument("--confirm-lab", action="store_true", help="explicitly confirm a controlled, non-production lab activation")
    args = parser.parse_args(argv)
    try:
        role_macs = _role_macs_from_args(args)
        if args.preflight:
            management_interface = args.management_iface
            if role_macs is None:
                management_interface, role_macs = prompt_role_mapping(discover_physical_interfaces())
                if args.management_iface and args.management_iface != management_interface:
                    raise SetupError(f"Selected management interface {management_interface} differs from --management-iface {args.management_iface}")
            inventory = _inventory(role_macs, management_interface)
            _check_prepare(inventory, role_macs)
            print("Read-only preflight passed.")
            print(f"Management interface: {inventory['management_interface']}")
            for role in ("switch0", "edge0"):
                print(f"{role}: {inventory['interfaces'][role]} carrier={inventory['carrier_by_role'][role]} active={inventory['active_by_role'][role] or 'no profile'}")
            print(f"Capture service active: {inventory['capture_active']}")
        elif args.prepare:
            if role_macs is None:
                _require_linux()
                _require_root()
                management_interface, role_macs = prompt_role_mapping(discover_physical_interfaces())
                if args.management_iface and args.management_iface != management_interface:
                    raise SetupError(f"Selected management interface {management_interface} differs from --management-iface {args.management_iface}")
                try:
                    answer = input("Type STAGE to save the backup and create inactive profiles (no link activation): ")
                except (EOFError, KeyboardInterrupt) as exc:
                    raise SetupCancelled("Staging cancelled; no changes made") from exc
                if answer.strip() != "STAGE":
                    print("Staging cancelled; no network or filesystem changes made.")
                    return 0
                prepare(role_macs, management_interface, True)
            else:
                if not args.confirm_mapping:
                    raise SetupError("Non-interactive profile staging requires --confirm-mapping after physically checking the labeled NICs")
                prepare(role_macs, args.management_iface, True)
        elif args.activate:
            state = _load_state()
            role_macs = role_macs or validate_role_mapping(state.get("role_macs", {}))
            activate(role_macs, args.confirm_lab, args.management_iface or state.get("management_interface"))
        elif args.verify:
            _require_linux()
            state = _load_state()
            role_macs = role_macs or validate_role_mapping(state.get("role_macs", {}))
            verify(role_macs, state, args.management_iface or state.get("management_interface"))
            print("Bridge membership, no-IP isolation, disabled forwarding and capture-service checks passed.")
        elif args.rollback:
            rollback()
        else:
            show_plan(role_macs)
    except SetupCancelled as exc:
        print(f"Cancelled: {exc}")
        return 0
    except (SetupError, ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
