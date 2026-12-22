import json
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pni_capture import (
    CaptureDaemon, DiscoveryState, _atomic_write_json, _read_link_metrics, is_outgoing_packet,
    open_capture_socket, parse_frame, resolve_interface_by_mac, load_config,
)


def tlv(kind, value):
    return struct.pack(">H", (kind << 9) | len(value)) + value


def ethernet(source, destination, ethertype, payload):
    return bytes.fromhex(destination.replace(":", "")) + bytes.fromhex(source.replace(":", "")) + struct.pack(">H", ethertype) + payload


class CaptureParserTests(unittest.TestCase):
    def test_lldp_switch_ingress_extracts_identity_port_and_management_ip(self):
        switch_mac = "02:11:22:33:44:55"
        lldp = b"".join([
            tlv(1, b"\x04" + bytes.fromhex(switch_mac.replace(":", ""))),
            tlv(2, b"\x05Gi1/0/7"),
            tlv(3, struct.pack(">H", 120)),
            tlv(4, b"Patch panel uplink"),
            tlv(5, b"LAB-SWITCH-01"),
            tlv(6, b"ExampleOS Model-24"),
            tlv(8, b"\x05\x01\xc0\x00\x02\x01\x01\x00\x00\x00\x01\x00"),
            tlv(127, b"\x00\x80\xc2\x01\x00\x07"),
            tlv(0, b""),
        ])
        frame = ethernet(switch_mac, "01:80:c2:00:00:0e", 0x88CC, lldp)
        event = parse_frame(frame, "switch0", "2026-12-22T11:00:00Z")
        self.assertEqual(event["kind"], "switch")
        self.assertEqual(event["switch"]["protocol"], "LLDP")
        self.assertEqual(event["switch"]["name"], "LAB-SWITCH-01")
        self.assertEqual(event["switch"]["port_id"], "Gi1/0/7")
        self.assertEqual(event["switch"]["port_description"], "Patch panel uplink")
        self.assertEqual(event["switch"]["management_ip"], "192.0.2.1")
        self.assertEqual(event["switch"]["vlan"], 7)

    def test_local_lldp_name_does_not_replace_upstream_switch_identity(self):
        def lldp_frame(source_mac, name, description):
            payload = b"".join([
                tlv(1, b"\x04" + bytes.fromhex(source_mac.replace(":", ""))),
                tlv(2, b"\x05eth1"),
                tlv(3, struct.pack(">H", 120)),
                tlv(5, name.encode()),
                tlv(6, description.encode()),
                tlv(0, b""),
            ])
            return ethernet(source_mac, "01:80:c2:00:00:0e", 0x88CC, payload)

        switch_frame = lldp_frame("02:11:22:33:44:55", "rgts-prd-sw-01", "USW-Pro-24, 7.6.11.17272")
        local_frame = lldp_frame("02:aa:bb:cc:dd:ee", "pi-inspector", "Debian GNU/Linux 13 Linux 6.18")
        with patch("pni_capture.socket.gethostname", return_value="pi-inspector"):
            state = DiscoveryState()
            self.assertTrue(state.ingest("switch0", switch_frame, "2026-12-22T11:00:00Z"))
            self.assertFalse(state.ingest("switch0", local_frame, "2026-12-22T11:00:01Z"))
        self.assertEqual(state.snapshot()["switch"]["name"], "rgts-prd-sw-01")
        self.assertEqual(state.snapshot()["switch"]["model"], "USW-Pro-24, 7.6.11.17272")

    def test_local_switch_mac_lldp_is_ignored_even_with_other_name(self):
        local_mac = "02:aa:bb:cc:dd:ee"
        payload = b"".join([
            tlv(1, b"\x04" + bytes.fromhex(local_mac.replace(":", ""))),
            tlv(2, b"\x05eth1"),
            tlv(3, struct.pack(">H", 120)),
            tlv(5, b"other-name"),
            tlv(6, b"Debian GNU/Linux 13 Linux 6.18"),
            tlv(0, b""),
        ])
        frame = ethernet(local_mac, "01:80:c2:00:00:0e", 0x88CC, payload)
        state = DiscoveryState(local_macs={local_mac})
        self.assertFalse(state.ingest("switch0", frame, "2026-12-22T11:00:00Z"))
        self.assertEqual(state.snapshot()["switch"]["confidence"], "unknown")

    def test_switch_advertisement_is_ignored_on_endpoint_ingress(self):
        lldp = tlv(5, b"LAB-SWITCH") + tlv(0, b"")
        frame = ethernet("02:11:22:33:44:55", "01:80:c2:00:00:0e", 0x88CC, lldp)
        self.assertIsNone(parse_frame(frame, "edge0", "2026-12-22T11:00:00Z"))

    def test_cdp_switch_ingress_extracts_device_port_platform_vlan_and_management_ip(self):
        def cdp_tlv(kind, value):
            return struct.pack(">HH", kind, len(value) + 4) + value
        addresses = struct.pack(">I", 1) + b"\x01\x01\xcc" + struct.pack(">H", 4) + bytes([192, 0, 2, 1])
        cdp = b"\x02\xb4\x00\x00" + b"".join([
            cdp_tlv(1, b"LAB-CDP-SWITCH"),
            cdp_tlv(3, b"GigabitEthernet1/0/7"),
            cdp_tlv(6, b"Example Platform 24"),
            cdp_tlv(2, addresses),
            cdp_tlv(10, struct.pack(">H", 17)),
        ])
        snap = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00" + cdp
        frame = ethernet("02:11:22:33:44:55", "01:00:0c:cc:cc:cc", len(snap), snap)
        event = parse_frame(frame, "switch0", "2026-12-22T11:00:00Z")
        self.assertEqual(event["switch"]["protocol"], "CDP")
        self.assertEqual(event["switch"]["name"], "LAB-CDP-SWITCH")
        self.assertEqual(event["switch"]["port_id"], "GigabitEthernet1/0/7")
        self.assertEqual(event["switch"]["model"], "Example Platform 24")
        self.assertEqual(event["switch"]["management_ip"], "192.0.2.1")
        self.assertEqual(event["switch"]["vlan"], 17)

    def test_endpoint_ingress_learns_unicast_mac_and_arp_sender_ipv4(self):
        mac = "02:aa:bb:cc:dd:ee"
        arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1)
        arp += bytes.fromhex(mac.replace(":", "")) + bytes([192, 0, 2, 10])
        arp += bytes.fromhex("000000000000") + bytes([192, 0, 2, 1])
        frame = ethernet(mac, "ff:ff:ff:ff:ff:ff", 0x0806, arp)
        event = parse_frame(frame, "edge0", "2026-12-22T11:00:01Z")
        self.assertEqual(event["kind"], "endpoint")
        self.assertEqual(event["mac"], mac)
        self.assertEqual(event["ipv4"], ["192.0.2.10"])
        self.assertEqual(event["protocol"], "ARP")

    def test_dhcp_client_hostname_is_correlated_to_endpoint_mac(self):
        mac = "02:aa:bb:cc:dd:ee"
        options = b"\x35\x01\x01\x0c\x07host-01\xff"
        bootp = bytes(236) + b"\x63\x82\x53\x63" + options
        udp_length = 8 + len(bootp)
        udp = struct.pack(">HHHH", 68, 67, udp_length, 0) + bootp
        total_length = 20 + len(udp)
        ipv4_header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total_length, 0, 0, 64, 17, 0,
                                  bytes([0, 0, 0, 0]), bytes([255, 255, 255, 255]))
        frame = ethernet(mac, "ff:ff:ff:ff:ff:ff", 0x0800, ipv4_header + udp)
        event = parse_frame(frame, "edge0", "2026-12-22T11:00:01Z")
        self.assertEqual(event["mac"], mac)
        self.assertEqual(event["hostnames"], ["host-01"])
        self.assertEqual(event["protocol"], "DHCP")

    def test_multicast_source_and_malformed_frames_are_ignored(self):
        multicast_source = ethernet("01:00:5e:00:00:01", "ff:ff:ff:ff:ff:ff", 0x0800, b"short")
        self.assertIsNone(parse_frame(multicast_source, "edge0", "2026-12-22T11:00:02Z"))
        self.assertIsNone(parse_frame(b"short", "edge0", "2026-12-22T11:00:02Z"))

    def test_state_aggregates_multiple_endpoints_without_retaining_frames(self):
        state = DiscoveryState()
        for suffix, address in (("01", "192.0.2.10"), ("02", "192.0.2.11")):
            mac = f"02:aa:bb:cc:dd:{suffix}"
            arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1)
            arp += bytes.fromhex(mac.replace(":", "")) + bytes(map(int, address.split(".")))
            arp += bytes.fromhex("000000000000") + bytes([192, 0, 2, 1])
            state.ingest("edge0", ethernet(mac, "ff:ff:ff:ff:ff:ff", 0x0806, arp), "2026-12-22T11:00:03Z")
        snapshot = state.snapshot()
        self.assertEqual({row["mac"] for row in snapshot["endpoints"]}, {"02:aa:bb:cc:dd:01", "02:aa:bb:cc:dd:02"})
        self.assertNotIn("frame", str(snapshot).lower())
        self.assertNotIn("payload", str(snapshot).lower())

    def test_interface_resolution_uses_permanent_mac_after_interface_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            sysfs = Path(directory)
            for name in ("eth1", "eth2"):
                (sysfs / name / "device").mkdir(parents=True)

            def run(args):
                mac = "02:00:00:00:00:01" if args[-1] == "eth1" else "02:00:00:00:00:02"
                return subprocess.CompletedProcess(args, 0, f"Permanent address: {mac}\n", "")

            with patch("pni_capture._run", side_effect=run):
                self.assertEqual(resolve_interface_by_mac("02:00:00:00:00:02", sys_class_net=sysfs), "eth2")

    def test_capture_daemon_binds_resolved_names_and_filters_current_mac_addresses(self):
        class FakeSocket:
            def close(self):
                pass

        opened = []
        with tempfile.TemporaryDirectory() as directory:
            sysfs = Path(directory)
            for name, mac in (("eth1", "02:00:00:00:00:01"), ("eth2", "02:00:00:00:00:02")):
                path = sysfs / name
                (path / "device").mkdir(parents=True)
                (path / "address").write_text(mac)
            daemon = CaptureDaemon(
                {"switch0": "02:00:00:00:00:01", "edge0": "02:00:00:00:00:02"},
                state_path=sysfs / "state.json",
                reset_path=sysfs / "reset.request",
                sys_class_net=sysfs,
                resolver=lambda mac, **_kwargs: "eth1" if mac.endswith(":01") else "eth2",
                socket_factory=lambda interface: (opened.append(interface) or FakeSocket()),
            )
            daemon.start()
            self.assertEqual(daemon.interfaces, {"switch0": "eth1", "edge0": "eth2"})
            self.assertEqual(daemon.state._local_macs, {"02:00:00:00:00:01", "02:00:00:00:00:02"})
            daemon.close()
        self.assertEqual(opened, ["eth1", "eth2"])

    def test_link_metrics_report_carrier_speed_duplex_and_counters(self):
        with tempfile.TemporaryDirectory() as directory:
            net = Path(directory) / "eth1"
            stats = net / "statistics"
            stats.mkdir(parents=True)
            (net / "carrier").write_text("1\n")
            (net / "speed").write_text("1000\n")
            (net / "duplex").write_text("full\n")
            for key, value in {"rx_bytes": 100, "tx_bytes": 200, "rx_errors": 1, "tx_errors": 2}.items():
                (stats / key).write_text(f"{value}\n")
            metrics = _read_link_metrics("eth1", sys_class_net=Path(directory))
        self.assertEqual(metrics["carrier"], "up")
        self.assertEqual(metrics["speed_mbps"], 1000)
        self.assertEqual(metrics["duplex"], "full")
        self.assertEqual(metrics["rx_bytes"], 100)
        self.assertEqual(metrics["tx_errors"], 2)

    def test_state_publication_writes_only_json_metadata_atomically(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "live" / "state.json"
            snapshot = DiscoveryState().snapshot()
            _atomic_write_json(path, snapshot)
            self.assertEqual(json.loads(path.read_text()), snapshot)
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_runtime_state_records_ready_and_resolved_interface_names(self):
        state = DiscoveryState()
        state.set_runtime({"switch0": "eth1", "edge0": "eth2"}, "down")
        snapshot = state.snapshot()
        self.assertTrue(snapshot["capture"]["ready"])
        self.assertEqual(snapshot["capture"]["interfaces"], {"switch0": "eth1", "edge0": "eth2"})
        self.assertEqual(snapshot["bridge_state"], "down")
        self.assertEqual(snapshot["links"]["switch_side"]["interface"], "eth1")

    def test_capture_socket_is_bound_to_selected_interface(self):
        class FakeSocket:
            def __init__(self):
                self.bound = None
                self.blocking = True
            def setblocking(self, value):
                self.blocking = value
            def bind(self, address):
                self.bound = address
            def close(self):
                pass

        fake = FakeSocket()
        with patch("pni_capture.socket.socket", return_value=fake), \
                patch.object(__import__("pni_capture").socket, "AF_PACKET", 17, create=True), \
                patch.object(__import__("pni_capture").socket, "SOCK_RAW", 3):
            result = open_capture_socket("eth1")
        self.assertIs(result, fake)
        self.assertEqual(fake.bound, ("eth1", 0))
        self.assertFalse(fake.blocking)

    def test_outgoing_packets_are_excluded(self):
        self.assertTrue(is_outgoing_packet(("eth1", 0x0800, 4, 1, b"")))
        self.assertFalse(is_outgoing_packet(("eth1", 0x0800, 0, 1, b"")))

    def test_capture_daemon_processes_only_ingress_frames_and_publishes_metadata(self):
        class FakeSocket:
            def __init__(self, reads):
                self.reads = list(reads)
                self.closed = False
            def recvfrom(self, _size):
                if self.reads:
                    return self.reads.pop(0)
                raise TimeoutError
            def close(self):
                self.closed = True

        endpoint_mac = "02:aa:bb:cc:dd:ee"
        arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1)
        arp += bytes.fromhex(endpoint_mac.replace(":", "")) + bytes([192, 0, 2, 10])
        arp += bytes.fromhex("000000000000") + bytes([192, 0, 2, 1])
        frame = ethernet(endpoint_mac, "ff:ff:ff:ff:ff:ff", 0x0806, arp)
        outgoing_mac = "02:aa:bb:cc:dd:ef"
        outgoing_arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1)
        outgoing_arp += bytes.fromhex(outgoing_mac.replace(":", "")) + bytes([192, 0, 2, 11])
        outgoing_arp += bytes.fromhex("000000000000") + bytes([192, 0, 2, 1])
        outgoing_frame = ethernet(outgoing_mac, "ff:ff:ff:ff:ff:ff", 0x0806, outgoing_arp)
        edge_socket = FakeSocket([
            (frame, ("eth2", 0x0806, 0, 1, b"")),
            (outgoing_frame, ("eth2", 0x0806, 4, 1, b"")),
        ])
        switch_socket = FakeSocket([])
        sockets = {"eth1": switch_socket, "eth2": edge_socket}
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.json"
            daemon = CaptureDaemon(
                {"switch0": "02:00:00:00:00:01", "edge0": "02:00:00:00:00:02"},
                state_path=state_path,
                reset_path=Path(directory) / "reset.request",
                sys_class_net=Path(directory),
                resolver=lambda mac, **_kwargs: "eth1" if mac.endswith(":01") else "eth2",
                socket_factory=lambda interface: sockets[interface],
                select_fn=lambda readers, _writers, _errors, _timeout: (readers, [], []),
            )
            daemon.start()
            daemon.poll_once(0)
            published = json.loads(state_path.read_text())
            daemon.close()
        self.assertEqual([row["mac"] for row in published["endpoints"]], [endpoint_mac])
        self.assertEqual(edge_socket.reads, [])
        self.assertTrue(published["capture"]["ready"])
        self.assertTrue(edge_socket.closed)
        self.assertTrue(switch_socket.closed)

    def test_capture_config_requires_distinct_valid_permanent_macs(self):
        mapping, state_path, reset_path = load_config({
            "PNI_SWITCH_MAC": "02:00:00:00:00:01",
            "PNI_EDGE_MAC": "02:00:00:00:00:02",
            "PNI_LIVE_STATE_PATH": "/tmp/pni/state.json",
            "PNI_RESET_PATH": "/tmp/pni/reset.request",
        })
        self.assertEqual(mapping["switch0"], "02:00:00:00:00:01")
        self.assertEqual(mapping["edge0"], "02:00:00:00:00:02")
        self.assertEqual(state_path, Path("/tmp/pni/state.json"))
        self.assertEqual(reset_path, Path("/tmp/pni/reset.request"))
        with self.assertRaises(ValueError):
            load_config({"PNI_SWITCH_MAC": "bad", "PNI_EDGE_MAC": "02:00:00:00:00:02"})
        with self.assertRaises(ValueError):
            load_config({"PNI_SWITCH_MAC": "02:00:00:00:00:01", "PNI_EDGE_MAC": "02:00:00:00:00:01"})


if __name__ == "__main__":
    unittest.main()
