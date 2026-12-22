import subprocess
import tempfile
import unittest
from pathlib import Path

from deploy.select_capture_interfaces import (
    InterfaceInfo,
    SelectionError,
    inventory_interfaces,
    read_permanent_mac,
    read_permanent_macs,
    render_capture_environment,
    select_interfaces,
    validate_selection,
    write_capture_environment,
)


class CaptureInterfaceSelectionTests(unittest.TestCase):
    def test_inventory_lists_physical_interfaces_and_marks_management_path_unselectable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("eth0", "eth1", "eth2"):
                interface = root / name
                (interface / "device" / "driver").mkdir(parents=True)
                (interface / "carrier").write_text("1")
            outputs = {
                ("ip", "-o", "address", "show"):
                    "1: lo inet 127.0.0.1/8 scope host lo\n"
                    "2: eth0 inet 192.0.2.10/24 scope global eth0\n"
                    "3: eth1 inet6 fe80::1/64 scope link eth1\n",
                ("ip", "-o", "route", "show", "default"): "default via 192.0.2.1 dev eth0\n",
                ("ip", "-6", "-o", "route", "show", "default"): "",
            }

            def run(args):
                key = tuple(args)
                return subprocess.CompletedProcess(args, 0, outputs[key], "")

            inventory = inventory_interfaces(sys_class_net=root, runner=run)

        self.assertEqual([item.name for item in inventory], ["eth0", "eth1", "eth2"])
        self.assertFalse(inventory[0].selectable)
        self.assertTrue(inventory[0].has_global_address)
        self.assertTrue(inventory[0].default_route)
        self.assertTrue(inventory[1].selectable)
        self.assertTrue(inventory[2].selectable)

    def test_selection_assigns_two_distinct_user_chosen_interfaces(self):
        inventory = [
            InterfaceInfo("eth1", "r8152", "up", False, False),
            InterfaceInfo("eth2", "ax88179", "up", False, False),
        ]
        answers = iter(("1", "1"))
        output = []

        selected = select_interfaces(inventory, input_fn=lambda _prompt: next(answers), output_fn=output.append)

        self.assertEqual(selected, {"switch0": "eth1", "edge0": "eth2"})
        self.assertTrue(any("switch-facing" in line for line in output))
        self.assertTrue(any("device-side" in line for line in output))

    def test_explicit_selection_rejects_management_or_duplicate_interfaces(self):
        inventory = [
            InterfaceInfo("eth0", "genet", "up", True, True),
            InterfaceInfo("eth1", "r8152", "up", False, False),
            InterfaceInfo("eth2", "ax88179", "up", False, False),
        ]
        with self.assertRaises(SelectionError):
            validate_selection("eth0", "eth1", inventory)
        with self.assertRaises(SelectionError):
            validate_selection("eth1", "eth1", inventory)

    def test_reads_permanent_mac_from_each_selected_interface(self):
        calls = []

        def run(args):
            calls.append(args)
            return subprocess.CompletedProcess(args, 0, "Permanent address: 02:00:00:00:00:01\n", "")

        self.assertEqual(read_permanent_mac("eth1", runner=run), "02:00:00:00:00:01")
        self.assertEqual(calls, [["ethtool", "-P", "eth1"]])

    def test_selected_interfaces_map_to_their_own_role_permanent_macs(self):
        calls = []

        def run(args):
            calls.append(args)
            address = "01" if args[-1] == "eth1" else "02"
            return subprocess.CompletedProcess(args, 0, f"Permanent address: 02:00:00:00:00:{address}\n", "")

        mapping = read_permanent_macs("eth1", "eth2", runner=run)

        self.assertEqual(mapping, {"switch0": "02:00:00:00:00:01", "edge0": "02:00:00:00:00:02"})
        self.assertEqual([call[-1] for call in calls], ["eth1", "eth2"])

    def test_writes_role_mapping_read_from_selected_interfaces(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "capture.env"
            source = Path(directory) / "existing.env"
            source.write_text("PNI_CUSTOM=keep\nPNI_SWITCH_INTERFACE=eth1\nPNI_EDGE_INTERFACE=eth2\n")

            def run(args):
                address = "01" if args[-1] == "eth1" else "02"
                return subprocess.CompletedProcess(args, 0, f"Permanent address: 02:00:00:00:00:{address}\n", "")

            mapping = write_capture_environment(
                target,
                source,
                "eth1",
                "eth2",
                "/var/lib/pi-network-inspector/live/state.json",
                "/var/lib/pi-network-inspector/live/reset.request",
                runner=run,
            )
            saved = target.read_text()

        self.assertEqual(mapping, {"switch0": "02:00:00:00:00:01", "edge0": "02:00:00:00:00:02"})
        self.assertIn("PNI_CUSTOM=keep", saved)
        self.assertIn("PNI_SWITCH_MAC=02:00:00:00:00:01", saved)
        self.assertIn("PNI_EDGE_MAC=02:00:00:00:00:02", saved)
        self.assertNotIn("PNI_SWITCH_INTERFACE=", saved)

    def test_rejects_missing_or_zero_permanent_mac(self):
        def run(args):
            return subprocess.CompletedProcess(args, 0, "Permanent address: 00:00:00:00:00:00\n", "")

        with self.assertRaises(SelectionError):
            read_permanent_mac("eth1", runner=run)

    def test_capture_environment_replaces_role_names_with_saved_permanent_macs(self):
        existing = "# preserved\nPNI_CUSTOM=value\nPNI_SWITCH_INTERFACE=eth1\nPNI_EDGE_INTERFACE=eth2\n"
        rendered = render_capture_environment(
            existing,
            "02:00:00:00:00:01",
            "02:00:00:00:00:02",
            "/var/lib/pi-network-inspector/live/state.json",
            "/var/lib/pi-network-inspector/live/reset.request",
        )
        self.assertIn("# preserved", rendered)
        self.assertIn("PNI_CUSTOM=value", rendered)
        self.assertIn("PNI_SWITCH_MAC=02:00:00:00:00:01", rendered)
        self.assertIn("PNI_EDGE_MAC=02:00:00:00:00:02", rendered)
        self.assertNotIn("PNI_SWITCH_INTERFACE=", rendered)


if __name__ == "__main__":
    unittest.main()
