import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "deploy" / "network_setup.py"


def load_module(test_case):
    test_case.assertTrue(MODULE_PATH.is_file(), "network_setup.py has not been implemented yet")
    spec = importlib.util.spec_from_file_location("pni_network_setup", MODULE_PATH)
    test_case.assertIsNotNone(spec)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class NetworkSetupPlanTests(unittest.TestCase):
    def test_profiles_bind_usb_roles_by_mac_and_have_no_ip_or_autoconnect(self):
        module = load_module(self)
        mapping = {
            "switch0": "02:00:00:00:00:01",
            "edge0": "02:00:00:00:00:02",
        }
        profiles = module.build_profiles(mapping)
        self.assertEqual(set(profiles), {"pni-br0.nmconnection", "pni-switch0.nmconnection", "pni-edge0.nmconnection"})

        bridge = profiles["pni-br0.nmconnection"]
        self.assertIn("type=bridge", bridge)
        self.assertIn("interface-name=br0", bridge)
        self.assertIn("autoconnect=false", bridge)
        self.assertIn("autoconnect-ports=0", bridge)
        self.assertIn("stp=false", bridge)
        self.assertIn("vlan-filtering=false", bridge)
        self.assertIn("method=disabled", bridge)

        switch = profiles["pni-switch0.nmconnection"]
        edge = profiles["pni-edge0.nmconnection"]
        self.assertIn("controller=br0", switch)
        self.assertIn("port-type=bridge", switch)
        self.assertIn("type=802-3-ethernet", switch)
        self.assertIn("[ethernet]", switch)
        self.assertIn("mac-address=02:00:00:00:00:01", switch)
        self.assertIn("controller=br0", edge)
        self.assertIn("mac-address=02:00:00:00:00:02", edge)
        for profile in (switch, edge):
            self.assertIn("autoconnect=false", profile)
            self.assertIn("method=disabled", profile)
            self.assertNotIn("interface-name=eth", profile)
            self.assertNotIn("192.168.", profile)

    def test_duplicate_or_malformed_role_macs_are_rejected(self):
        module = load_module(self)
        with self.assertRaises(ValueError):
            module.build_profiles({"switch0": "02:00:00:00:00:01", "edge0": "02:00:00:00:00:01"})
        with self.assertRaises(ValueError):
            module.build_profiles({"switch0": "eth1", "edge0": "02:00:00:00:00:02"})
        with self.assertRaises(ValueError):
            module.build_profiles({"switch0": "02:00:00:00:00:01"})

    def test_activation_is_blocked_without_capture_or_link_or_disabled_forwarding(self):
        module = load_module(self)
        blockers = module.activation_blockers(
            capture_active=False,
            carrier_by_role={"switch0": False, "edge0": False},
            ipv4_forwarding=0,
            ipv6_forwarding=0,
            management_interface="eth0",
            interface_by_role={"switch0": "eth1", "edge0": "eth2"},
        )
        self.assertTrue(any("capture" in item.lower() for item in blockers))
        self.assertTrue(any("carrier" in item.lower() for item in blockers))
        self.assertEqual(len(blockers), 3)

    def test_activation_preflight_accepts_only_ready_isolated_roles(self):
        module = load_module(self)
        blockers = module.activation_blockers(
            capture_active=True,
            carrier_by_role={"switch0": True, "edge0": True},
            ipv4_forwarding=0,
            ipv6_forwarding=0,
            management_interface="eth0",
            interface_by_role={"switch0": "eth1", "edge0": "eth2"},
        )
        self.assertEqual(blockers, [])

    def test_activation_is_blocked_when_management_path_is_unidentified(self):
        module = load_module(self)
        blockers = module.activation_blockers(
            capture_active=True,
            carrier_by_role={"switch0": True, "edge0": True},
            ipv4_forwarding=0,
            ipv6_forwarding=0,
            management_interface=None,
            interface_by_role={"switch0": "eth1", "edge0": "eth2"},
        )
        self.assertTrue(any("management" in item.lower() for item in blockers))

    def test_activation_is_blocked_when_any_forwarding_is_enabled(self):
        module = load_module(self)
        blockers = module.activation_blockers(
            capture_active=True,
            carrier_by_role={"switch0": True, "edge0": True},
            ipv4_forwarding=1,
            ipv6_forwarding=0,
            management_interface="eth0",
            interface_by_role={"switch0": "eth1", "edge0": "eth2"},
        )
        self.assertTrue(any("ipv4 forwarding" in item.lower() for item in blockers))

    def test_dry_run_alias_prints_plan_without_live_network_access(self):
        result = subprocess.run(
            [sys.executable, str(MODULE_PATH), "--dry-run"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("READ-ONLY PLAN", result.stdout)

    def test_prepare_requires_explicit_confirmation_of_labeled_roles(self):
        module = load_module(self)
        from contextlib import redirect_stderr
        from io import StringIO
        errors = StringIO()
        with redirect_stderr(errors):
            result = module.main(["--prepare", "--switch-mac", "02:00:00:00:00:01", "--edge-mac", "02:00:00:00:00:02"])
        self.assertEqual(result, 1)
        self.assertIn("--confirm-mapping", errors.getvalue())

    def test_default_route_parser_collects_ipv4_and_ipv6_devices(self):
        module = load_module(self)
        self.assertTrue(hasattr(module, "parse_default_route_devices"))
        devices = module.parse_default_route_devices([
            "default via 192.168.40.1 dev eth0 proto dhcp metric 100",
            "default via fe80::1 dev wlan0 proto ra metric 600",
        ])
        self.assertEqual(devices, {"eth0", "wlan0"})

    def test_default_cli_prints_a_read_only_plan(self):
        module = load_module(self)
        from contextlib import redirect_stdout
        from io import StringIO
        output = StringIO()
        with redirect_stdout(output):
            result = module.main([])
        self.assertEqual(result, 0)
        self.assertIn("READ-ONLY PLAN", output.getvalue())
        self.assertIn("pni-capture.service", output.getvalue())

    def test_activation_refuses_a_tampered_profile_before_nmcli_up(self):
        module = load_module(self)
        mapping = {
            "switch0": "02:00:00:00:00:01",
            "edge0": "02:00:00:00:00:02",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nm_dir = root / "system-connections"
            state_file = root / "state.json"
            profiles = module.build_profiles(mapping)
            files = module.write_profiles(nm_dir, profiles)
            profile_ids = {name: module._extract_uuid(content) for name, content in profiles.items()}
            profile_hashes = {name: hashlib.sha256(content.encode()).hexdigest() for name, content in profiles.items()}
            state_file.write_text(json.dumps({
                "version": 1,
                "profiles": profile_ids,
                "profile_sha256": profile_hashes,
                "role_macs": mapping,
                "mapping_confirmed": True,
            }))
            target = nm_dir / "pni-switch0.nmconnection"
            target.write_text(target.read_text().replace("controller=br0", "controller=eth0"))
            inventory = {
                "capture_active": True,
                "carrier_by_role": {"switch0": True, "edge0": True},
                "ipv4_forwarding": 0,
                "ipv6_forwarding": 0,
                "management_interface": "eth0",
                "interfaces": {"switch0": "eth1", "edge0": "eth2"},
                "connection_names": set(module.PROFILE_IDS),
            }
            run = unittest.mock.Mock(return_value=subprocess.CompletedProcess([], 0, "", ""))
            with patch.object(module, "NETWORK_MANAGER_DIR", nm_dir), \
                    patch.object(module, "STATE_FILE", state_file), \
                    patch.object(module, "_require_linux"), \
                    patch.object(module, "_require_root"), \
                    patch.object(module, "_inventory", return_value=inventory), \
                    patch.object(module, "_run", run), \
                    patch.object(module, "verify"):
                with self.assertRaises(module.SetupError):
                    module.activate(mapping, True, "eth0")
                self.assertFalse(any(call.args[0][1:4] == ["connection", "up", "uuid"] for call in run.call_args_list))

    def test_activation_raises_bridge_and_both_ports_before_verification(self):
        module = load_module(self)
        mapping = {"switch0": "02:00:00:00:00:01", "edge0": "02:00:00:00:00:02"}
        profiles = module.build_profiles(mapping)
        profile_ids = {name: module._extract_uuid(content) for name, content in profiles.items()}
        with tempfile.TemporaryDirectory() as directory:
            nm_dir = Path(directory)
            module.write_profiles(nm_dir, profiles)
            state = {
                "version": 1,
                "profiles": profile_ids,
                "profile_sha256": {name: module._profile_sha256(content) for name, content in profiles.items()},
                "role_macs": mapping,
                "mapping_confirmed": True,
                "management_interface": "eth0",
            }
            inventory = {
                "capture_active": True,
                "carrier_by_role": {"switch0": True, "edge0": True},
                "ipv4_forwarding": 0,
                "ipv6_forwarding": 0,
                "management_interface": "eth0",
                "interfaces": {"switch0": "eth1", "edge0": "eth2"},
                "connection_names": set(module.PROFILE_IDS),
            }
            commands = []

            def run(args, **kwargs):
                commands.append(args)
                return subprocess.CompletedProcess(args, 0, "", "")

            with (
                patch.object(module, "NETWORK_MANAGER_DIR", nm_dir),
                patch.object(module, "_load_state", return_value=state),
                patch.object(module, "_require_linux"),
                patch.object(module, "_require_root"),
                patch.object(module, "_inventory", return_value=inventory),
                patch.object(module, "_run", side_effect=run),
                patch.object(module, "verify"),
            ):
                module.activate(mapping, True)

        up_commands = [command for command in commands if command[:3] == ["nmcli", "connection", "up"]]
        self.assertEqual([command[-1] for command in up_commands], [
            profile_ids["pni-br0.nmconnection"],
            profile_ids["pni-switch0.nmconnection"],
            profile_ids["pni-edge0.nmconnection"],
        ])

    def test_malformed_manifest_is_rejected_without_traceback(self):
        module = load_module(self)
        with tempfile.TemporaryDirectory() as directory:
            state_file = Path(directory) / "state.json"
            state_file.write_text(json.dumps({"version": 1, "profiles": None}))
            with patch.object(module, "STATE_FILE", state_file):
                with self.assertRaises(module.SetupError):
                    module._load_state()

    def test_rollback_preserves_manifest_and_profiles_if_nmcli_delete_fails(self):
        module = load_module(self)
        mapping = {
            "switch0": "02:00:00:00:00:01",
            "edge0": "02:00:00:00:00:02",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nm_dir = root / "system-connections"
            state_root = root / "state"
            state_root.mkdir()
            state_file = state_root / "state.json"
            profiles = module.build_profiles(mapping)
            files = module.write_profiles(nm_dir, profiles)
            profile_ids = {name: module._extract_uuid(content) for name, content in profiles.items()}
            state_file.write_text(json.dumps({
                "version": 1,
                "profiles": profile_ids,
                "profile_sha256": {name: hashlib.sha256(content.encode()).hexdigest() for name, content in profiles.items()},
                "role_macs": mapping,
                "mapping_confirmed": True,
                "backup_directory": str(root / "backup"),
            }))

            seen_commands = []

            def fail_delete(args, **kwargs):
                seen_commands.append(args)
                if args == ["nmcli", "-g", "UUID", "connection", "show"]:
                    return subprocess.CompletedProcess(args, 0, "\n".join(profile_ids.values()), "")
                if args[:4] == ["nmcli", "connection", "delete", "uuid"]:
                    return subprocess.CompletedProcess(args, 1, "", "simulated delete failure")
                return subprocess.CompletedProcess(args, 0, "", "")

            with patch.object(module, "NETWORK_MANAGER_DIR", nm_dir), \
                    patch.object(module, "STATE_ROOT", state_root), \
                    patch.object(module, "STATE_FILE", state_file), \
                    patch.object(module, "_require_linux"), \
                    patch.object(module, "_require_root"), \
                    patch.object(module, "_run", side_effect=fail_delete):
                with self.assertRaises(module.SetupError):
                    module.rollback()
                self.assertTrue(state_file.exists())
                self.assertTrue(all(path.exists() for path in files))
            down_uuids = {command[-1] for command in seen_commands if command[:3] == ["nmcli", "connection", "down"]}
            self.assertEqual(down_uuids, set(profile_ids.values()))

    def test_profile_writer_refuses_to_overwrite_existing_files(self):
        module = load_module(self)
        profiles = module.build_profiles({
            "switch0": "02:00:00:00:00:01",
            "edge0": "02:00:00:00:00:02",
        })
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "pni-br0.nmconnection"
            target.write_text("keep-existing")
            with self.assertRaises(FileExistsError):
                module.write_profiles(Path(directory), profiles)
            self.assertEqual(target.read_text(), "keep-existing")


class InteractiveRoleSelectionTests(unittest.TestCase):
    def setUp(self):
        self.module = load_module(self)
        self.interfaces = [
            {"name": "eth0", "permanent_mac": "b8:27:eb:11:22:33", "driver": "genet", "carrier": True,
             "active_connection": "wired-admin", "default_route": True, "addresses": ["192.0.2.129/24"]},
            {"name": "eth1", "permanent_mac": "02:00:00:00:00:01", "driver": "r8152", "carrier": False,
             "active_connection": None, "default_route": False, "addresses": []},
            {"name": "eth2", "permanent_mac": "02:00:00:00:00:02", "driver": "ax88179_178a", "carrier": False,
             "active_connection": None, "default_route": False, "addresses": []},
        ]

    def test_inventory_lists_only_physical_ethernet_and_includes_route_driver_and_addresses(self):
        with tempfile.TemporaryDirectory() as directory:
            net = Path(directory)
            adapters = {
                "eth0": ("b8:27:eb:11:22:33", "genet"),
                "eth1": ("02:00:00:00:00:01", "r8152"),
                "eth2": ("02:00:00:00:00:02", "ax88179_178a"),
            }
            for name in adapters:
                path = net / name
                (path / "device").mkdir(parents=True)
                (path / "type").write_text("1\n")
            wifi = net / "wlan0"
            (wifi / "device").mkdir(parents=True)
            (wifi / "wireless").mkdir()
            (wifi / "type").write_text("1\n")

            def run(args, **kwargs):
                name = args[-1]
                if args[:2] == ["ethtool", "-P"]:
                    stdout = f"Permanent address: {adapters[name][0]}\n"
                elif args[:2] == ["ethtool", "-i"]:
                    stdout = f"driver: {adapters[name][1]}\n"
                else:
                    stdout = f"2: {name} inet 192.0.2.129/24 scope global {name}\n" if name == "eth0" else ""
                return subprocess.CompletedProcess(args, 0, stdout, "")

            with (
                patch.object(self.module, "SYS_CLASS_NET", net),
                patch.object(self.module, "_require_linux"),
                patch.object(self.module.shutil, "which", return_value="/usr/sbin/tool"),
                patch.object(self.module, "_default_route_devices", return_value={"eth0"}),
                patch.object(self.module, "_carrier", side_effect=lambda name: name == "eth0"),
                patch.object(self.module, "_active_connection", side_effect=lambda name: "admin" if name == "eth0" else None),
                patch.object(self.module, "_run", side_effect=run),
            ):
                rows = self.module.discover_physical_interfaces()

        self.assertEqual([row["name"] for row in rows], ["eth0", "eth1", "eth2"])
        self.assertEqual(rows[0]["driver"], "genet")
        self.assertTrue(rows[0]["default_route"])
        self.assertEqual(rows[0]["addresses"], ["192.0.2.129/24"])

    def test_prompt_maps_user_selected_interfaces_to_management_and_bridge_roles(self):
        answers = iter(["1", "2", "3", "CONFIRM"])
        output = []
        management, mapping = self.module.prompt_role_mapping(
            self.interfaces, input_fn=lambda prompt: next(answers), output_fn=output.append
        )
        self.assertEqual(management, "eth0")
        self.assertEqual(mapping, {"switch0": "02:00:00:00:00:01", "edge0": "02:00:00:00:00:02"})
        self.assertTrue(any("management" in line.lower() for line in output))
        self.assertTrue(any("switch" in line.lower() for line in output))
        self.assertTrue(any("endpoint" in line.lower() for line in output))

    def test_prompt_rejects_reusing_one_interface_for_two_roles(self):
        answers = iter(["1", "1", "2", "3", "CONFIRM"])
        output = []
        management, mapping = self.module.prompt_role_mapping(
            self.interfaces, input_fn=lambda prompt: next(answers), output_fn=output.append
        )
        self.assertEqual(management, "eth0")
        self.assertEqual(set(mapping.values()), {"02:00:00:00:00:01", "02:00:00:00:00:02"})
        self.assertTrue(any("already assigned" in line.lower() for line in output))

    def test_prompt_cancellation_does_not_return_a_mapping(self):
        answers = iter(["1", "2", "3", "no"])
        with self.assertRaises(self.module.SetupCancelled):
            self.module.prompt_role_mapping(self.interfaces, input_fn=lambda prompt: next(answers), output_fn=lambda line: None)

    def test_interactive_prepare_decline_does_not_stage_profiles(self):
        with patch("builtins.input", side_effect=["no"]), \
                patch.object(self.module, "_require_linux"), patch.object(self.module, "_require_root"), \
                patch.object(self.module, "discover_physical_interfaces", return_value=self.interfaces), \
                patch.object(self.module, "prompt_role_mapping", return_value=("eth0", {
                    "switch0": "02:00:00:00:00:01", "edge0": "02:00:00:00:00:02"})), \
                patch.object(self.module, "prepare") as prepare:
            result = self.module.main(["--interactive"])
        self.assertEqual(result, 0)
        prepare.assert_not_called()


if __name__ == "__main__":
    unittest.main()
