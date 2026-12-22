from pathlib import Path
import os
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class DeploymentPackageTests(unittest.TestCase):
    def read_artifact(self, relative_path):
        path = ROOT / relative_path
        self.assertTrue(path.is_file(), f"missing deployment artifact: {relative_path}")
        return path.read_text()

    def test_installer_supports_non_mutating_dry_run(self):
        installer = self.read_artifact("deploy/install.sh")
        self.assertIn("--dry-run", installer)
        self.assertIn("PNI_BIND", installer)
        self.assertIn("127.0.0.1", installer)

    def test_installer_bootstraps_missing_debian_os_dependencies(self):
        installer = self.read_artifact("deploy/install.sh")
        for required in ("apt-get update", "apt-get install", "python3-venv", "iproute2", "ethtool"):
            with self.subTest(required=required):
                self.assertIn(required, installer)

    def test_readme_documents_clone_install_and_safe_network_boundary(self):
        readme = self.read_artifact("README.md")
        self.assertIn("git clone", readme)
        self.assertIn("deploy/install.sh", readme)
        self.assertIn("Debian", readme)
        self.assertIn("does not activate the inspection bridge", readme.lower())
        self.assertNotRegex(readme, r"\b192\.168\.")
        self.assertNotRegex(readme, r"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b")

    def test_public_brand_is_link_inspector_with_legacy_runtime_names_documented(self):
        readme = self.read_artifact("README.md")
        self.assertTrue(readme.startswith("# Link Inspector\n"))
        self.assertIn("The public software name is Link Inspector.", readme)
        self.assertIn("remain unchanged for compatibility", readme)
        service = self.read_artifact("deploy/pi-network-inspector.service")
        capture = self.read_artifact("deploy/pni-capture.service")
        self.assertIn("Description=Link Inspector local web application", service)
        self.assertIn("Description=Link Inspector passive ingress capture and discovery", capture)

    def test_git_attributes_preserve_linux_script_line_endings(self):
        attributes = self.read_artifact(".gitattributes")
        self.assertIn("*.sh text eol=lf", attributes)
        self.assertIn("*.service text eol=lf", attributes)

    def test_gitignore_excludes_local_credentials_and_build_artifacts(self):
        ignore = self.read_artifact(".gitignore")
        for pattern in (".env*", "*.img.xz", "*.exe", "*.tar.gz", "__pycache__/"):
            with self.subTest(pattern=pattern):
                self.assertIn(pattern, ignore)
        self.assertIn("*_Step_by_Step_Setup.md", ignore)
        self.assertIn("*_Implementation_Specification.docx", ignore)

    def test_installer_validates_bind_address_and_python_venv(self):
        installer = self.read_artifact("deploy/install.sh")
        self.assertIn("ipaddress", installer)
        self.assertIn("python3-venv", installer)

    def test_service_runs_as_dedicated_user_and_uses_wsgi(self):
        service = self.read_artifact("deploy/pi-network-inspector.service")
        self.assertIn("User=pni", service)
        self.assertIn("gunicorn", service)
        self.assertIn("NoNewPrivileges=true", service)

    def test_uninstaller_preserves_database_by_default(self):
        uninstaller = self.read_artifact("deploy/uninstall.sh")
        self.assertIn("--purge-data", uninstaller)
        self.assertIn("/var/lib/pi-network-inspector", uninstaller)
        self.assertIn("saved records were preserved", uninstaller)

    def test_install_package_has_pinned_runtime_dependencies(self):
        requirements = self.read_artifact("requirements.txt")
        self.assertRegex(requirements, r"(?m)^Flask==[0-9.]+$")
        self.assertRegex(requirements, r"(?m)^gunicorn==[0-9.]+$")

    @unittest.skipIf(os.name == "nt", "Git Bash is hosted outside the Windows subprocess namespace; run installer dry-run directly")
    def test_capture_dry_run_reports_selected_interface_names_without_installing(self):
        result = subprocess.run(
            ["bash", "deploy/install.sh", "--dry-run", "--capture",
             "--switch-interface", "eth1", "--edge-interface", "eth2"],
            cwd=ROOT, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("pni-capture.service", result.stdout)
        self.assertIn("eth1", result.stdout)
        self.assertIn("eth2", result.stdout)
        self.assertIn("ethtool", result.stdout)
        self.assertIn("permanent MAC", result.stdout)

    def test_capture_service_has_only_raw_packet_capability(self):
        service = self.read_artifact("deploy/pni-capture.service")
        self.assertIn("User=pni", service)
        self.assertIn("AmbientCapabilities=CAP_NET_RAW", service)
        self.assertIn("CapabilityBoundingSet=CAP_NET_RAW", service)
        self.assertIn("NoNewPrivileges=true", service)

    @unittest.skipIf(os.name == "nt", "Git Bash is hosted outside the Windows subprocess namespace; run updater dry-run directly")
    def test_existing_install_capture_upgrade_dry_run_is_non_mutating(self):
        result = subprocess.run(
            ["bash", "deploy/upgrade_capture.sh", "--dry-run", "--capture",
             "--switch-interface", "eth1", "--edge-interface", "eth2"],
            cwd=ROOT, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("preserving the existing environment file, virtualenv, and database", result.stdout)
        self.assertIn("pni-capture.service", result.stdout)
        self.assertIn("create /var/lib/pi-network-inspector/live owned by pni", result.stdout)
        self.assertIn("will not change NetworkManager", result.stdout)

    def test_capture_installer_selects_interfaces_then_persists_permanent_macs(self):
        installer = self.read_artifact("deploy/install.sh")
        capture = self.read_artifact("pni_capture.py")
        selector = self.read_artifact("deploy/select_capture_interfaces.py")
        self.assertIn("select_capture_interfaces.py", installer)
        self.assertIn("--switch-interface", installer)
        self.assertIn("--edge-interface", installer)
        self.assertIn("--read-permanent-macs", installer)
        self.assertNotIn("--switch-mac", installer)
        self.assertIn("PNI_SWITCH_MAC=$SWITCH_MAC", installer)
        self.assertIn("resolve_interface_by_mac", capture)
        self.assertIn('[tool, "-P", path.name]', capture)
        self.assertIn("ethtool", selector)

    def test_adapter_reconfiguration_script_is_separate_and_has_dry_run(self):
        script = self.read_artifact("deploy/reconfigure_capture.sh")
        self.assertIn("--dry-run", script)
        self.assertIn("select_capture_interfaces.py", script)
        self.assertIn("--write-environment", script)
        self.assertIn("systemctl restart", script)

    @unittest.skipIf(os.name == "nt", "Git Bash is hosted outside the Windows subprocess namespace; run reconfiguration dry-run directly")
    def test_adapter_reconfiguration_dry_run_reports_service_only_changes(self):
        result = subprocess.run(
            ["bash", "deploy/reconfigure_capture.sh", "--dry-run",
             "--switch-interface", "eth1", "--edge-interface", "eth2"],
            cwd=ROOT, text=True, encoding="utf-8", errors="replace", capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("eth1", result.stdout)
        self.assertIn("eth2", result.stdout)
        self.assertIn("restart and verify pni-capture.service", result.stdout)
        self.assertIn("network settings will be changed", result.stdout)


if __name__ == "__main__":
    unittest.main()
