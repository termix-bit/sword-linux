"""Dependency inventory tests: mapping, statuses, architecture and install planning."""
import io
import unittest
from contextlib import redirect_stdout
from unittest import mock

from core import dependencies as dep
from core.platform_manager import DistroInfo, PackageManager


class DependencyTests(unittest.TestCase):
    def test_antix_is_debian_family_and_maps_to_apt(self):
        from core.platform_manager import detect_package_manager

        antix = DistroInfo(id="antix", id_like=("debian",), name="antiX", family="debian")
        pm = detect_package_manager(antix, lambda name: "/usr/bin/apt-get" if name == "apt-get" else None)
        self.assertEqual((pm.name, pm.binary), ("apt", "apt-get"))

    def test_detect_and_architecture(self):
        with mock.patch("core.dependencies.detect_distro", return_value=DistroInfo(id="antix", family="debian")), \
             mock.patch("core.dependencies.detect_package_manager", return_value=PackageManager("apt", "apt-get")):
            self.assertEqual(dep.detect()["manager"], "apt")
        with mock.patch("core.dependencies.detect_distro", return_value=DistroInfo()), \
             mock.patch("core.dependencies.detect_package_manager", return_value=None):
            self.assertEqual(dep.detect()["manager"], "")
        with mock.patch("core.dependencies.platform.machine", return_value="aarch64"):
            self.assertEqual(dep.machine_arch(), "aarch64")
        with mock.patch("core.dependencies.platform.machine", return_value="arm64"):
            self.assertEqual(dep.machine_arch(), "aarch64")

    def test_all_modules_have_complete_inventory(self):
        for module, keys in dep.SYSTEM_DEPENDENCIES.items():
            self.assertTrue(keys, module)
            for key in keys:
                spec = dep.tools.get_spec(key)
                self.assertTrue(spec.binaries, key)
                self.assertTrue(spec.source, key)
                self.assertIn(spec.group, ("recommended", "optional"))
        for spec in dep.tools.TOOLS:
            self.assertTrue(spec.source in ("repository", "official-release", "git", "venv", "system"))
            self.assertTrue(spec.description and spec.modules)

    def test_package_groups_and_manual_fallbacks(self):
        self.assertIn("python3-venv", dep.packages("apt", "bootstrap"))
        self.assertEqual(dep.packages("apt", "bluetooth"), ["bluez", "util-linux"])
        self.assertIn("nmap", dep.packages("apt", "recommended"))
        self.assertIn("hping3", dep.packages("apt", "optional"))
        self.assertEqual(dep.packages("nonexistent", "bootstrap"), [])
        with self.assertRaises(ValueError):
            dep.packages("apt", "nonsense")
        self.assertIn("sudo apt install bluez util-linux", dep.MANUAL_INSTALL["bluetooth"]["apt"])

    def test_status_categories(self):
        self.assertEqual(len(dep.STATUSES), 6)
        with mock.patch("core.dependencies.tools.is_available", return_value=True):
            self.assertEqual(dep.status("nmap")["status"], dep.READY)
            self.assertEqual(dep.status("kismet")["status"], dep.NOT_CONFIGURED)
        with mock.patch("core.dependencies.tools.is_available", return_value=False):
            self.assertEqual(dep.status("ping")["status"], dep.MISSING)
            self.assertEqual(dep.status("nmap")["status"], dep.PRIVILEGE)
        with mock.patch("core.dependencies.tools.is_available", return_value=False), \
             mock.patch("core.dependencies.machine_arch", return_value="riscv64"):
            self.assertEqual(dep.status("rustscan")["status"], dep.UNSUPPORTED)
        with mock.patch("core.dependencies.tools.is_available", return_value=True), \
             mock.patch("core.dependencies.adapters", return_value=[]):
            self.assertEqual(dep.status("bluetoothctl", hardware=True)["status"], dep.NO_HARDWARE)

    def test_install_plan_groups_by_method_and_skips_installed(self):
        with mock.patch("core.dependencies.tools.is_available", return_value=False):
            plan = dep.install_plan("apt", "optional")
        methods = {item["key"]: item["method"] for item in plan}
        self.assertEqual(methods.get("maigret"), "venv")
        self.assertEqual(methods.get("rustscan"), "official-release")
        self.assertEqual(methods.get("sqlmap"), "git")
        self.assertEqual(methods.get("exiftool"), "repository")
        with mock.patch("core.dependencies.tools.is_available", return_value=True):
            self.assertEqual(dep.install_plan("apt", "optional"), [])

    def test_full_plan_is_the_default_toolbox(self):
        with mock.patch("core.dependencies.tools.is_available", return_value=False):
            plan = dep.install_plan("apt", "full")
        keys = {item["key"] for item in plan}
        for expected in ("hping3", "rustscan", "sqlmap", "ffuf", "whatweb", "maigret",
                         "kismet", "exiftool", "bluetoothctl", "nmcli", "go", "cargo", "ruby"):
            self.assertIn(expected, keys)
        for support in ("systemctl", "sudo", "service", "sv", "rc-service"):
            self.assertNotIn(support, keys)

    def test_report_includes_every_dependency(self):
        with mock.patch("core.dependencies.tools.is_available", return_value=False), \
             mock.patch("core.dependencies.detect", return_value={"manager": "apt", "family": "debian"}):
            data = dep.report("apt")
        self.assertEqual(len(data["tools"]), len(dep.tools.TOOLS))
        self.assertIn("nmap", data["missing"])
        self.assertIn("rich", str(data["python"]))
        self.assertIn("wireless (Bluetooth)", data["modules"])

    def test_cli_is_machine_readable(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(dep._cli(["plan", "apt", "optional"]), 0)
        self.assertIn("|", out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out), mock.patch("core.dependencies.detect", return_value={
                "manager": "apt", "name": "Debian", "family": "debian"}):
            self.assertEqual(dep._cli(["check", "apt"]), 0)
        self.assertIn("READY", out.getvalue())
        self.assertEqual(dep._cli(["packages", "apt", "bad"]), 2)


if __name__ == "__main__":
    unittest.main()
