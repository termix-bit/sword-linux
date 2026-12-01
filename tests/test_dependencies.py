"""Dependency map tests: distro/package-manager detection, status and install hints."""
import io
import unittest
from contextlib import redirect_stdout
from unittest import mock

from core import dependencies as dep
from core.platform_manager import DistroInfo, PackageManager


class DependencyTests(unittest.TestCase):
    def test_debian_family_including_antix_maps_to_apt(self):
        from core.platform_manager import detect_package_manager

        antix = DistroInfo(id="antix", id_like=("debian",), name="antiX", family="debian")
        which = lambda name: "/usr/bin/apt-get" if name == "apt-get" else None
        pm = detect_package_manager(antix, which)
        self.assertEqual((pm.name, pm.binary), ("apt", "apt-get"))

    def test_detect_uses_registry_and_survives_unknown_distro(self):
        with mock.patch("core.dependencies.detect_distro", return_value=DistroInfo(id="antix", family="debian")), \
             mock.patch("core.dependencies.detect_package_manager", return_value=PackageManager("apt", "apt-get")):
            self.assertEqual(dep.detect()["manager"], "apt")
        with mock.patch("core.dependencies.detect_distro", return_value=DistroInfo()), \
             mock.patch("core.dependencies.detect_package_manager", return_value=None):
            self.assertEqual(dep.detect()["manager"], "")
        self.assertEqual(dep.detect("dnf")["manager"], "dnf")

    def test_package_groups_and_manual_fallbacks(self):
        self.assertIn("python3-venv", dep.packages("apt", "bootstrap"))
        self.assertIn("git", dep.packages("dnf", "bootstrap"))
        self.assertEqual(dep.packages("apt", "bluetooth"), ["bluez", "util-linux"])
        self.assertIn("nmap", dep.packages("apt", "recommended"))
        self.assertIn("hping3", dep.packages("apt", "optional"))
        self.assertEqual(dep.packages("nonexistent", "bootstrap"), [])
        with self.assertRaises(ValueError):
            dep.packages("apt", "nonsense")
        self.assertIn("sudo apt install bluez util-linux", dep.MANUAL_INSTALL["bluetooth"]["apt"])

    def test_status_vocabulary_and_missing_fallback(self):
        with mock.patch("core.dependencies.tools.is_available", return_value=True):
            item = dep.status("nmap", "apt")
            self.assertEqual(item["status"], dep.READY)
        with mock.patch("core.dependencies.tools.is_available", return_value=False):
            missing = dep.status("ping", "apt")
            self.assertEqual(missing["status"], dep.MISSING)
            self.assertEqual(missing["hint"], "sudo apt install iputils-ping")
            # A recommended tool needing root is reported as requiring privilege, not missing.
            self.assertEqual(dep.status("nmap", "apt")["status"], dep.PRIVILEGE)
        self.assertEqual(len(dep.STATUSES), 4)

    def test_report_lists_missing_recommended(self):
        with mock.patch("core.dependencies.tools.is_available", return_value=False), \
             mock.patch("core.dependencies.detect", return_value={"manager": "apt", "family": "debian"}):
            data = dep.report("apt")
        self.assertIn("nmap", data["missing_recommended"])
        self.assertIn("rich", str(data["python"]))
        self.assertTrue(all(item["status"] != dep.READY for item in data["tools"]))

    def test_cli_is_machine_readable_and_safe(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(dep._cli(["packages", "apt", "bluetooth"]), 0)
        self.assertEqual(out.getvalue().split(), ["bluez", "util-linux"])
        out = io.StringIO()
        with redirect_stdout(out), mock.patch("core.dependencies.detect", return_value={
                "manager": "apt", "name": "Debian", "family": "debian"}):
            self.assertEqual(dep._cli(["check", "apt"]), 0)
        self.assertIn("READY", out.getvalue())
        self.assertEqual(dep._cli(["packages", "apt", "bad"]), 2)


if __name__ == "__main__":
    unittest.main()
