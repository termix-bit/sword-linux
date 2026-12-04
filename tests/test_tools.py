import os
import sys
import unittest
from unittest import mock

from core import tools
from tests.helpers import SwordTestCase, make_fake_bin, write_file


class ToolRegistryTests(SwordTestCase):
    def test_registry_is_consistent(self):
        keys = [t.key for t in tools.TOOLS]
        self.assertEqual(len(keys), len(set(keys)))
        for t in tools.TOOLS:
            self.assertIn(t.group, ("recommended", "optional"))
            self.assertTrue(t.binaries)
            self.assertTrue(set(t.packages) <= set(tools.MANAGERS))
            if t.auto_install is False:
                self.assertTrue(t.manual or t.packages, t.key)

    def test_support_tools_are_never_auto_installed(self):
        # Toolbox utilities are installed by default; only init/sudo support tools are not.
        for key in ("systemctl", "sudo", "service", "sv", "rc-service"):
            self.assertFalse(tools.get_spec(key).auto_install)
            for manager in ("apt", "dnf", "pacman"):
                for group in ("recommended", "optional"):
                    self.assertNotIn(tools.get_spec(key).packages.get(manager, "<none>"), tools.packages_for(manager, group))

    def test_package_lists(self):
        apt = tools.packages_for("apt", "recommended")
        for pkg in ("nmap", "curl", "whois", "iputils-ping", "traceroute", "dnsutils", "iw", "iproute2", "xdg-utils", "binutils"):
            self.assertIn(pkg, apt)
        self.assertEqual(len(apt), len(set(apt)))  # dnsutils only once
        self.assertIn("hping3", tools.packages_for("apt", "optional"))
        self.assertIn("bind-utils", tools.packages_for("dnf", "recommended"))
        self.assertIn("bind", tools.packages_for("pacman", "recommended"))

    def test_hints(self):
        nmap = tools.get_spec("nmap")
        self.assertEqual(tools.install_hint_for(nmap, "apt"), "sudo apt install nmap")
        self.assertEqual(tools.install_hint_for(nmap, "dnf"), "sudo dnf install nmap")
        self.assertEqual(tools.install_hint_for(nmap, "pacman"), "sudo pacman -S nmap")
        self.assertEqual(tools.install_hint_for(nmap, "pkg"), "pkg install nmap")
        self.assertIn("cargo", tools.install_hint_for(tools.get_spec("rustscan"), "apt"))
        with self.assertRaises(ValueError):
            tools.get_spec("nope")

    def test_binary_lookup_and_availability(self):
        self.assertEqual(tools.key_for_binary("/usr/bin/nmap"), "nmap")
        self.assertEqual(tools.key_for_binary("tracepath"), "traceroute")
        self.assertIsNone(tools.key_for_binary("unknown"))
        directory = os.path.join(self.tmp, "bin")
        make_fake_bin(directory, "nmap", "echo")
        with mock.patch.dict(os.environ, {"PATH": directory}):
            self.assertTrue(tools.is_available("nmap"))
            self.assertEqual(tools.find_tool("nmap"), os.path.join(directory, "nmap"))
            self.assertFalse(tools.is_available("hping3"))
            self.assertEqual(tools.status("hping3", "apt").hint, "sudo apt install hping3")
            self.assertEqual(tools.status("nmap").hint, "")

    def test_tracepath_counts_as_traceroute(self):
        directory = os.path.join(self.tmp, "bin")
        make_fake_bin(directory, "tracepath", "echo")
        with mock.patch.dict(os.environ, {"PATH": directory}):
            self.assertEqual(tools.resolve_command("traceroute"), [os.path.join(directory, "tracepath")])

    def test_home_installed_scripts_are_found(self):
        script = os.path.join(self.home, "sqlmap", "sqlmap.py")
        os.makedirs(os.path.dirname(script))
        write_file(script)
        with mock.patch.dict(os.environ, {"PATH": "/nonexistent"}):
            self.assertEqual(tools.resolve_command("sqlmap"), [sys.executable, script])
            self.assertEqual(tools.find_tool("sqlmap"), script)

    def test_cli_for_installer(self):
        import io
        from contextlib import redirect_stdout

        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(tools._cli(["packages", "apt", "recommended"]), 0)
        self.assertIn("nmap", buf.getvalue().split())
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(tools._cli(["check", "apt"]), 0)
        self.assertIn("nmap", buf.getvalue())
        with redirect_stdout(io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(tools._cli(["packages", "zypper", "recommended"]), 2)
            self.assertEqual(tools._cli([]), 2)


if __name__ == "__main__":
    unittest.main()
