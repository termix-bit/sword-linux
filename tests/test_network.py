import json
import os
import unittest
from unittest import mock

from core import paths, privilege
from core.executor import ExecResult
from modules import network
from modules.network import profiles as sp
from platforms.base import NetworkInfo, NetworkInfoUnavailable
from tests.helpers import FakeRunner, RecordingExec, SwordTestCase, make_platform, ok, read_file, report_files
from core import platform_manager


class NetworkMenuTests(SwordTestCase):
    def run_menu(self, *answers, exec_=None, root=False):
        exec_ = exec_ or RecordingExec()
        platform = platform_manager.get_platform()
        with mock.patch("core.executor.run", exec_), mock.patch.object(type(platform), "is_root", lambda self: root), \
                self.scripted_input(*answers, "0"):
            network.network_menu()
        return exec_

    def test_menu_lists_original_options_and_new_ones(self):
        with self.fake_path():
            self.run_menu()
        out = self.output()
        for label in ("NETWORK TOOLS", "Scan Network (nmap -sn)", "Scan Ports (nmap -sV)", "Aggressive Scan (nmap -A)",
                      "Full Port Scan (nmap -p-)", "OS Detection (nmap -O)", "Ping Host", "Traceroute", "My IP",
                      "DNS Lookup (dig)", "hping3", "RustScan", "UDP Port Scan", "WHOIS Lookup", "NSLookup",
                      "Network Interfaces & Routes", "Scan Profiles"):
            self.assertIn(label, out)
        self.assertIn("(missing: nmap)", out)

    def test_missing_tool_tag_disappears_when_installed(self):
        with self.fake_path(nmap="echo"):
            self.run_menu()
        self.assertNotIn("(missing: nmap)", self.output())

    def test_subnet_scan_runs_exact_argv_and_saves_report(self):
        exec_ = self.run_menu("1", "192.168.1.0/24", "")
        self.assertEqual(exec_.calls, [["nmap", "-sn", "192.168.1.0/24"]])
        (name,) = report_files(paths.reports_dir())
        data = json.loads(read_file(paths.reports_dir() / name))
        self.assertEqual((data["module"], data["command"], data["output"]), ("Network", "nmap -sn 192.168.1.0/24", "OUTPUT\n"))
        self.assertIn("Report saved", self.output())

    def test_invalid_input_never_reaches_the_executor(self):
        attacks = ["-oX /tmp/x", "1.2.3.4; id", "$(id)", "--script=evil", "a b", "1.2.3.4\nfoo", "-h", "", "@x", "+short"]
        for choice in ("2", "6", "7", "9"):
            for attack in attacks:
                with self.subTest(choice=choice, attack=attack):
                    exec_ = self.run_menu(choice, attack, "")
                    self.assertEqual(exec_.calls, [], f"{choice} {attack!r}")
        self.assertIn("Invalid input", self.output())

    def test_bad_subnets_and_ports(self):
        self.assertEqual(self.run_menu("1", "10.0.0.0/99", "").calls, [])
        self.assertEqual(self.run_menu("10", "192.168.1.5", "99999", "").calls, [])

    def test_public_target_requires_confirmation(self):
        self.assertEqual(self.run_menu("2", "8.8.8.8", "n").calls, [])
        self.assertEqual(self.run_menu("2", "scanme.example.org", "").calls, [])  # default answer is No
        exec_ = self.run_menu("2", "8.8.8.8", "y", "")
        self.assertEqual(exec_.calls, [["nmap", "-sV", "8.8.8.8"]])
        self.assertIn("authorized", self.output())

    def test_private_target_has_no_prompt(self):
        exec_ = self.run_menu("2", "192.168.1.5", "")
        self.assertEqual(exec_.calls, [["nmap", "-sV", "192.168.1.5"]])

    def test_huge_range_needs_confirmation(self):
        self.assertEqual(self.run_menu("1", "10.0.0.0/8", "n").calls, [])
        self.assertEqual(self.run_menu("1", "10.0.0.0/8", "y", "").calls, [["nmap", "-sn", "10.0.0.0/8"]])

    def test_ping_dig_whois_nslookup_argv(self):
        exec_ = self.run_menu("6", "example.com", "", "9", "example.com", "", "13", "example.com", "", "14", "8.8.8.8", "")
        self.assertEqual(exec_.calls, [["ping", "-c", "4", "example.com"], ["dig", "example.com", "+short"],
                                       ["whois", "example.com"], ["nslookup", "8.8.8.8"]])

    def test_traceroute_falls_back_to_tracepath(self):
        with self.fake_path(tracepath="echo"):
            exec_ = self.run_menu("7", "example.com", "")
        self.assertEqual(len(exec_.calls[0]), 2)
        self.assertTrue(exec_.calls[0][0].endswith("tracepath"))
        self.assertEqual(exec_.calls[0][1], "example.com")

    def test_missing_tool_gives_install_hint(self):
        missing = RecordingExec(responses={("rustscan", "-a", "192.168.1.5"): ExecResult(-1, "Command not found: rustscan", error="not-found")})
        self.run_menu("11", "192.168.1.5", "", exec_=missing)
        out = self.output()
        self.assertIn("'rustscan' is not installed", out)
        self.assertIn("cargo install rustscan", out)
        self.assertEqual(report_files(paths.reports_dir()), [])

    def test_command_failure_and_timeout_are_reported(self):
        exec_ = RecordingExec(responses={("nmap", "-sV", "192.168.1.5"): ExecResult(1, "boom\n")})
        self.run_menu("2", "192.168.1.5", "", exec_=exec_)
        self.assertIn("Command failed (exit code: 1)", self.output())
        exec_ = RecordingExec(responses={("nmap", "-sV", "192.168.1.5"): ExecResult(-1, "Command timed out.", timed_out=True)})
        self.run_menu("2", "192.168.1.5", "", exec_=exec_)
        self.assertIn("timed out", self.output())

    def test_output_with_markup_and_escape_sequences_is_shown_safely(self):
        evil = "[/bold] [red]x[/red] \x1b]0;pwned\x07 \x1b[2J end"
        self.run_menu("2", "192.168.1.5", "", exec_=RecordingExec(default_output=evil))
        out = self.output()
        self.assertIn("[/bold] [red]x[/red]", out)
        self.assertNotIn("\x1b", out)
        self.assertIn("\\x1b", out)


class PrivilegedFlowTests(SwordTestCase):
    def run_menu(self, *answers, interactive_rc=0, cached=False, sudo="/usr/bin/sudo"):
        def fake_run(argv, timeout=120, **kwargs):
            self.calls.append(list(argv))
            if argv[:3] == [sudo, "-n", "true"]:
                return ExecResult(0 if cached else 1, "")
            return ExecResult(0, "ROOTED\n")

        self.calls, self.interactive = [], []

        def fake_interactive(argv, timeout=300):
            self.interactive.append(list(argv))
            return interactive_rc

        platform = platform_manager.get_platform()
        with mock.patch("core.executor.run", fake_run), mock.patch("core.executor.run_interactive", fake_interactive), \
                mock.patch("core.privilege.sudo_path", lambda: sudo), \
                mock.patch.object(type(platform), "is_root", lambda self: False), self.scripted_input(*answers, "0"):
            network.network_menu()

    def test_sudo_runs_only_that_command_after_confirmation(self):
        self.run_menu("5", "192.168.1.5", "y", "")
        self.assertEqual(self.interactive, [["/usr/bin/sudo", "-v"]])
        self.assertEqual(self.calls[-1], ["/usr/bin/sudo", "-n", "--", "nmap", "-O", "192.168.1.5"])
        out = self.output()
        self.assertIn("needs elevated privileges", out)
        self.assertIn("Only this command will be run through sudo: nmap -O 192.168.1.5", out)
        self.assertIn("ROOTED", out)

    def test_cached_credentials_skip_interactive_auth(self):
        self.run_menu("5", "192.168.1.5", "y", "", cached=True)
        self.assertEqual(self.interactive, [])
        self.assertEqual(self.calls[-1][:3], ["/usr/bin/sudo", "-n", "--"])

    def test_declining_elevation_cancels(self):
        self.run_menu("5", "192.168.1.5", "n", "")
        self.assertEqual(self.calls, [])
        self.assertIn("Cancelled", self.output())

    def test_full_port_scan_can_fall_back_to_unprivileged(self):
        self.run_menu("4", "192.168.1.5", "n", "y", "")
        self.assertEqual(self.calls, [["nmap", "-p-", "192.168.1.5"]])

    def test_aggressive_scan_downgrades_without_root(self):
        self.run_menu("3", "192.168.1.5", "n", "y", "")
        self.assertEqual(self.calls, [["nmap", "-sV", "-sC", "192.168.1.5"]])

    def test_failed_sudo_authentication(self):
        self.run_menu("5", "192.168.1.5", "y", "", interactive_rc=1)
        self.assertEqual([c for c in self.calls if "nmap" in c], [])
        self.assertIn("authentication failed", self.output())

    def test_sudo_missing_prints_manual_command(self):
        platform = platform_manager.get_platform()
        with mock.patch("core.executor.run", RecordingExec()), mock.patch("core.privilege.sudo_path", lambda: None), \
                mock.patch.object(type(platform), "is_root", lambda self: False), self.scripted_input("5", "192.168.1.5", "y", "", "0"):
            network.network_menu()
        self.assertIn("sudo is not installed", self.output())
        self.assertIn("nmap -O 192.168.1.5", self.output())

    def test_already_root_runs_directly(self):
        exec_ = RecordingExec()
        platform = platform_manager.get_platform()
        with mock.patch("core.executor.run", exec_), mock.patch.object(type(platform), "is_root", lambda self: True), \
                self.scripted_input("5", "192.168.1.5", ""), mock.patch("builtins.input", side_effect=["5", "192.168.1.5", "", "0"]):
            network.network_menu()
        self.assertEqual(exec_.calls, [["nmap", "-O", "192.168.1.5"]])

    def test_udp_and_hping_are_privileged(self):
        self.run_menu("12", "192.168.1.5", "y", "")
        self.assertEqual(self.calls[-1], ["/usr/bin/sudo", "-n", "--", "nmap", "-sU", "--top-ports", "100", "192.168.1.5"])
        self.run_menu("10", "192.168.1.5", "80", "y", "")
        self.assertEqual(self.calls[-1], ["/usr/bin/sudo", "-n", "--", "hping3", "-S", "-p", "80", "-c", "5", "192.168.1.5"])


class TermuxNetworkTests(SwordTestCase):
    platform_name = "termux"

    def test_menu_has_no_linux_only_option_and_original_numbers(self):
        with mock.patch("core.executor.run", RecordingExec()), self.scripted_input("0"):
            network.network_menu()
        out = self.output()
        self.assertNotIn("Network Interfaces", out)
        self.assertIn("[11]", out)
        self.assertIn("Scan Profiles", out)

    def test_original_root_warning_flow_and_plain_command(self):
        exec_ = RecordingExec()
        with mock.patch("core.executor.run", exec_), mock.patch.object(type(platform_manager.get_platform()), "is_root", lambda self: False), \
                self.scripted_input("4", "192.168.1.5", "y", "", "0"):
            network.network_menu()
        self.assertEqual(exec_.calls, [["nmap", "-p-", "192.168.1.5"]])
        self.assertIn("Full port scan requires ROOT.", self.output())
        self.assertIn("If your device is not rooted, this will fail.", self.output())
        self.assertNotIn("sudo", self.output().lower())

    def test_aggressive_scan_is_unchanged_on_termux(self):
        exec_ = RecordingExec()
        with mock.patch("core.executor.run", exec_), self.scripted_input("3", "192.168.1.5", "", "0"):
            network.network_menu()
        self.assertEqual(exec_.calls, [["nmap", "-A", "192.168.1.5"]])

    def test_my_ip_uses_termux_api_and_original_report(self):
        with self.fake_path(**{"termux-wifi-connectioninfo": 'echo \'{"ssid":"Home","ip":"192.168.0.7"}\''}), self.scripted_input("8", "", "0"):
            network.network_menu()
        self.assertIn("SSID: Home", self.output())
        self.assertIn("IP: 192.168.0.7", self.output())
        (name,) = report_files(paths.reports_dir())
        data = json.loads(read_file(paths.reports_dir() / name))
        self.assertEqual((data["module"], data["command"], data["output"]), ("Network_MyIP", "termux-wifi-connectioninfo", "SSID: Home\nIP: 192.168.0.7"))

    def test_my_ip_errors(self):
        with self.fake_path(**{"termux-wifi-connectioninfo": 'echo \'{"ip":"0.0.0.0"}\''}), self.scripted_input("8", "", "0"):
            network.network_menu()
        self.assertIn("Not connected to Wi-Fi.", self.output())


class MyIpAndInterfacesTests(SwordTestCase):
    def test_linux_my_ip_report(self):
        info = NetworkInfo("wlp2s0", "192.168.1.23", 24, "192.168.1.1", source="ip route")
        with mock.patch.object(type(platform_manager.get_platform()), "network_info", lambda self: info), self.scripted_input(""):
            network.my_ip()
        out = self.output()
        self.assertIn("Subnet: 192.168.1.0/24", out)
        (name,) = report_files(paths.reports_dir())
        self.assertEqual(json.loads(read_file(paths.reports_dir() / name))["module"], "Network_MyIP")

    def test_linux_my_ip_unavailable(self):
        def boom(self):
            raise NetworkInfoUnavailable("No active IPv4 connection detected.")

        with mock.patch.object(type(platform_manager.get_platform()), "network_info", boom), self.scripted_input(""):
            network.my_ip()
        self.assertIn("No active IPv4 connection detected.", self.output())

    def test_interfaces_view(self):
        from tests import fixtures as fx
        runner = FakeRunner({("/usr/sbin/ip", "-o", "link", "show"): ok(fx.IP_O_LINK), ("/usr/sbin/ip", "-o", "addr", "show"): ok(fx.IP_O_ADDR),
                             ("/usr/sbin/ip", "-4", "route", "get", "1.1.1.1"): ok(fx.IP_ROUTE_GET),
                             ("/usr/sbin/ip", "-4", "-o", "addr", "show", "dev", "wlp2s0"): ok(fx.IP_ADDR_DEV)})
        platform_manager.set_platform(make_platform("linux", runner=runner, which=lambda n: "/usr/sbin/ip" if n == "ip" else None,
                                                    sysfs_root=os.path.join(self.tmp, "sys")))
        with self.scripted_input(""):
            network.interfaces_view()
        out = self.output()
        for text in ("wlp2s0", "192.168.1.23/24", "enp3s0", "Default route: via 192.168.1.1"):
            self.assertIn(text, out)

    def test_interface_names_cannot_inject_markup(self):
        from platforms.base import NetworkInterface
        evil = NetworkInterface("[/x][red]", "UP", "", 1500, ("1.2.3.4/24",))
        with mock.patch.object(type(platform_manager.get_platform()), "network_interfaces", lambda self: [evil]), \
                mock.patch.object(type(platform_manager.get_platform()), "network_info", lambda self: (_ for _ in ()).throw(NetworkInfoUnavailable("x"))), \
                self.scripted_input(""):
            network.interfaces_view()
        self.assertIn("[/x][red]", self.output())


class ScanProfileTests(SwordTestCase):
    def test_builtin_profiles_build_expected_argv(self):
        built = {p.name: sp.build_nmap_args(p, "10.0.0.5") for p in sp.BUILTIN_PROFILES}
        self.assertEqual(built["Ping sweep"], ["nmap", "-sn", "-T3", "10.0.0.5"])
        self.assertEqual(built["Quick"], ["nmap", "-sT", "-F", "--open", "-T4", "10.0.0.5"])
        self.assertEqual(built["Default"], ["nmap", "-sT", "-sV", "-T3", "10.0.0.5"])
        self.assertEqual(built["Thorough"], ["nmap", "-sT", "-p-", "-sV", "-sC", "-T3", "10.0.0.5"])
        self.assertEqual(built["SYN stealth"], ["nmap", "-sS", "-T2", "10.0.0.5"])
        self.assertEqual(built["UDP top 100"], ["nmap", "-sU", "--top-ports", "100", "-T3", "10.0.0.5"])
        self.assertEqual([p.requires_root for p in sp.BUILTIN_PROFILES], [False, False, False, False, True, True])

    def test_validation_blocks_injection(self):
        bad = [dict(name="x", ports="22;id"), dict(name="x", ports="--script=evil"), dict(name="../x"), dict(name=""),
               dict(name="x", timing=9), dict(name="x", timing=True), dict(name="x", scan_type="exec"), dict(name="x", service_version="yes"),
               dict(name="x", description="a\nb"), dict(name="x" * 41), dict(name="x", ports="1-70000")]
        for entry in bad:
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                sp.ScanProfile.from_dict(entry)

    def test_unknown_keys_are_dropped_not_passed_through(self):
        profile = sp.ScanProfile.from_dict({"name": "x", "extra_args": "--script=evil", "builtin": True})
        self.assertNotIn("evil", " ".join(sp.build_nmap_args(profile, "10.0.0.5")))
        self.assertFalse(profile.builtin)

    def test_custom_ports_and_flags(self):
        p = sp.ScanProfile("web", ports="80,443,8000-8100", timing=4, skip_ping=True, open_only=True, os_detection=True, default_scripts=True)
        self.assertEqual(sp.build_nmap_args(p, "h.example"), ["nmap", "-sT", "-p", "80,443,8000-8100", "-sC", "-O", "-Pn", "--open", "-T4", "h.example"])
        self.assertTrue(p.requires_root)

    def test_store_roundtrip_permissions_and_reserved_names(self):
        sp.add_custom_profile(sp.ScanProfile("mine", "d", ports="22,80", timing=2))
        sp.add_custom_profile(sp.ScanProfile("MINE", "replaced"))
        profiles, problems = sp.load_custom_profiles()
        self.assertEqual([(p.name, p.description) for p in profiles], [("MINE", "replaced")])
        self.assertEqual(problems, [])
        self.assertEqual(oct(os.stat(sp.profiles_file()).st_mode & 0o777), "0o600")
        with self.assertRaises(ValueError):
            sp.add_custom_profile(sp.ScanProfile("quick"))
        self.assertTrue(sp.delete_custom_profile("mine"))
        self.assertFalse(sp.delete_custom_profile("mine"))

    def test_corrupt_or_malicious_store_is_reported_and_ignored(self):
        path = sp.profiles_file()
        path.parent.mkdir(parents=True)
        path.write_text("{nope")
        self.assertEqual(sp.load_custom_profiles()[0], [])
        self.assertIn("unreadable", sp.load_custom_profiles()[1][0])
        path.write_text(json.dumps({"profiles": [{"name": "ok"}, {"name": "bad", "ports": "1;rm -rf /"}, {"name": "quick"}, 5]}))
        profiles, problems = sp.load_custom_profiles()
        self.assertEqual([p.name for p in profiles], ["ok"])
        self.assertEqual(len(problems), 3)
        path.write_text('"just a string"')
        self.assertIn("unexpected format", sp.load_custom_profiles()[1][0])

    def test_profiles_menu_runs_a_profile_and_creates_one(self):
        exec_ = RecordingExec()
        answers = ["N", "web", "Web ports", "connect", "80,443", "4", "n", "n", "n", "n", "y", "",   # create
                   "7", "192.168.1.5", "",                                                         # run the new profile (#7)
                   "3", "192.168.1.5", "",                                                         # run Default
                   "1", "192.168.1.0/24", "",                                                      # ping sweep
                   "0"]
        platform = platform_manager.get_platform()
        with mock.patch("core.executor.run", exec_), self.scripted_input(*answers):
            network.profiles_menu()
        self.assertEqual(exec_.calls, [["nmap", "-sT", "-p", "80,443", "--open", "-T4", "192.168.1.5"],
                                       ["nmap", "-sT", "-sV", "-T3", "192.168.1.5"], ["nmap", "-sn", "-T3", "192.168.1.0/24"]])

    def test_profiles_menu_invalid_creation_input(self):
        answers = ["N", "bad;name", "", "connect", "80", "3", "n", "n", "n", "n", "n", "", "0"]
        with self.scripted_input(*answers):
            network.profiles_menu()
        self.assertIn("Invalid input", self.output())
        self.assertEqual(sp.load_custom_profiles()[0], [])

    def test_profile_names_in_menu_cannot_inject_markup(self):
        path = sp.profiles_file()
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"profiles": [{"name": "ab", "description": "[/x][red]y"}]}))
        with self.scripted_input("0"):
            network.profiles_menu()
        self.assertIn("[/x][red]y", self.output())


if __name__ == "__main__":
    unittest.main()
