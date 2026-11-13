import os
import unittest

from core.executor import ExecResult
from platforms import linux as lp
from platforms.base import NetworkInfo, NetworkInfoUnavailable, OpenResult
from tests import fixtures as fx
from tests.helpers import FakeRunner, SwordTestCase, fail, make_fake_bin, make_platform, ok, read_file

IP = "/usr/sbin/ip"


def platform_with(responses, have_ip=True, sysfs_root="/nonexistent-sys"):
    runner = FakeRunner(responses)
    which = lambda n: IP if (n == "ip" and have_ip) else None
    return make_platform("linux", runner=runner, which=which, sysfs_root=sysfs_root), runner


class NetworkInfoTests(SwordTestCase):
    def test_from_ip_route(self):
        p, runner = platform_with({(IP, "-4", "route", "get", "1.1.1.1"): ok(fx.IP_ROUTE_GET),
                                   (IP, "-4", "-o", "addr", "show", "dev", "wlp2s0"): ok(fx.IP_ADDR_DEV)})
        info = p.network_info()
        self.assertEqual((info.interface, info.ipv4, info.prefix, info.gateway, info.source), ("wlp2s0", "192.168.1.23", 24, "192.168.1.1", "ip route"))
        self.assertEqual(info.network, "192.168.1.0/24")
        self.assertEqual(info.scan_target(), "192.168.1.0/24")

    def test_garbage_route_output_is_ignored(self):
        for text in ("1.1.1.1 dev x src not-an-ip", "nothing useful", ""):
            p, _ = platform_with({(IP, "-4", "route", "get", "1.1.1.1"): ok(text)})
            self.assertIsNone(p._from_ip_route(), text)

    def test_route_failure_falls_back_to_socket_or_raises(self):
        p, _ = platform_with({(IP, "-4", "route", "get", "1.1.1.1"): fail("RTNETLINK answers: Network is unreachable", 2)})
        try:
            info = p.network_info()
            self.assertEqual(info.source, "socket")  # sandbox may have a route
            self.assertEqual(info.scan_target(), info.network or info.scan_target())
        except NetworkInfoUnavailable as exc:
            self.assertIn("No active IPv4", str(exc))

    def test_scan_target_defaults_to_slash_24_without_prefix(self):
        self.assertEqual(NetworkInfo(ipv4="10.1.2.3").scan_target(), "10.1.2.0/24")
        self.assertEqual(NetworkInfo().scan_target(), "")
        self.assertEqual(NetworkInfo(ipv4="10.1.2.3", prefix=16).scan_target(), "10.1.0.0/16")

    def test_interfaces_from_ip(self):
        root = os.path.join(self.tmp, "sys")
        os.makedirs(os.path.join(root, "class", "net", "wlp2s0", "wireless"))
        p, _ = platform_with({(IP, "-o", "link", "show"): ok(fx.IP_O_LINK), (IP, "-o", "addr", "show"): ok(fx.IP_O_ADDR)}, sysfs_root=root)
        ifaces = {i.name: i for i in p.network_interfaces()}
        self.assertEqual(set(ifaces), {"lo", "enp3s0", "wlp2s0", "veth1"})
        wl = ifaces["wlp2s0"]
        self.assertEqual((wl.state, wl.mac, wl.mtu, wl.wireless), ("UP", "aa:bb:cc:dd:ee:ff", 1500, True))
        self.assertIn("192.168.1.23/24", wl.addresses)
        self.assertEqual(ifaces["enp3s0"].state, "DOWN")
        self.assertFalse(ifaces["enp3s0"].wireless)

    def test_interfaces_fall_back_to_sysfs_without_iproute2(self):
        net = os.path.join(self.tmp, "sys", "class", "net", "eth0")
        os.makedirs(net)
        for name, value in (("operstate", "up"), ("address", "aa:aa:aa:aa:aa:aa"), ("mtu", "1500")):
            with open(os.path.join(net, name), "w") as handle:
                handle.write(value + "\n")
        p, _ = platform_with({}, have_ip=False, sysfs_root=os.path.join(self.tmp, "sys"))
        (iface,) = p.network_interfaces()
        self.assertEqual((iface.name, iface.state, iface.mac, iface.mtu), ("eth0", "UP", "aa:aa:aa:aa:aa:aa", 1500))


class OpenUrlTests(SwordTestCase):
    GUI = {"DISPLAY": ":0"}

    def test_uses_xdg_open(self):
        log = os.path.join(self.tmp, "opened")
        with self.fake_path(**{"xdg-open": f'echo "$@" > {log}'}):
            result = make_platform("linux").open_url("http://127.0.0.1:1/x", env=self.GUI)
        self.assertEqual((result.ok, result.method), (True, "xdg-open"))
        self.assertEqual(read_file(log).strip(), "http://127.0.0.1:1/x")

    def test_falls_back_to_next_launcher(self):
        log = os.path.join(self.tmp, "opened")
        with self.fake_path(**{"xdg-open": "echo no method available >&2; exit 3", "gio": f'echo "$@" > {log}'}):
            result = make_platform("linux").open_url("https://example.org/", env=self.GUI)
        self.assertEqual((result.ok, result.method), (True, "gio open"))
        self.assertEqual(read_file(log).strip(), "open https://example.org/")

    def test_all_launchers_fail_reports_reasons(self):
        with self.fake_path(**{"xdg-open": "echo no method available >&2; exit 3"}):
            result = make_platform("linux").open_url("https://example.org/", env=self.GUI)
        self.assertFalse(result.ok)
        self.assertIn("xdg-open: no method available", result.message)

    def test_no_launcher_installed(self):
        with self.fake_path():
            result = make_platform("linux").open_url("https://example.org/", env=self.GUI)
        self.assertFalse(result.ok)
        self.assertIn("xdg-open", result.message)

    def test_headless_session_is_detected(self):
        result = make_platform("linux").open_url("https://example.org/", env={})
        self.assertFalse(result.ok)
        self.assertIn("graphical session", result.message)
        self.assertTrue(make_platform("linux").graphical_session({"WAYLAND_DISPLAY": "wayland-0"}))
        self.assertTrue(make_platform("linux").graphical_session({"BROWSER": "firefox"}))

    def test_rejects_unsafe_urls(self):
        p = make_platform("linux")
        for bad in ("file:///etc/passwd", "javascript:alert(1)", "http://x/ y", "http://x/\nnext", "-flag", "", None):
            with self.subTest(bad=bad):
                self.assertFalse(p.open_url(bad, env=self.GUI).ok)

    def test_url_is_one_argv_element_never_a_shell_string(self):
        log = os.path.join(self.tmp, "argc")
        with self.fake_path(**{"xdg-open": f'echo $# > {log}'}):
            make_platform("linux").open_url("http://127.0.0.1:1/a;touch${IFS}x&b", env=self.GUI)
        self.assertEqual(read_file(log).strip(), "1")


class TermuxPlatformTests(SwordTestCase):
    platform_name = "termux"

    def test_uses_termux_open_url(self):
        log = os.path.join(self.tmp, "opened")
        with self.fake_path(**{"termux-open-url": f'echo "$1" > {log}'}):
            result = make_platform("termux").open_url("http://127.0.0.1:9/t")
        self.assertEqual((result.ok, result.method), (True, "termux-open-url"))

    def test_missing_termux_open_url(self):
        with self.fake_path():
            result = make_platform("termux").open_url("http://127.0.0.1:9/t")
        self.assertFalse(result.ok)
        self.assertIn("termux-open-url", result.message)

    def test_network_info_from_termux_api(self):
        with self.fake_path(**{"termux-wifi-connectioninfo": 'echo \'{"ssid":"Home","ip":"192.168.0.7"}\''}):
            info = make_platform("termux").network_info()
        self.assertEqual((info.ipv4, info.ssid, info.scan_target()), ("192.168.0.7", "Home", "192.168.0.0/24"))

    def test_network_info_errors_keep_original_messages(self):
        cases = {'echo \'{"ip":"0.0.0.0"}\'': "Not connected to Wi-Fi.", "echo not json": "Error: not json",
                 'echo \'{"error":"GPS off"}\'': "GPS off", "sleep 30": "Termux API timed out."}
        p = make_platform("termux")
        for body, expected in cases.items():
            with self.subTest(body=body), self.fake_path(**{"termux-wifi-connectioninfo": body}):
                if body == "sleep 30":
                    from unittest import mock
                    from core import executor
                    real = executor.run
                    with mock.patch("platforms.termux_wifi.executor.run", lambda a, timeout=10, **k: real(a, timeout=1)):
                        from platforms.termux_wifi import TermuxWifiBackend
                        with self.assertRaises(Exception) as ctx:
                            TermuxWifiBackend(runner=lambda a, timeout=10, **k: real(a, timeout=1)).connection_raw()
                        self.assertIn(expected, str(ctx.exception))
                    continue
                with self.assertRaises(NetworkInfoUnavailable) as ctx:
                    p.network_info()
                self.assertIn(expected, str(ctx.exception))

    def test_install_hints(self):
        self.assertEqual(make_platform("termux").install_hint("nmap"), "pkg install nmap")
        self.assertEqual(make_platform("termux").package_manager_label(), "pkg")


if __name__ == "__main__":
    unittest.main()
