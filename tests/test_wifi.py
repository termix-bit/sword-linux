import os
import unittest

from core.executor import ExecResult
from platforms import linux_wifi as lw
from platforms import wifi
from platforms.wifi import WifiUnavailable
from tests import fixtures as fx
from tests.helpers import FakeRunner, SwordTestCase, fail, ok


class SecurityParsingTests(unittest.TestCase):
    def test_nmcli_style(self):
        cases = {"": ("OPEN", 0), "--": ("OPEN", 0), "WEP": ("WEP", 1), "WPA1": ("WPA", 2), "WPA1 WPA2": ("WPA/WPA2", 3),
                 "WPA2": ("WPA2", 4), "WPA2 WPA3": ("WPA2/WPA3", 5), "WPA3": ("WPA3", 6), "OWE": ("OWE", 1),
                 "WPA2 802.1X": ("WPA2-Enterprise", 4), "WPA3 802.1X": ("WPA3-Enterprise", 6), "802.1X": ("802.1X", 4)}
        for raw, (label, rank) in cases.items():
            with self.subTest(raw=raw):
                sec = wifi.parse_security(raw)
                self.assertEqual((sec.label, sec.rank), (label, rank))

    def test_android_style_and_unknown(self):
        self.assertEqual(wifi.parse_security("[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]").label, "WPA2")
        self.assertEqual(wifi.parse_security("[RSN-SAE-CCMP][ESS]").label, "WPA3")
        self.assertEqual(wifi.parse_security("[RSN-PSK+SAE-CCMP][ESS]").label, "WPA2/WPA3")
        self.assertEqual(wifi.parse_security("[WPA-PSK-TKIP][ESS]").label, "WPA")
        self.assertTrue(wifi.parse_security("[WPA-PSK-TKIP]").tkip)
        self.assertEqual(wifi.parse_security("[WEP][ESS]").label, "WEP")
        unknown = wifi.parse_security("Something Else")
        self.assertEqual(unknown.rank, -1)
        self.assertFalse(unknown.known)

    def test_helpers(self):
        self.assertEqual([wifi.freq_to_channel(f) for f in (2412, 2437, 2472, 2484, 5180, 5745, 5955, 7115, 100, None)],
                         [1, 6, 13, 14, 36, 149, 1, 233, None, None])
        self.assertEqual([wifi.band_of(f) for f in (2412, 5180, 5955, 900, None)], ["2.4 GHz", "5 GHz", "6 GHz", "", ""])
        self.assertEqual((wifi.percent_to_dbm(100), wifi.percent_to_dbm(0), wifi.percent_to_dbm(82)), (-50, -100, -59))
        self.assertEqual(wifi.normalize_bssid("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff")
        for bad in ("aa:bb", "zz:bb:cc:dd:ee:ff", "", "aa:bb:cc:dd:ee:ff:00"):
            with self.assertRaises(ValueError):
                wifi.normalize_bssid(bad)
        self.assertTrue(wifi.is_locally_administered("02:00:00:00:00:01"))
        self.assertFalse(wifi.is_locally_administered("3c:84:6a:aa:bb:01"))


class NmcliParserTests(unittest.TestCase):
    def test_terse_split_handles_escapes(self):
        self.assertEqual(lw.split_terse(r"a\:b:c\\d::e"), ["a:b", "c\\d", "", "e"])

    def test_full_listing(self):
        aps = lw.parse_nmcli_wifi_list(fx.NMCLI_FULL, lw.NMCLI_FIELDS_FULL, "wlp2s0")
        self.assertEqual(len(aps), 6)  # garbage and bad-MAC lines skipped
        home, home2, open_ap, cafe, tkip, corp = aps
        self.assertTrue(home.in_use)
        self.assertEqual((home.ssid, home.bssid, home.channel, home.frequency_mhz), ("HomeNet", "3c:84:6a:aa:bb:01", 36, 5180))
        self.assertEqual((home.security.label, home.signal_dbm, home.band, home.interface), ("WPA2", -59, "5 GHz", "wlp2s0"))
        self.assertFalse(home2.in_use)
        self.assertTrue(open_ap.security.is_open)
        self.assertEqual(cafe.ssid, "Cafe: Guest")
        self.assertEqual(cafe.security.label, "WPA2/WPA3")
        self.assertEqual((tkip.ssid, tkip.security.label, tkip.security.tkip), ("", "WPA", True))
        self.assertTrue(tkip.hidden)
        self.assertEqual(corp.security.label, "WPA2-Enterprise")

    def test_basic_fields(self):
        line = r"*:3C\:84\:6A\:AA\:BB\:01:Net:Infra:1:2412 MHz:100:WPA3"
        (ap,) = lw.parse_nmcli_wifi_list(line, lw.NMCLI_FIELDS_BASIC)
        self.assertEqual((ap.channel, ap.security.label, ap.signal_dbm), (1, "WPA3", -50))


class IwParserTests(unittest.TestCase):
    def test_iw_dev(self):
        devs = lw.parse_iw_dev(fx.IW_DEV)
        self.assertEqual([d["name"] for d in devs], ["wlp2s0", "wlan1"])  # P2P-device skipped
        self.assertEqual((devs[0]["phy"], devs[0]["type"], devs[0]["ssid"], devs[0]["freq"]), ("phy0", "managed", "HomeNet", 5180))
        self.assertEqual((devs[1]["phy"], devs[1]["type"]), ("phy1", "monitor"))

    def test_phy_info(self):
        info = lw.parse_iw_phy_info(fx.IW_PHY0)
        self.assertEqual(info["modes"], ("IBSS", "managed", "AP", "AP/VLAN", "monitor", "P2P-client"))
        self.assertEqual(info["bands"], ("2.4 GHz", "5 GHz"))
        self.assertNotIn("monitor", lw.parse_iw_phy_info(fx.IW_PHY1_NO_MONITOR)["modes"])

    def test_link(self):
        link = lw.parse_iw_link(fx.IW_LINK)
        self.assertEqual((link.ssid, link.bssid, link.interface, link.channel, link.signal_dbm), ("HomeNet", "3c:84:6a:aa:bb:01", "wlp2s0", 36, -52))
        self.assertIn("866.7", link.bitrate)
        self.assertIsNone(lw.parse_iw_link("Not connected.\n"))
        self.assertIsNone(lw.parse_iw_link(""))

    def test_scan(self):
        aps = {a.bssid: a for a in lw.parse_iw_scan(fx.IW_SCAN)}
        self.assertEqual(len(aps), 6)
        a = aps["3c:84:6a:aa:bb:01"]
        self.assertEqual((a.ssid, a.security.label, a.channel, a.signal_dbm, a.in_use, a.interface), ("HomeNet", "WPA2", 36, -48, True, "wlp2s0"))
        self.assertTrue(aps["de:ad:be:ef:00:01"].security.is_open)
        self.assertEqual(aps["de:ad:be:ef:00:01"].channel, 6)
        tk = aps["3a:3a:3a:3a:3a:03"]
        self.assertEqual((tk.ssid, tk.security.label, tk.security.tkip), ("سلام", "WPA", True))
        self.assertEqual(aps["4c:4c:4c:4c:4c:04"].security.label, "WPA3")
        self.assertEqual(aps["5d:5d:5d:5d:5d:05"].security.label, "WEP")
        enterprise = aps["6e:6e:6e:6e:6e:06"]
        self.assertEqual((enterprise.ssid, enterprise.security.label, enterprise.channel, enterprise.band), ("", "WPA2-Enterprise", 1, "6 GHz"))

    def test_ssid_decoding(self):
        self.assertEqual(lw.decode_iw_ssid(r"a\\b"), "a\\b")
        self.assertEqual(lw.decode_iw_ssid(r"\x00\x00"), "")
        self.assertEqual(lw.decode_iw_ssid(r"caf\xc3\xa9"), "café")
        self.assertEqual(lw.decode_iw_ssid(r"bad\xZZ"), r"bad\xZZ")
        self.assertEqual(lw.decode_iw_ssid("plain"), "plain")


def make_sysfs(root, blocked=False):
    net = os.path.join(root, "class", "net", "wlp2s0")
    os.makedirs(os.path.join(net, "wireless"))
    os.makedirs(os.path.join(net, "device"))
    with open(os.path.join(net, "address"), "w") as handle:
        handle.write("aa:bb:cc:dd:ee:ff\n")
    os.symlink("../../ieee80211/phy0", os.path.join(net, "phy80211"))
    os.symlink("../../../bus/pci/drivers/iwlwifi", os.path.join(net, "device", "driver"))
    os.makedirs(os.path.join(root, "class", "net", "enp3s0"))
    rk = os.path.join(root, "class", "rfkill", "rfkill0")
    os.makedirs(rk)
    for name, value in (("type", "wlan"), ("name", "phy0"), ("soft", "1" if blocked else "0"), ("hard", "0")):
        with open(os.path.join(rk, name), "w") as handle:
            handle.write(value + "\n")


NMCLI, IW, IP = "/usr/bin/nmcli", "/usr/sbin/iw", "/usr/sbin/ip"
FIELDS_FULL = ",".join(lw.NMCLI_FIELDS_FULL)
FIELDS_BASIC = ",".join(lw.NMCLI_FIELDS_BASIC)


def nm_list(fields, rescan, iface="wlp2s0"):
    return (NMCLI, "-t", "--escape", "yes", "-f", fields, "device", "wifi", "list", "ifname", iface, "--rescan", rescan)


class LinuxBackendTests(SwordTestCase):
    def backend(self, responses=None, tools=("nmcli", "iw", "ip"), blocked=False, default=None):
        root = os.path.join(self.tmp, "sys-blocked" if blocked else "sys")
        if not os.path.exists(root):
            make_sysfs(root, blocked)
        base = {
            (IW, "dev"): ok(fx.IW_DEV),
            (IW, "phy", "phy0", "info"): ok(fx.IW_PHY0),
            (IW, "phy", "phy1", "info"): ok(fx.IW_PHY1_NO_MONITOR),
            (NMCLI, "-t", "-f", "RUNNING", "general"): ok("running\n"),
            (NMCLI, "radio", "wifi"): ok("enabled\n"),
            (IP, "-4", "-o", "addr", "show", "dev", "wlp2s0"): ok(fx.IP_ADDR_DEV),
        }
        base.update({tuple(k): v for k, v in (responses or {}).items()})
        self.runner = FakeRunner(base, default=default)
        paths_ = {"nmcli": NMCLI, "iw": IW, "ip": IP}
        return lw.LinuxWifiBackend(runner=self.runner, which=lambda n: paths_.get(n) if n in tools else None, sysfs_root=root)

    def test_interfaces_merge_iw_phy_and_sysfs(self):
        ifaces = {i.name: i for i in self.backend().interfaces()}
        main = ifaces["wlp2s0"]
        self.assertEqual((main.phy, main.mode, main.driver, main.mac), ("phy0", "managed", "iwlwifi", "aa:bb:cc:dd:ee:ff"))
        self.assertTrue(main.supports_monitor)
        self.assertEqual(main.bands, ("2.4 GHz", "5 GHz"))
        self.assertFalse(main.blocked)
        self.assertEqual(ifaces["wlan1"].mode, "monitor")
        self.assertFalse(ifaces["wlan1"].supports_monitor)
        self.assertNotIn("enp3s0", ifaces)

    def test_interfaces_without_iw_use_sysfs_only(self):
        (iface,) = self.backend(tools=("nmcli",)).interfaces()
        self.assertEqual((iface.name, iface.driver, iface.phy), ("wlp2s0", "iwlwifi", "phy0"))
        self.assertIsNone(iface.supports_monitor)  # unknown: capabilities unreadable without iw

    def test_scan_with_nmcli(self):
        b = self.backend({nm_list(FIELDS_FULL, "yes"): ok(fx.NMCLI_FULL)})
        result = b.scan("wlp2s0")
        self.assertEqual((result.source, result.interface, result.stale, len(result.aps)), ("nmcli", "wlp2s0", False, 6))
        self.assertEqual(result.warnings, ())
        self.assertEqual(len(self.runner.called(NMCLI, "-t", "--escape")), 1)

    def test_scan_picks_default_interface(self):
        b = self.backend({nm_list(FIELDS_FULL, "yes"): ok(fx.NMCLI_FULL)})
        self.assertEqual(b.scan().interface, "wlp2s0")

    def test_old_nmcli_without_flag_fields_falls_back(self):
        lines = [l for l in fx.NMCLI_FULL.splitlines() if l.startswith(("*", " :", ":D", ":A", ":7"))]
        basic_text = "\n".join(l.rsplit(":", 2)[0] if l.count(":") > 8 else l for l in lines)
        b = self.backend({nm_list(FIELDS_FULL, "yes"): fail("Error: invalid field 'RSN-FLAGS'", 2),
                          nm_list(FIELDS_BASIC, "yes"): ok(basic_text)})
        result = b.scan("wlp2s0")
        self.assertGreaterEqual(len(result.aps), 3)

    def test_rescan_refused_uses_cached_list(self):
        b = self.backend({nm_list(FIELDS_FULL, "yes"): fail("Error: Scanning not allowed immediately following previous scan.", 1),
                          nm_list(FIELDS_FULL, "no"): ok(fx.NMCLI_FULL)})
        result = b.scan("wlp2s0")
        self.assertTrue(result.stale)
        self.assertIn("cached", result.warnings[0])

    def test_networkmanager_not_running_falls_back_to_iw_cache(self):
        b = self.backend({(NMCLI, "-t", "-f", "RUNNING", "general"): fail("Error: NetworkManager is not running.", 8),
                          (IW, "dev", "wlp2s0", "scan", "dump"): ok(fx.IW_SCAN)})
        result = b.scan("wlp2s0")
        self.assertEqual((result.source, result.stale, len(result.aps)), ("iw", True, 6))
        self.assertTrue(any("cached" in w for w in result.warnings))
        self.assertFalse(self.runner.called(NMCLI, "-t", "--escape"))

    def test_nmcli_failure_falls_back_to_iw(self):
        b = self.backend({nm_list(FIELDS_FULL, "yes"): fail("Error: boom", 1), nm_list(FIELDS_FULL, "no"): fail("Error: boom", 1),
                          (IW, "dev", "wlp2s0", "scan", "dump"): ok(fx.IW_SCAN)})
        result = b.scan("wlp2s0")
        self.assertEqual(result.source, "iw")
        self.assertTrue(any("fell back" in w for w in result.warnings))

    def test_no_tools_gives_actionable_error(self):
        with self.assertRaises(WifiUnavailable) as ctx:
            self.backend(tools=()).scan()
        self.assertIn("Install", str(ctx.exception))

    def test_blocked_radio_is_explained_not_changed(self):
        b = self.backend(blocked=True)
        with self.assertRaises(WifiUnavailable) as ctx:
            b.scan()
        self.assertIn("blocked", str(ctx.exception))
        self.assertIn("never changes radio state", str(ctx.exception))
        # nothing that could change radio/interface state was ever executed
        for call in self.runner.calls:
            self.assertNotIn("unblock", call)
            self.assertNotIn("on", call[-1:] if call[:2] == (NMCLI, "radio") else ())

    def test_disabled_radio_with_empty_result(self):
        b = self.backend({nm_list(FIELDS_FULL, "yes"): ok(""), (NMCLI, "radio", "wifi"): ok("disabled\n")})
        with self.assertRaises(WifiUnavailable) as ctx:
            b.scan("wlp2s0")
        self.assertIn("disabled", str(ctx.exception))
        self.assertIsInstance(ctx.exception, wifi.WifiRadioDisabled)
        self.assertFalse(self.runner.called(IW, "dev", "wlp2s0", "scan"))  # no misleading fallback

    def test_invalid_or_unknown_interface(self):
        b = self.backend()
        with self.assertRaises(ValueError):
            b.scan("-h")
        with self.assertRaises(WifiUnavailable):
            b.scan("eth9")

    def test_current_connection_merges_nmcli_and_iw(self):
        b = self.backend({nm_list(FIELDS_FULL, "no", iface=""): ok(""), (NMCLI, "-t", "--escape", "yes", "-f", FIELDS_FULL, "device", "wifi", "list", "--rescan", "no"): ok(fx.NMCLI_FULL),
                          (IW, "dev", "wlp2s0", "link"): ok(fx.IW_LINK), (IW, "dev", "wlan1", "link"): ok("Not connected.\n")})
        conn = b.current_connection()
        self.assertEqual((conn.ssid, conn.bssid, conn.channel, conn.signal_dbm, conn.ip), ("HomeNet", "3c:84:6a:aa:bb:01", 36, -52, "192.168.1.23"))
        self.assertEqual(conn.security.label, "WPA2")
        self.assertIn("866.7", conn.bitrate)

    def test_current_connection_none_when_disconnected(self):
        b = self.backend({(NMCLI, "-t", "--escape", "yes", "-f", FIELDS_FULL, "device", "wifi", "list", "--rescan", "no"): ok(""),
                          (IW, "dev", "wlp2s0", "link"): ok("Not connected.\n"), (IW, "dev", "wlan1", "link"): ok("Not connected.\n")})
        self.assertIsNone(b.current_connection())

    def test_capabilities_report_reasons(self):
        caps = self.backend().capabilities()
        self.assertTrue(caps.scan.available and caps.interfaces.available)
        none = self.backend(tools=()).capabilities()
        self.assertFalse(none.scan.available)
        self.assertIn("Install", none.scan.reason)
        iw_only = self.backend(tools=("iw", "ip")).capabilities()
        self.assertTrue(iw_only.scan.available)
        self.assertIn("cached", iw_only.scan.reason)
        blocked = self.backend(blocked=True).capabilities()
        self.assertIn("rfkill", blocked.scan.reason)

    def test_backend_never_runs_mutating_commands(self):
        b = self.backend({nm_list(FIELDS_FULL, "yes"): ok(fx.NMCLI_FULL), (IW, "dev", "wlp2s0", "link"): ok(fx.IW_LINK)})
        b.interfaces(); b.scan("wlp2s0"); b.current_connection("wlp2s0"); b.capabilities()
        forbidden = {"set", "connect", "disconnect", "up", "down", "add", "del", "unblock", "block", "on", "off", "modify", "monitor", "type"}
        for call in self.runner.calls:
            self.assertFalse(forbidden & set(call[1:]), call)


if __name__ == "__main__":
    unittest.main()
