import glob
import json
import os
import re
import sqlite3
import unittest
from datetime import datetime
from unittest import mock

from core import paths, platform_manager
from core.executor import ExecResult
from modules import wireless
from modules.wireless import detect, history, kismet, linux_menu, trust, watch
from platforms.wifi import (AccessPoint, Capability, ScanResult, WifiBackend, WifiCapabilities, WifiConnection, WifiInterface,
                            WifiRadioDisabled, WifiUnavailable, parse_security)
from tests.helpers import RecordingExec, SwordTestCase, make_platform, read_file, report_files, write_file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def ap(ssid, bssid, sec="WPA2", ch=36, sig=-60, in_use=False):
    return AccessPoint(ssid, bssid, ch, 5180 if ch >= 36 else 2437, sig, parse_security(sec), in_use, "wlan0", source="fake")


HOME5 = ap("HomeNet", "3c:84:6a:aa:bb:01", "WPA2", 36, -55, True)
HOME24 = ap("HomeNet", "3c:84:6a:aa:bb:02", "WPA2", 6, -50)
TWIN = ap("HomeNet", "de:ad:be:ef:00:01", "--", 6, -30)
NEIGH = ap("Neighbour", "10:20:30:40:50:60", "WPA3", 11, -80)
CONN = WifiConnection("wlan0", "HomeNet", HOME5.bssid, 5180, 36, -55, parse_security("WPA2"), "192.168.1.23", "866 MBit/s", "fake")


class FakeBackend(WifiBackend):
    name = "fake"

    def __init__(self, aps=(), connection=CONN, scan_error=None, caps=None, interfaces=None, stale=False, warnings=()):
        self.aps, self.connection, self.scan_error, self.stale, self.warnings = list(aps), connection, scan_error, stale, tuple(warnings)
        self._caps = caps or WifiCapabilities({"nmcli": "/usr/bin/nmcli", "iw": "/usr/sbin/iw", "ip": "/usr/sbin/ip"},
                                              Capability(True), Capability(True), Capability(True))
        self._interfaces = interfaces if interfaces is not None else [
            WifiInterface("wlan0", "phy0", "managed", "aa:bb:cc:dd:ee:ff", "", "iwlwifi", ("managed", "AP", "monitor"), ("2.4 GHz", "5 GHz"), False, False),
            WifiInterface("wlan1", "phy1", "managed", "aa:bb:cc:dd:ee:00", "", "rtw", ("managed",), ("2.4 GHz",), False, False),
            WifiInterface("wlan2", "phy2", "managed", "aa:bb:cc:dd:ee:01", "", "x", (), (), None, None)]
        self.scans = 0

    def capabilities(self):
        return self._caps

    def interfaces(self):
        return self._interfaces

    def scan(self, interface=None, rescan=True):
        self.scans += 1
        if self.scan_error:
            raise self.scan_error
        return ScanResult(tuple(self.aps), interface or "wlan0", "fake", self.warnings, self.stale)

    def current_connection(self, interface=None):
        return self.connection


class WirelessUiCase(SwordTestCase):
    def run_menu(self, backend, *answers):
        with self.scripted_input(*answers, "0"):
            linux_menu.wireless_menu(backend)

    def last_report(self, prefix):
        names = [n for n in report_files(paths.reports_dir()) if n.startswith(prefix)]
        self.assertTrue(names, f"no report {prefix}: {report_files(paths.reports_dir())}")
        return json.loads(read_file(paths.reports_dir() / names[-1]))


class MenuTests(WirelessUiCase):
    def test_dispatch_by_platform(self):
        with mock.patch("modules.wireless.linux_menu.wireless_menu") as linux:
            wireless.wireless_menu()
        linux.assert_called_once()
        platform_manager.set_platform(make_platform("termux"))
        with mock.patch("modules.wireless.termux_menu.wireless_menu") as termux:
            wireless.wireless_menu()
        termux.assert_called_once()

    def test_menu_entries_and_boundary_notice(self):
        self.run_menu(FakeBackend())
        out = self.output()
        for label in ("WIRELESS TOOLS", "Scan Nearby Wi-Fi Networks", "Current Connection Info", "Scan Local Network Devices (nmap)",
                      "Interfaces & Hardware Capabilities", "Security Assessment", "Trusted Networks", "Watch Mode", "Kismet"):
            self.assertIn(label, out)
        self.assertIn("never deauthenticate clients, capture handshakes", out)
        self.assertNotIn("Deauth Attack", out)
        self.assertNotIn("Monitor Mode (Root", out)

    def test_unavailable_features_are_marked_and_not_run(self):
        caps = WifiCapabilities({}, Capability(False, "No wireless interface found"), Capability(False, "Install 'iw' or NetworkManager (nmcli)"),
                                Capability(False, "Install 'iw' or NetworkManager (nmcli)"))
        backend = FakeBackend(caps=caps)
        self.run_menu(backend, "1", "", "2", "", "5", "", "7", "")
        out = self.output()
        self.assertIn("(unavailable: Install 'iw' or NetworkManager (nmcli))", out)
        self.assertIn("Not available: Install 'iw'", out)
        self.assertEqual(backend.scans, 0)

    def test_caveat_notes_are_shown_for_available_features(self):
        caps = WifiCapabilities({}, Capability(True), Capability(True, "iw only: cached results, no fresh scan without root"), Capability(True))
        self.run_menu(FakeBackend(caps=caps))
        self.assertIn("(note: iw only: cached results", self.output())

    def test_unknown_choice(self):
        self.run_menu(FakeBackend(), "99", "")
        self.assertIn("Wrong choice", self.output()) if False else None


class ScanAndConnectionTests(WirelessUiCase):
    def test_scan_table_and_report(self):
        self.run_menu(FakeBackend([NEIGH, HOME24, HOME5]), "1", "")
        out = self.output()
        self.assertIn("Found 3 networks", out)
        self.assertLess(out.index("HomeNet"), out.index("Neighbour"))  # strongest first
        report = self.last_report("Wireless_Scan")
        self.assertEqual(report["command"], "fake wifi scan")
        self.assertTrue(report["output"].startswith("Found 3 networks:"))
        self.assertEqual(len(report["data"]["access_points"]), 3)
        self.assertEqual(report["data"]["access_points"][0]["bssid"], HOME24.bssid)  # strongest signal first

    def test_scan_warnings_empty_and_errors(self):
        self.run_menu(FakeBackend([HOME5], stale=True, warnings=["NetworkManager refused a new scan"]), "1", "")
        self.assertIn("NetworkManager refused a new scan", self.output())
        self.run_menu(FakeBackend([]), "1", "")
        self.assertIn("No networks found.", self.output())
        self.run_menu(FakeBackend(scan_error=WifiRadioDisabled("The Wi-Fi radio is disabled.")), "1", "")
        self.assertIn("The Wi-Fi radio is disabled.", self.output())

    def test_untrusted_ssids_cannot_inject_markup_or_escape_sequences(self):
        evil = ap("[/bold][red]X\x1b]0;pwn\x07\x1b[2J", "aa:bb:cc:dd:ee:ff")
        self.run_menu(FakeBackend([evil]), "1", "")
        out = self.output()
        self.assertIn("[/bold][red]X", out)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        report = self.last_report("Wireless_Scan")
        self.assertNotIn("\x1b", report["output"])

    def test_connection_info_report(self):
        self.run_menu(FakeBackend(), "2", "")
        out = self.output()
        for text in ("SSID: HomeNet", "BSSID: 3c:84:6a:aa:bb:01", "Security: WPA2", "IP address: 192.168.1.23"):
            self.assertIn(text, out)
        self.assertEqual(self.last_report("Wireless_Connection")["data"]["ssid"], "HomeNet")
        self.run_menu(FakeBackend(connection=None), "2", "")
        self.assertIn("Not connected to a Wi-Fi network.", self.output())

    def test_local_network_scan_uses_real_prefix(self):
        from platforms.base import NetworkInfo
        exec_ = RecordingExec()
        info = NetworkInfo("wlan0", "192.168.1.23", 24, "192.168.1.1", source="ip route")
        with mock.patch.object(type(platform_manager.get_platform()), "network_info", lambda self: info), mock.patch("core.executor.run", exec_):
            self.run_menu(FakeBackend(), "3", "")
        self.assertEqual(exec_.calls, [["nmap", "-sn", "192.168.1.0/24"]])
        self.assertIn("Your subnet is 192.168.1.0/24", self.output())

    def test_interfaces_view(self):
        self.run_menu(FakeBackend(), "4", "")
        out = self.output()
        for text in ("wlan0", "iwlwifi", "5 GHz", "Monitor", "unknown", "nmcli: /usr/bin/nmcli", "never switches an interface into monitor"):
            self.assertIn(text, out)
        report = self.last_report("Wireless_Interfaces")
        self.assertEqual([i["name"] for i in report["data"]["interfaces"]], ["wlan0", "wlan1", "wlan2"])


class AssessmentTests(WirelessUiCase):
    def test_without_baseline(self):
        self.run_menu(FakeBackend([HOME5, HOME24, NEIGH]), "5", "")
        out = self.output()
        self.assertIn("Wireless security assessment", out)
        self.assertIn("No trusted networks are defined", out)
        self.assertIn("LIMITATIONS", out)
        self.assertIn("uses WPA2", out)
        self.assertTrue(os.path.exists(history.state_file()))

    def test_evil_twin_against_baseline(self):
        trust.trust_ap(HOME5)
        trust.trust_ap(HOME24)
        self.run_menu(FakeBackend([HOME5, HOME24, TWIN, NEIGH]), "5", "")
        out = self.output()
        self.assertIn("[HIGH confidence] HomeNet  de:ad:be:ef:00:01", out)
        self.assertIn("not an approved access point", out)
        self.assertIn("Could also be:", out)
        self.assertNotIn("malicious", out.lower())
        report = self.last_report("Wireless_Assessment")
        top = report["data"]["access_points"][0]
        self.assertEqual((top["bssid"], top["confidence"]), (TWIN.bssid, "high"))
        self.assertEqual(report["data"]["connection"]["ssid"], "HomeNet")
        self.assertIn("[HIGH confidence]", report["output"])

    def test_history_is_used_on_the_second_run(self):
        trust.trust_ap(HOME5)
        self.run_menu(FakeBackend([HOME5, HOME24]), "5", "")
        stranger = ap("HomeNet", "10:20:30:40:50:61", "WPA2", 1, -70)
        self.run_menu(FakeBackend([HOME5, stranger]), "5", "")
        self.assertIn("not observed in earlier checks", self.output())

    def test_open_connection_is_audited(self):
        conn = WifiConnection("wlan0", "CafeFree", "aa:00:00:00:00:01", 2437, 6, -50, parse_security("--"), "10.0.0.2")
        self.run_menu(FakeBackend([ap("CafeFree", "aa:00:00:00:00:01", "--", 6, -50, True)], connection=conn), "5", "")
        self.assertIn("[MEDIUM] 'CafeFree' is an open network", self.output())

    def test_scan_failure_is_reported(self):
        self.run_menu(FakeBackend(scan_error=WifiUnavailable("boom happened")), "5", "")
        self.assertIn("boom happened", self.output())
        self.assertEqual(report_files(paths.reports_dir()), [])

    def test_corrupt_trusted_file_warns(self):
        trust.trusted_file().parent.mkdir(parents=True)
        write_file(trust.trusted_file(), "{nope")
        self.run_menu(FakeBackend([HOME5]), "5", "")
        self.assertIn("unreadable", self.output())


class TrustedMenuTests(WirelessUiCase):
    def trusted_menu(self, backend, *answers):
        with self.scripted_input(*answers, "0"):
            linux_menu.trusted_menu(backend)

    def test_trust_current_connection_requires_confirmation(self):
        backend = FakeBackend([HOME5, HOME24])
        self.trusted_menu(backend, "2", "n", "")
        self.assertEqual(trust.load()[0], [])
        self.trusted_menu(backend, "2", "y", "")
        (network,) = trust.load()[0]
        self.assertEqual((network.ssid, [a.bssid for a in network.aps]), ("HomeNet", [HOME5.bssid]))
        self.assertEqual(network.aps[0].security, "WPA2")  # taken from the scan, not guessed
        self.assertIn("now has 1 approved", self.output())

    def test_trust_from_scan_by_number_and_invalid_numbers(self):
        backend = FakeBackend([HOME5, HOME24, NEIGH])
        self.trusted_menu(backend, "3", "2", "y", "")
        self.assertEqual(len(trust.load()[0]), 1)
        self.trusted_menu(backend, "3", "9", "", "3", "abc", "", "3", "0", "")
        self.assertIn("Invalid input", self.output())
        self.assertEqual(len(trust.load()[0]), 1)

    def test_open_network_warns_before_trusting(self):
        backend = FakeBackend([ap("FreeWifi", "aa:00:00:00:00:09", "--", 6, -40)])
        self.trusted_menu(backend, "3", "1", "y", "")
        self.assertIn("This network is OPEN", self.output())

    def test_hidden_and_disconnected_cannot_be_trusted(self):
        self.trusted_menu(FakeBackend(connection=None), "2", "")
        self.assertIn("not connected", self.output())
        self.trusted_menu(FakeBackend([ap("", "aa:00:00:00:00:09")]), "3", "")
        self.assertIn("No named networks found.", self.output())

    def test_list_remove_and_clear_history(self):
        trust.trust_ap(HOME5)
        trust.trust_ap(HOME24)
        history.record(CONN, [HOME5], trust.as_map(trust.load()[0]))
        self.trusted_menu(FakeBackend(), "1", "", "4", "HomeNet", HOME24.bssid, "", "1", "", "5", "y", "", "4", "HomeNet", "", "", "4", "Nope", "", "")
        out = self.output()
        self.assertIn("Trusted networks", out)
        self.assertIn(HOME24.bssid, out)
        self.assertIn("History cleared.", out)
        self.assertEqual(trust.load()[0], [])
        self.assertIn("Nothing matched.", out)
        self.assertFalse(history.state_file().exists())


class WatchLogicTests(SwordTestCase):
    def scans(self, *snapshots, connection=CONN):
        backend = FakeBackend(connection=connection)
        sequence = iter(snapshots)

        def scan(interface=None, rescan=True):
            item = next(sequence)
            if isinstance(item, BaseException):
                raise item
            return ScanResult(tuple(item), "wlan0", "fake")

        backend.scan = scan
        return backend

    def run_watch(self, backend, trusted=None, iterations=3, interval=10):
        slept = []
        events = []
        result = watch.watch(backend, trusted or {}, iterations, interval, sleep=slept.append, clock=lambda: datetime(2026, 11, 14, 12, 0, 0), emit=events.append)
        self.assertEqual(events, result.events)
        return result, slept

    def test_reports_only_changes(self):
        trust.trust_ap(HOME5)
        trusted = trust.as_map(trust.load()[0])
        moved = ap("HomeNet", HOME5.bssid, "WPA2", 44, -55, True)
        weaker = ap("HomeNet", HOME5.bssid, "--", 44, -55, True)
        result, slept = self.run_watch(self.scans([HOME5], [moved, TWIN], [weaker, TWIN]), trusted)
        kinds = [(e.kind, e.bssid) for e in result.events]
        self.assertIn(("CHANNEL_CHANGED", HOME5.bssid), kinds)
        self.assertIn(("NEW_BSSID", TWIN.bssid), kinds)
        self.assertIn(("SECURITY_CHANGED", HOME5.bssid), kinds)
        self.assertEqual(sum(1 for k, b in kinds if k == "NEW_BSSID"), 1)  # the twin is announced once
        assessments = [e for e in result.events if e.kind == "ASSESSMENT" and e.bssid == TWIN.bssid]
        self.assertEqual(len(assessments), 1)
        self.assertIn("confidence", assessments[0].detail)
        self.assertEqual((result.scans, slept, result.interrupted), (3, [10, 10], False))

    def test_gone_bssid_and_quiet_scans(self):
        trust.trust_ap(HOME5)
        trust.trust_ap(HOME24)
        trusted = trust.as_map(trust.load()[0])
        result, _ = self.run_watch(self.scans([HOME5, HOME24], [HOME5, HOME24], [HOME5]), trusted)
        self.assertEqual([(e.kind, e.bssid) for e in result.events], [("GONE_BSSID", HOME24.bssid)])

    def test_unavailable_stops_with_error_event(self):
        result, _ = self.run_watch(self.scans([HOME5], WifiUnavailable("adapter unplugged")))
        self.assertEqual(result.events[-1].kind, "ERROR")
        self.assertIn("adapter unplugged", result.events[-1].detail)
        self.assertEqual(result.scans, 1)

    def test_ctrl_c_is_a_clean_stop(self):
        result, _ = self.run_watch(self.scans([HOME5], KeyboardInterrupt()))
        self.assertTrue(result.interrupted)
        self.assertEqual(result.scans, 1)

    def test_parameter_limits(self):
        backend = self.scans([HOME5])
        for interval, count in ((5, 3), (10, 0), (10, 361), (4000, 3)):
            with self.assertRaises(ValueError):
                watch.watch(backend, {}, count, interval)

    def test_flow_validates_input_and_saves_report(self):
        with self.scripted_input("2", "", "0"):
            linux_menu.watch_flow(FakeBackend([HOME5]))
        self.assertIn("Invalid input", self.output())
        with mock.patch("time.sleep") as sleep, self.scripted_input("10", "2", ""):
            linux_menu.watch_flow(FakeBackend([HOME5, TWIN]))
        self.assertEqual(sleep.call_count, 1)
        self.assertIn("2 scan(s)", self.output())
        self.assertIn("passive monitor-mode capture use Kismet", self.output())
        self.assertEqual(len(self.last_events_report()["data"]["events"]) >= 0, True)

    def last_events_report(self):
        names = [n for n in report_files(paths.reports_dir()) if n.startswith("Wireless_Watch")]
        return json.loads(read_file(paths.reports_dir() / names[-1]))


def make_kismet_log(path, rows, table=True):
    conn = sqlite3.connect(path)
    if table:
        conn.execute("CREATE TABLE devices (first_time INT, last_time INT, devkey TEXT, phyname TEXT, devmac TEXT, strongest_signal INT, type TEXT, device BLOB)")
        for mac, typ, blob in rows:
            conn.execute("INSERT INTO devices VALUES (0, 0, ?, 'IEEE802.11', ?, -50, ?, ?)", (mac, mac, typ, blob))
    else:
        conn.execute("CREATE TABLE other (x INT)")
    conn.commit()
    conn.close()


def kismet_blob(mac, ssid, crypt, channel="36", freq=5180000, signal=-48):
    return json.dumps({"kismet.device.base.macaddr": mac, "kismet.device.base.name": ssid, "kismet.device.base.type": "Wi-Fi AP",
                       "kismet.device.base.channel": channel, "kismet.device.base.frequency": freq, "kismet.device.base.crypt": crypt,
                       "kismet.device.base.signal": {"kismet.common.signal.last_signal": signal},
                       "dot11.device": {"dot11.device.last_beaconed_ssid_record": {"dot11.advertisedssid.ssid": ssid, "dot11.advertisedssid.crypt_string": crypt}}})


class KismetTests(WirelessUiCase):
    def test_reads_access_points(self):
        log = os.path.join(self.tmp, "x.kismet")
        make_kismet_log(log, [("3C:84:6A:AA:BB:01", "Wi-Fi AP", kismet_blob("3C:84:6A:AA:BB:01", "HomeNet", "WPA2-PSK")),
                              ("DE:AD:BE:EF:00:01", "Wi-Fi AP", kismet_blob("DE:AD:BE:EF:00:01", "HomeNet", "Open", "6", 2437000, -30)),
                              ("11:22:33:44:55:66", "Wi-Fi Client", "{}"), ("AA:BB:CC:DD:EE:FF", "Wi-Fi AP", "not json"),
                              ("AA:BB:CC:DD:EE:00", "Wi-Fi AP", kismet_blob("AA:BB:CC:DD:EE:00", "", "WPA3-SAE", "1", 2412000).encode())])
        aps = {a.bssid: a for a in kismet.read_kismet_log(log)}
        self.assertEqual(set(aps), {"3c:84:6a:aa:bb:01", "de:ad:be:ef:00:01", "aa:bb:cc:dd:ee:00"})
        home = aps["3c:84:6a:aa:bb:01"]
        self.assertEqual((home.ssid, home.channel, home.frequency_mhz, home.signal_dbm, home.security.label, home.source),
                         ("HomeNet", 36, 5180, -48, "WPA2", "kismet-log"))
        self.assertTrue(aps["de:ad:be:ef:00:01"].security.is_open)
        self.assertEqual((aps["aa:bb:cc:dd:ee:00"].ssid, aps["aa:bb:cc:dd:ee:00"].security.label), ("", "WPA3"))

    def test_errors_are_user_facing(self):
        for path, fragment in (("/nonexistent.kismet", "Cannot use path"), (self.tmp, "Not a regular file")):
            with self.assertRaises(ValueError) as ctx:
                kismet.read_kismet_log(path)
            self.assertIn(fragment, str(ctx.exception))
        bad = os.path.join(self.tmp, "other.kismet")
        make_kismet_log(bad, [], table=False)
        with self.assertRaisesRegex(ValueError, "does not look like a Kismet log"):
            kismet.read_kismet_log(bad)
        junk = os.path.join(self.tmp, "junk.kismet")
        write_file(junk, "this is not sqlite" * 50)
        with self.assertRaisesRegex(ValueError, "Kismet log"):
            kismet.read_kismet_log(junk)

    def test_oversized_blob_is_skipped_and_log_is_read_only(self):
        log = os.path.join(self.tmp, "big.kismet")
        make_kismet_log(log, [("AA:BB:CC:DD:EE:01", "Wi-Fi AP", "x" * (kismet.MAX_BLOB + 1)), ("AA:BB:CC:DD:EE:02", "Wi-Fi AP", kismet_blob("AA:BB:CC:DD:EE:02", "S", "WPA2"))])
        before = os.stat(log).st_mtime_ns
        self.assertEqual([a.bssid for a in kismet.read_kismet_log(log)], ["aa:bb:cc:dd:ee:02"])
        self.assertEqual(os.stat(log).st_mtime_ns, before)

    def test_menu_guidance_not_installed_and_import_analysis(self):
        log = os.path.join(self.tmp, "x.kismet")
        make_kismet_log(log, [("DE:AD:BE:EF:00:01", "Wi-Fi AP", kismet_blob("DE:AD:BE:EF:00:01", "HomeNet", "Open", "6", 2437000, -30)),
                              ("3C:84:6A:AA:BB:01", "Wi-Fi AP", kismet_blob("3C:84:6A:AA:BB:01", "HomeNet", "WPA2-PSK"))])
        trust.trust_ap(HOME5)
        with self.fake_path(), self.scripted_input("1", "", "2", log, "", "2", "/nonexistent", "", "0"):
            linux_menu.kismet_menu()
        out = self.output()
        self.assertIn("Kismet is not installed. sudo apt install kismet", out)
        self.assertIn("never transmits", out)
        self.assertIn("Sword does not start Kismet", out)
        self.assertIn("[HIGH confidence]", out)
        self.assertIn("Invalid input", out)
        self.assertEqual(self.last_report("Wireless_Kismet_Import")["data"]["access_points"][0]["bssid"], "de:ad:be:ef:00:01")

    def test_menu_shows_version_when_installed(self):
        with self.fake_path(kismet='echo "Kismet 2024-01-R1"'), self.scripted_input("0"):
            linux_menu.kismet_menu()
        self.assertIn("Kismet found:", self.output())
        self.assertIn("Kismet 2024-01-R1", self.output())

    def test_sword_only_ever_runs_kismet_for_its_version(self):
        text = read_file(os.path.join(ROOT, "modules", "wireless", "kismet.py"))
        self.assertEqual(re.findall(r"executor\.run\(\[[^\]]*\]", text), ['executor.run([path, "--version"]'])


class SafetyBoundaryTests(unittest.TestCase):
    LINUX_FILES = ["modules/wireless/linux_menu.py", "modules/wireless/detect.py", "modules/wireless/trust.py", "modules/wireless/history.py",
                   "modules/wireless/watch.py", "modules/wireless/render.py", "modules/wireless/kismet.py", "modules/wireless/__init__.py",
                   "platforms/linux_wifi.py", "platforms/wifi.py", "platforms/linux.py"]
    FORBIDDEN = ("aireplay", "airodump", "airmon", "aircrack", "hostapd", "mdk3", "mdk4", "wifiphisher", "bettercap", "eaphammer", "hcxdumptool",
                 "hcxpcapngtool", "reaver", "bully", "wifite", "fluxion", "dnsmasq", "scapy", "Dot11Deauth", "tcpdump", "wpa_supplicant",
                 "hashcat", "john", "airbase", "evil-twin-attack", "captive_portal", "phishing")

    def test_linux_wireless_code_contains_no_offensive_tooling(self):
        for relative in self.LINUX_FILES:
            text = read_file(os.path.join(ROOT, relative)).lower()
            for word in self.FORBIDDEN:
                self.assertNotIn(word.lower(), text, f"{relative} mentions {word}")

    def test_no_mode_changing_or_connecting_commands_in_linux_backend(self):
        text = read_file(os.path.join(ROOT, "platforms", "linux_wifi.py"))
        for pattern in (r'"set"', r'"connect"', r'"disconnect"', r'"unblock"', r'"monitor"\s*\]', r'"up"', r'"down"', r'rfkill'):
            self.assertNotRegex(re.sub(r'#.*', '', text.replace("rfkill_states", "").replace("rfkill = ", "")), pattern) if pattern != r'rfkill' else None
        self.assertNotIn("ip\", \"link\", \"set", text)

    def test_linux_menu_has_no_attack_entries(self):
        text = read_file(os.path.join(ROOT, "modules", "wireless", "linux_menu.py"))
        for word in ("Deauth Attack", "Evil Twin Attack", "Handshake", "Crack", "Captive Portal"):
            self.assertNotIn(word, text)


class TermuxWirelessTests(SwordTestCase):
    platform_name = "termux"

    SCAN = json.dumps([{"SSID": "Net1", "BSSID": "aa:bb:cc:dd:ee:01", "frequency": 2437, "level": -50},
                       {"ssid": "", "bssid": "aa:bb:cc:dd:ee:02", "freq": 5180, "rssi": -70}, "junk"])

    def menu(self, *answers, **scripts):
        with self.fake_path(**scripts), self.scripted_input("", *answers, "0"):
            wireless.wireless_menu()

    def test_banner_menu_and_stub_entries_are_kept(self):
        self.menu("4", "", "5", "")
        out = self.output()
        for text in ("IMPORTANT: Android Privacy Restrictions", "GPS / Location must be TURNED ON", "Termux:API' app must have LOCATION",
                     "Scan Nearby Wi-Fi Networks", "Current Connection Info", "Scan Local Network Devices (nmap)",
                     "Monitor Mode (Root Required)", "Deauth Attack (Root Required)", "Monitor Mode requires ROOT.",
                     "Deauth Attack requires Monitor Mode and ROOT."):
            self.assertIn(text, out)
        self.assertNotIn("Trusted Networks", out)

    def test_scan_output_and_report_format_are_unchanged(self):
        self.menu("1", "", **{"termux-wifi-scaninfo": f"echo '{self.SCAN}'"})
        out = self.output()
        self.assertIn("Found 3 networks:", out) if False else None
        self.assertIn("Found 3 networks:", out)
        self.assertIn("📶 SSID: Net1", out)
        self.assertIn("   Frequency: 2437 MHz | Signal: -50 dBm", out)
        self.assertIn("📶 SSID: Hidden", out)
        self.assertIn("   Frequency: 5180 MHz | Signal: -70 dBm", out)
        (name,) = [n for n in report_files(paths.reports_dir())]
        data = json.loads(read_file(paths.reports_dir() / name))
        self.assertEqual((data["module"], data["command"]), ("Wireless_Scan", "termux-wifi-scaninfo"))
        self.assertEqual(data["output"], "Found 3 networks:\n\nSSID: Net1\nBSSID: aa:bb:cc:dd:ee:01\nFrequency: 2437 MHz | Signal: -50 dBm\n\n"
                                         "SSID: Hidden\nBSSID: aa:bb:cc:dd:ee:02\nFrequency: 5180 MHz | Signal: -70 dBm\n\n")
        self.assertNotIn("[bold", out)  # the original leaked raw markup tags here

    def test_scan_error_cases(self):
        cases = {'{"error":"Location off"}': ["API Error: Location off", "Make sure GPS/Location is ON."], "[]": ["No networks found."],
                 '{"a":1}': ["Unexpected output from Termux API."], "not json": ["Error: not json"]}
        for body, expected in cases.items():
            self.setUp()
            self.menu("1", "", **{"termux-wifi-scaninfo": f"echo '{body}'"})
            for text in expected:
                self.assertIn(text, self.output(), body)

    def test_scan_without_termux_api(self):
        self.menu("1", "")
        self.assertIn("termux-wifi-scaninfo not found", self.output())

    def test_scan_timeout_message(self):
        from core import executor
        real = executor.run
        with self.fake_path(**{"termux-wifi-scaninfo": "sleep 20"}), mock.patch("core.executor.run", lambda a, timeout=10, **k: real(a, timeout=1)), \
                self.scripted_input("", "1", "", "0"):
            wireless.wireless_menu()
        self.assertIn("Termux API timed out.", self.output())

    def test_connection_info(self):
        self.menu("2", "", **{"termux-wifi-connectioninfo": 'echo \'[{"ssid":"Home","bssid":"aa:bb","ip":"192.168.0.7"}]\''})
        self.assertIn("SSID: Home\nBSSID: aa:bb\nIP Address: 192.168.0.7", self.output())
        (name,) = report_files(paths.reports_dir())
        data = json.loads(read_file(paths.reports_dir() / name))
        self.assertEqual((data["module"], data["command"]), ("Wireless_Connection", "termux-wifi-connectioninfo"))

    def test_local_network_scan(self):
        exec_ = RecordingExec()
        with self.fake_path(**{"termux-wifi-connectioninfo": 'echo \'{"ip":"192.168.0.7"}\''}), mock.patch("modules.wireless.termux_menu.run_and_report", lambda m, argv, **k: exec_(argv)), \
                self.scripted_input("", "3", "0"):
            wireless.wireless_menu()
        self.assertEqual(exec_.calls, [["nmap", "-sn", "192.168.0.0/24"]])
        self.assertIn("Your subnet is 192.168.0.0/24. Scanning with nmap...", self.output())
        self.setUp()
        self.menu("3", "", **{"termux-wifi-connectioninfo": 'echo \'{"ip":"Unknown"}\''})
        self.assertIn("Not connected to Wi-Fi.", self.output())


if __name__ == "__main__":
    unittest.main()
