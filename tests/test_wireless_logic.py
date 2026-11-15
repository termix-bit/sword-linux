import json
import os
import stat
import unittest
from datetime import datetime, timedelta

from modules.wireless import detect, history, trust
from modules.wireless.detect import CONFIDENCE_ORDER, Indicator, analyze, confidence_of, lookalike_reason
from platforms.wifi import AccessPoint, WifiConnection, parse_security
from tests.helpers import SwordTestCase

NOW = datetime(2026, 11, 14, 12, 0, 0)


def ap(ssid, bssid, sec="WPA2", ch=36, freq=None, sig=-60, in_use=False, tkip=False):
    freq = freq or (5180 if ch >= 36 else 2437)
    return AccessPoint(ssid, bssid, ch, freq, sig, parse_security(sec, tkip=tkip), in_use, "wlan0")


HOME5 = ap("HomeNet", "3c:84:6a:aa:bb:01", "WPA2", 36, sig=-55)
HOME24 = ap("HomeNet", "3c:84:6a:aa:bb:02", "WPA2", 6, sig=-50)


class LogicCase(SwordTestCase):
    def trusted(self, *aps):
        for a in aps:
            trust.trust_ap(a, now=NOW)
        return trust.as_map(trust.load()[0])

    def assess(self, scan, trusted=None, connection=None, previous=None):
        return analyze(scan, connection, trusted if trusted is not None else self.trusted(HOME5, HOME24), previous, NOW)

    def by_bssid(self, assessment):
        return {a.ap.bssid: a for a in assessment.aps}


class TrustStoreTests(LogicCase):
    def test_trust_merge_and_permissions(self):
        n1 = trust.trust_ap(HOME5, "my router", NOW)
        self.assertEqual((n1.ssid, len(n1.aps), n1.added, n1.note), ("HomeNet", 1, "2026-11-14 12:00", "my router"))
        n2 = trust.trust_ap(HOME24, now=NOW)
        self.assertEqual(n2.bssids, {HOME5.bssid, HOME24.bssid})
        self.assertEqual(n2.note, "my router")
        trust.trust_ap(ap("HomeNet", HOME5.bssid, "WPA3", 36), now=NOW)  # re-trusting updates, never duplicates
        (network,), problems = trust.load()
        self.assertEqual((len(network.aps), problems), (2, []))
        self.assertEqual(network.ap(HOME5.bssid).security, "WPA3")
        self.assertEqual(stat.S_IMODE(os.stat(trust.trusted_file()).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(trust.trusted_file().parent).st_mode), 0o700)
        self.assertEqual(network.min_rank, 4)

    def test_cannot_trust_hidden_or_invalid_ssids(self):
        for bad in ("", "x" * 33, "a\0b", "é" * 17):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                trust.trust_ap(ap(bad, "aa:bb:cc:dd:ee:ff"))
        self.assertEqual(trust.load(), ([], []))

    def test_untrust(self):
        trust.trust_ap(HOME5, now=NOW)
        trust.trust_ap(HOME24, now=NOW)
        self.assertTrue(trust.untrust("HomeNet", HOME5.bssid.upper()))
        self.assertEqual(trust.load()[0][0].bssids, {HOME24.bssid})
        self.assertFalse(trust.untrust("HomeNet", HOME5.bssid))
        self.assertTrue(trust.untrust("HomeNet"))
        self.assertEqual(trust.load()[0], [])
        self.assertFalse(trust.untrust("Nope"))
        with self.assertRaises(ValueError):
            trust.untrust("HomeNet", "not-a-mac")

    def test_corrupt_and_malicious_store(self):
        path = trust.trusted_file()
        path.parent.mkdir(parents=True)
        path.write_text("{broken")
        networks, problems = trust.load()
        self.assertEqual(networks, [])
        self.assertIn("unreadable", problems[0])
        good = {"ssid": "Good", "aps": [{"bssid": "aa:bb:cc:dd:ee:ff", "security": "WPA2", "rank": 4, "channel": 6, "band": "2.4 GHz"}]}
        bad = [{"ssid": "BadMac", "aps": [{"bssid": "zz", "rank": 4}]}, {"ssid": "BadRank", "aps": [{"bssid": "aa:bb:cc:dd:ee:00", "rank": 99}]},
               {"ssid": "NoAps", "aps": []}, {"ssid": "", "aps": [{"bssid": "aa:bb:cc:dd:ee:01", "rank": 1}]}, "string", 5,
               {"ssid": "Good", "aps": [{"bssid": "aa:bb:cc:dd:ee:02", "rank": 1}]},
               {"ssid": "Chan", "aps": [{"bssid": "aa:bb:cc:dd:ee:03", "rank": 1, "channel": "six"}]}]
        path.write_text(json.dumps({"networks": [good, *bad]}))
        networks, problems = trust.load()
        self.assertEqual([n.ssid for n in networks], ["Good"])
        self.assertEqual(len(problems), len(bad))
        path.write_text('["list"]')
        self.assertIn("unexpected format", trust.load()[1][0])


class HistoryTests(LogicCase):
    def test_only_trusted_ssids_and_last_connection_are_remembered(self):
        trusted = self.trusted(HOME5)
        neighbour = ap("NeighbourWiFi", "11:22:33:44:55:66")
        conn = WifiConnection("wlan0", "HomeNet", HOME5.bssid, 5180, 36, -55, HOME5.security)
        history.record(conn, [HOME5, neighbour], trusted, NOW)
        state = history.load()
        self.assertEqual(list(state["trusted_seen"]), ["HomeNet"])
        self.assertNotIn("NeighbourWiFi", json.dumps(state))
        self.assertNotIn("11:22:33:44:55:66", json.dumps(state))
        self.assertEqual(state["last_connection"]["bssid"], HOME5.bssid)
        self.assertEqual(stat.S_IMODE(os.stat(history.state_file()).st_mode), 0o600)

    def test_first_seen_is_preserved_last_seen_updates(self):
        trusted = self.trusted(HOME5)
        history.record(None, [HOME5], trusted, NOW)
        history.record(None, [HOME5], trusted, NOW + timedelta(days=5))
        entry = history.load()["trusted_seen"]["HomeNet"][HOME5.bssid]
        self.assertEqual((entry["first_seen"], entry["last_seen"]), ("2026-11-14 12:00:00", "2026-11-19 12:00:00"))

    def test_disconnected_keeps_previous_connection(self):
        trusted = self.trusted(HOME5)
        conn = WifiConnection("wlan0", "HomeNet", HOME5.bssid)
        history.record(conn, [], trusted, NOW)
        history.record(None, [], trusted, NOW)
        self.assertEqual(history.load()["last_connection"]["ssid"], "HomeNet")

    def test_bounds(self):
        trusted = self.trusted(HOME5)
        for i in range(40):
            history.record(None, [ap("HomeNet", f"02:00:00:00:00:{i:02x}")], trusted, NOW + timedelta(minutes=i))
        self.assertLessEqual(len(history.load()["trusted_seen"]["HomeNet"]), history.MAX_BSSIDS)

    def test_corrupt_state_means_no_history_and_clear(self):
        history.state_file().parent.mkdir(parents=True)
        history.state_file().write_text("{nope")
        self.assertEqual(history.load(), {"last_connection": None, "trusted_seen": {}})
        history.state_file().write_text("[1]")
        self.assertEqual(history.load()["trusted_seen"], {})
        self.assertTrue(history.clear())
        self.assertFalse(history.clear())


class LookalikeTests(unittest.TestCase):
    def test_detected(self):
        cases = {"homenet": "case", "HomeNet ": "case", "Home-Net": "case", "Home Net": "case", "Hоmenet": "visually", "H0meNet": "visually",
                 "HomeNeI": "single character", "HomeNe": "single character", "HomeNetx": "single character", "Ηomenet": "visually", "HomeNet\u200b": "case"}
        for candidate, hint in cases.items():
            with self.subTest(candidate=candidate):
                reason = lookalike_reason(candidate, "HomeNet")
                self.assertIsNotNone(reason, candidate)
                self.assertIn(hint, reason)

    def test_not_detected(self):
        for candidate in ("HomeNet", "", "OtherNetwork", "HomeNet-Guest", "Cafe", "HomeNet2024", "HomeNet5", "HomeNet-2G"):
            self.assertIsNone(lookalike_reason(candidate, "HomeNet"), candidate)
        self.assertIsNone(lookalike_reason("ab", "ac"))  # too short to compare by edit distance
        self.assertIsNone(lookalike_reason("Wifi-5", "Wifi-6"))
        self.assertIsNone(lookalike_reason("Cafe-2G", "Cafe-5G"))
        self.assertIsNone(lookalike_reason("Apt101", "Apt102"))


class ConfidenceRuleTests(unittest.TestCase):
    def ind(self, category, points, code="X"):
        return Indicator(code, category, points, "e")

    def test_no_single_indicator_exceeds_low(self):
        for category in ("identity", "security", "radio", "naming", "behavior"):
            for points in (1, 2, 3, 4, 10):
                self.assertEqual(confidence_of([self.ind(category, points)]), "low" if points else "none", (category, points))

    def test_two_indicators_of_one_category_stay_low(self):
        self.assertEqual(confidence_of([self.ind("security", 4), self.ind("security", 3)]), "low")

    def test_medium_and_high_thresholds(self):
        self.assertEqual(confidence_of([self.ind("identity", 2), self.ind("radio", 1)]), "medium")
        self.assertEqual(confidence_of([self.ind("identity", 2), self.ind("security", 4)]), "high")
        self.assertEqual(confidence_of([self.ind("radio", 2), self.ind("naming", 2), self.ind("behavior", 1)]), "medium")  # high needs identity/security
        self.assertEqual(confidence_of([self.ind("identity", 2), self.ind("radio", 1), self.ind("identity", -1)]), "low")
        self.assertEqual(confidence_of([]), "none")
        self.assertEqual(confidence_of([self.ind("identity", 1), self.ind("identity", -1)]), "none")
        self.assertEqual(confidence_of([self.ind("behavior", 0)]), "none")


class DetectionScenarioTests(LogicCase):
    def test_clean_environment_has_no_findings(self):
        a = self.assess([HOME5, HOME24, ap("Neighbour", "10:20:30:40:50:60", "WPA2", 11, sig=-80)])
        self.assertEqual(a.highest(), "none")
        self.assertEqual(a.flagged(), [])
        self.assertEqual((a.notes, a.duplicates), ((), (("HomeNet", (HOME5.bssid, HOME24.bssid)),)))
        self.assertTrue(all(r.trusted for r in a.aps if r.ap.ssid == "HomeNet"))

    def test_classic_evil_twin_is_high_with_evidence(self):
        twin = ap("HomeNet", "de:ad:be:ef:00:01", "--", 6, sig=-30)
        a = self.assess([HOME5, HOME24, twin])
        result = self.by_bssid(a)[twin.bssid]
        self.assertEqual(result.confidence, "high")
        codes = {i.code for i in result.indicators}
        self.assertEqual(codes, {"UNTRUSTED_BSSID", "SECURITY_DOWNGRADE", "LOCALLY_ADMINISTERED_BSSID", "STRONGER_THAN_TRUSTED"})
        text = " ".join(i.evidence for i in result.indicators)
        self.assertIn("not an approved access point", text)
        self.assertIn("advertises OPEN", text)
        for i in result.indicators:
            self.assertTrue(i.false_positive, i.code)  # every indicator explains legitimate causes
        self.assertEqual(a.aps[0].ap.bssid, twin.bssid)  # sorted first
        self.assertEqual(a.flagged("high"), [result])

    def test_mesh_node_with_same_vendor_and_security_is_only_low(self):
        node = ap("HomeNet", "3c:84:6a:aa:bb:09", "WPA2", 11, sig=-70)
        r = self.by_bssid(self.assess([HOME5, HOME24, node]))[node.bssid]
        self.assertEqual(r.confidence, "low")
        self.assertEqual({i.code for i in r.indicators}, {"UNTRUSTED_BSSID", "SAME_VENDOR_AS_TRUSTED"})
        self.assertEqual(r.points, 1)

    def test_unknown_bssid_stronger_signal_is_medium_not_high(self):
        stranger = ap("HomeNet", "10:20:30:40:50:60", "WPA2", 1, sig=-30)
        r = self.by_bssid(self.assess([HOME5, HOME24, stranger]))[stranger.bssid]
        self.assertEqual((r.confidence, r.points), ("medium", 3))

    def test_security_downgrade_on_trusted_bssid_alone_is_low(self):
        downgraded = ap("HomeNet", HOME5.bssid, "--", 36)
        r = self.by_bssid(self.assess([downgraded, HOME24]))[HOME5.bssid]
        self.assertEqual(r.confidence, "low")
        self.assertEqual([i.code for i in r.indicators], ["SECURITY_DOWNGRADE"])
        self.assertTrue(r.trusted)
        self.assertIn("was recorded with WPA2 but now advertises OPEN", r.indicators[0].evidence)

    def test_upgrade_is_never_a_downgrade(self):
        r = self.by_bssid(self.assess([ap("HomeNet", HOME5.bssid, "WPA3", 36), HOME24]))[HOME5.bssid]
        self.assertEqual(r.indicators, ())

    def test_channel_change_alone_is_not_flagged_but_is_noted(self):
        r = self.by_bssid(self.assess([ap("HomeNet", HOME5.bssid, "WPA2", 44, freq=5220), HOME24]))[HOME5.bssid]
        self.assertEqual(r.confidence, "none")
        self.assertEqual([i.code for i in r.indicators], ["CHANNEL_CHANGED"])

    def test_band_change_is_a_radio_indicator(self):
        r = self.by_bssid(self.assess([ap("HomeNet", HOME5.bssid, "WPA2", 6, freq=2437), HOME24]))[HOME5.bssid]
        self.assertEqual([(i.code, i.category) for i in r.indicators], [("BAND_CHANGED", "radio")])
        self.assertEqual(r.confidence, "low")

    def test_same_bssid_on_two_channels(self):
        rows = [ap("Net", "aa:bb:cc:00:00:01", "WPA2", 1, sig=-50), ap("Net", "aa:bb:cc:00:00:01", "WPA2", 36, sig=-60)]
        a = analyze(rows, None, {}, None, NOW)
        self.assertTrue(all(r.indicators and r.indicators[0].code == "BSSID_ON_MULTIPLE_CHANNELS" for r in a.aps))
        self.assertEqual(a.highest(), "low")

    def test_lookalike_alone_low_but_with_open_security_high(self):
        trusted = self.trusted(HOME5, HOME24)
        same_sec = ap("HomeNeI", "10:20:30:40:50:60", "WPA2", 6)
        open_twin = ap("H0meNet", "10:20:30:40:50:61", "--", 6)
        a = analyze([HOME5, same_sec, open_twin], None, trusted, None, NOW)
        got = self.by_bssid(a)
        self.assertEqual(got[same_sec.bssid].confidence, "low")
        self.assertEqual({i.code for i in got[open_twin.bssid].indicators}, {"LOOKALIKE_SSID", "SECURITY_MISMATCH_LOOKALIKE"})
        self.assertEqual(got[open_twin.bssid].confidence, "high")

    def test_unrelated_name_is_ignored(self):
        a = self.assess([HOME5, ap("HomeNet-Guest", "10:20:30:40:50:60", "--", 6)])
        self.assertEqual(a.highest(), "none")

    def test_without_baseline_only_generic_checks_run_and_user_is_told(self):
        a = analyze([ap("Cafe", "aa:00:00:00:00:01", "WPA2"), ap("Cafe", "aa:00:00:00:00:02", "--"), ap("HomeNet", "3c:84:6a:aa:bb:01", "--")],
                    None, {}, None, NOW)
        got = self.by_bssid(a)
        self.assertEqual([i.code for i in got["aa:00:00:00:00:02"].indicators], ["MIXED_SECURITY_SAME_SSID"])
        self.assertEqual(got["aa:00:00:00:00:02"].confidence, "low")
        self.assertEqual(got["3c:84:6a:aa:bb:01"].indicators, ())
        self.assertIn("No trusted networks", a.notes[0])
        self.assertEqual(a.duplicates, (("Cafe", ("aa:00:00:00:00:01", "aa:00:00:00:00:02")),))

    def test_public_hotspot_with_all_open_aps_is_not_flagged(self):
        a = analyze([ap("Airport", "aa:00:00:00:00:01", "--"), ap("Airport", "aa:00:00:00:00:02", "--")], None, {}, None, NOW)
        self.assertEqual(a.highest(), "none")

    def test_hidden_ssids_are_never_compared_by_name(self):
        a = self.assess([HOME5, ap("", "10:20:30:40:50:60", "WPA2", 6)])
        self.assertEqual(a.highest(), "none")

    def test_history_new_vs_persistent_bssid(self):
        trusted = self.trusted(HOME5, HOME24)
        stranger = ap("HomeNet", "10:20:30:40:50:60", "WPA2", 1, sig=-70)
        history.record(None, [HOME5, HOME24], trusted, NOW - timedelta(days=10))
        new = self.by_bssid(self.assess([HOME5, stranger], trusted, previous=history.load()))[stranger.bssid]
        self.assertIn("NEW_BSSID", {i.code for i in new.indicators})
        history.record(None, [stranger], trusted, NOW - timedelta(days=9))
        old = self.by_bssid(self.assess([HOME5, stranger], trusted, previous=history.load()))[stranger.bssid]
        self.assertIn("PERSISTENT_BSSID", {i.code for i in old.indicators})
        self.assertLess(old.points, new.points)
        self.assertEqual((new.confidence, old.confidence), ("medium", "low"))  # 2+1 vs 2-1
        # no history for the network at all: nothing is concluded from absence
        fresh = self.by_bssid(analyze([HOME5, stranger], None, trusted, {"trusted_seen": {}}, NOW))[stranger.bssid]
        self.assertNotIn("NEW_BSSID", {i.code for i in fresh.indicators})

    def test_bssid_change_between_connections(self):
        trusted = self.trusted(HOME5, HOME24)
        prev = {"last_connection": {"ssid": "HomeNet", "bssid": HOME5.bssid}}
        roam = WifiConnection("wlan0", "HomeNet", HOME24.bssid)
        r = self.by_bssid(self.assess([HOME5, ap("HomeNet", HOME24.bssid, "WPA2", 6, in_use=True)], trusted, roam, prev))[HOME24.bssid]
        self.assertEqual([(i.code, i.points) for i in r.indicators], [("BSSID_CHANGED", 0)])  # approved roam: informational
        self.assertTrue(r.connected)
        odd = ap("HomeNet", "10:20:30:40:50:60", "WPA2", 1)
        conn = WifiConnection("wlan0", "HomeNet", odd.bssid)
        r2 = self.by_bssid(self.assess([HOME5, odd], trusted, conn, prev))[odd.bssid]
        self.assertEqual({i.code for i in r2.indicators}, {"UNTRUSTED_BSSID", "BSSID_CHANGED"})
        self.assertGreaterEqual(CONFIDENCE_ORDER[r2.confidence], CONFIDENCE_ORDER["medium"])
        # untrusted SSID: a changed BSSID is weak evidence only
        c3 = WifiConnection("wlan0", "Cafe", "aa:00:00:00:00:02")
        r3 = self.by_bssid(analyze([ap("Cafe", "aa:00:00:00:00:02")], c3, {}, {"last_connection": {"ssid": "Cafe", "bssid": "aa:00:00:00:00:01"}}, NOW))
        self.assertEqual(r3["aa:00:00:00:00:02"].confidence, "low")

    def test_results_serialise_to_json(self):
        twin = ap("HomeNet", "de:ad:be:ef:00:01", "--", 6, sig=-30)
        data = self.assess([HOME5, twin]).to_dict()
        text = json.dumps(data)
        self.assertIn("false_positive_note", text)
        self.assertEqual(data["access_points"][0]["confidence"], "high")
        self.assertTrue(data["limitations"])


class ConfigAuditTests(unittest.TestCase):
    def finding(self, sec, tkip=False):
        conn = WifiConnection("wlan0", "Net", "aa:bb:cc:dd:ee:ff", security=parse_security(sec, tkip=tkip))
        (f,) = detect.config_findings(conn)
        return f

    def test_severities(self):
        self.assertEqual(self.finding("--").severity, "medium")
        self.assertEqual(self.finding("WEP").severity, "high")
        self.assertEqual(self.finding("WPA1").code, "LEGACY_WPA")
        self.assertEqual(self.finding("WPA1 WPA2").severity, "medium")
        self.assertEqual(self.finding("WPA2", tkip=True).code, "TKIP")
        self.assertEqual((self.finding("WPA2").severity, self.finding("WPA3").code), ("info", "MODERN_SECURITY"))
        self.assertEqual(self.finding("OWE").code, "OWE")
        self.assertEqual(self.finding("WPA2 802.1X").code, "MODERN_SECURITY")

    def test_unknown_or_disconnected_gives_no_findings(self):
        self.assertEqual(detect.config_findings(None), [])
        self.assertEqual(detect.config_findings(WifiConnection()), [])
        self.assertEqual(detect.config_findings(WifiConnection("w", "x", "aa:bb:cc:dd:ee:ff")), [])  # security unknown (iw only)
        self.assertEqual(detect.config_findings(WifiConnection("w", "x", "aa:bb:cc:dd:ee:ff", security=parse_security("Weird"))), [])


if __name__ == "__main__":
    unittest.main()
