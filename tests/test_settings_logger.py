import json
import os
import stat
import unittest

from core import logger, paths, settings_manager as sm
from tests.helpers import SwordTestCase


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


class SettingsTests(SwordTestCase):
    def test_defaults_without_file(self):
        self.assertEqual(sm.get_settings(), sm.DEFAULTS)
        self.assertTrue(sm.animations_enabled())

    def test_save_load_roundtrip_and_permissions(self):
        sm.save_settings({**sm.DEFAULTS, "animations": False, "theme": "mono"})
        s = sm.get_settings()
        self.assertFalse(s["animations"])
        self.assertEqual(s["theme"], "mono")
        self.assertEqual(mode(paths.settings_file()), 0o600)
        self.assertEqual(mode(paths.settings_file().parent), 0o700)
        self.assertFalse(sm.animations_enabled())

    def test_reset_restores_defaults(self):
        sm.update_setting("proxy", "http://127.0.0.1:8080")
        self.assertEqual(sm.get_setting("proxy"), "http://127.0.0.1:8080")
        sm.reset_settings()
        self.assertEqual(sm.get_settings(), sm.DEFAULTS)

    def test_corrupted_file_is_quarantined_not_ignored(self):
        path = paths.settings_file()
        path.parent.mkdir(parents=True)
        path.write_text("{not json")
        self.assertEqual(sm.get_settings(), sm.DEFAULTS)
        warning = sm.pop_load_warning()
        self.assertIn("invalid JSON", warning)
        self.assertIsNone(sm.pop_load_warning())
        self.assertFalse(path.exists())
        self.assertTrue(any(p.name.startswith("settings.json.corrupt-") for p in path.parent.iterdir()))

    def test_non_object_json_and_bad_encoding(self):
        path = paths.settings_file()
        path.parent.mkdir(parents=True)
        for payload in (b"[1,2]", b'"x"', b"\xff\xfe\x00bad", b""):
            with self.subTest(payload=payload):
                path.write_bytes(payload)
                self.assertEqual(sm.get_settings(), sm.DEFAULTS)
                self.assertIsNotNone(sm.pop_load_warning())

    def test_invalid_values_fall_back_unknown_keys_survive(self):
        path = paths.settings_file()
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"animations": "yes", "command_timeout": 1, "theme": "neon", "log_level": 5,
                                    "language": "Klingon", "max_output_kb": True, "future_key": [1]}))
        s = sm.get_settings()
        self.assertTrue(s["animations"])
        self.assertEqual(s["command_timeout"], 120)
        self.assertEqual((s["theme"], s["log_level"], s["language"]), ("default", "warning", "English"))
        self.assertEqual(s["max_output_kb"], 1024)
        self.assertEqual(s["future_key"], [1])

    def test_proxy_enable_disable_and_invalid(self):
        for key in sm.PROXY_ENV_KEYS:
            os.environ[key] = "http://old:1"
        self.assertFalse(sm.apply_proxy_env({"proxy": ""}))  # disabling clears everything
        self.assertFalse(any(k in os.environ for k in sm.PROXY_ENV_KEYS))
        self.assertTrue(sm.apply_proxy_env({"proxy": "127.0.0.1:8080"}))  # scheme-less -> http
        self.assertTrue(all(os.environ[k] == "http://127.0.0.1:8080" for k in sm.PROXY_ENV_KEYS))
        self.assertFalse(sm.apply_proxy_env({"proxy": "ftp://bad:1"}))  # invalid is not exported
        self.assertFalse(any(k in os.environ for k in sm.PROXY_ENV_KEYS))

    def test_settings_do_not_depend_on_termux_paths_on_linux(self):
        self.assertNotIn("core/settings.json", str(paths.settings_file()))


class TermuxSettingsTests(SwordTestCase):
    platform_name = "termux"

    def test_legacy_location_is_used(self):
        import core.paths as p
        self.assertEqual(p.get_layout({}).settings_file.name, "settings.json")


class ReportAndLogTests(SwordTestCase):
    def test_redaction(self):
        cases = {
            "curl -x http://user:hunter2@proxy:8080 https://x": "hunter2",
            "Authorization: Bearer abc.def.ghi": "abc.def.ghi",
            "Proxy-Authorization: Basic Zm9vOmJhcg==": "Zm9vOmJhcg",
            "password=hunter2 token: s3cr3t": "hunter2",
            "tool --password hunter2 --api-key=KEY123 x": "KEY123",
            "Set-Cookie: sid=abcdef; Path=/": "abcdef",
        }
        for text, secret in cases.items():
            with self.subTest(text=text):
                out = logger.redact(text)
                self.assertNotIn(secret, out)
                self.assertIn("***", out)
        self.assertEqual(logger.redact("nmap -sV 10.0.0.1"), "nmap -sV 10.0.0.1")

    def test_save_report_content_and_permissions(self):
        name = logger.save_report("Network", "curl -x http://u:p4ss@h:1 https://x", "token=abc123 result ünï")
        path = paths.reports_dir() / name
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(set(data), {"module", "date", "command", "output"})
        self.assertNotIn("p4ss", data["command"])
        self.assertNotIn("abc123", data["output"])
        self.assertIn("ünï", data["output"])
        self.assertEqual(mode(path), 0o600)
        self.assertEqual(mode(paths.reports_dir()), 0o700)

    def test_report_name_cannot_escape_directory(self):
        name = logger.save_report("../../evil/..", "c", "o")
        self.assertNotIn("/", name)
        self.assertEqual((paths.reports_dir() / name).parent, paths.reports_dir())
        name2 = logger.save_report("", "c", "o")
        self.assertTrue(name2.startswith("Report_"))

    def test_structured_data_is_stored(self):
        name = logger.save_report("Wireless", "c", "o", data={"findings": [1]})
        self.assertEqual(json.loads((paths.reports_dir() / name).read_text())["data"], {"findings": [1]})

    def test_logging_levels_redaction_and_permissions(self):
        log = logger.configure_logging("info")
        log.info("proxy http://user:pw123@h:1 used")
        log.debug("not recorded at info level")
        text = logger.read_log_tail()
        self.assertIn("proxy http://user:***@h:1 used", text)
        self.assertNotIn("pw123", text)
        self.assertNotIn("not recorded", text)
        self.assertEqual(mode(paths.log_file()), 0o600)
        self.assertEqual(logger.clear_logs(), 1)
        self.assertEqual(logger.read_log_tail(), "")
        off = logger.configure_logging("off")
        off.error("nothing is written")
        self.assertFalse(paths.log_file().exists())
        logger.configure_logging("warning")

    def test_unwritable_log_dir_does_not_raise(self):
        os.makedirs(paths.state_dir().parent, exist_ok=True)
        paths.state_dir().write_text("i am a file, not a directory")
        log = logger.configure_logging("error")
        log.error("must not crash")


if __name__ == "__main__":
    unittest.main()
