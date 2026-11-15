import json
import os
import stat
import sys
import unittest
from unittest import mock

from core import paths, platform_manager, settings_manager as sm
from core.executor import ExecResult
from modules import crypto, custom, forensics, reports, settings
from platforms.base import OpenResult
from tests.helpers import RecordingExec, SwordTestCase, make_platform, read_file, report_files, write_file


class CryptoTests(SwordTestCase):
    def menu(self, *answers):
        with self.scripted_input(*answers, "0"):
            crypto.crypto_menu()

    def test_pure_functions(self):
        self.assertEqual(crypto.rot13("Hello, World! é"), "Uryyb, Jbeyq! é")
        self.assertEqual(crypto.rot13(crypto.rot13("abcXYZ")), "abcXYZ")
        self.assertEqual(crypto.xor_hex("abc", 1), "606362")
        self.assertEqual(crypto.xor_hex("é", 255), bytes(b ^ 255 for b in "é".encode()).hex())
        self.assertEqual(crypto.decode_base64("aGk="), ("hi", False))
        self.assertEqual(crypto.decode_base64("//4A"), ("fffe00", True))
        for bad in ("not base64!", "aGk", "a==="):
            with self.assertRaises(ValueError):
                crypto.decode_base64(bad)
        self.assertIn("MD5:    5d41402abc4b2a76b9719d911017c592", crypto.hash_text("hello"))

    def test_menu_outputs_and_education_notice(self):
        self.menu("1", "hello", "", "2", "hi", "", "3", "aGk=", "", "4", "abc", "", "5", "abc", "1", "")
        out = self.output()
        for text in ("SHA256: 2cf24dba", "Base64: aGk=", "Decoded: hi", "ROT13: nop", "XOR Hex: 606362", "not encryption"):
            self.assertIn(text, out)

    def test_invalid_input_messages(self):
        self.menu("3", "@@@", "", "5", "abc", "999", "", "5", "abc", "x", "")
        self.assertIn("Invalid Base64 string!", self.output())
        self.assertIn("Key must be an integer between 0 and 255!", self.output())

    def test_reports_never_contain_the_secret_input(self):
        secret = "hunter2-password"
        self.menu("1", secret, "", "2", secret, "", "4", secret, "", "5", secret, "7", "")
        for name in report_files(paths.reports_dir()):
            self.assertNotIn(secret, read_file(paths.reports_dir() / name))
            self.assertNotIn(__import__("base64").b64encode(secret.encode()).decode(), read_file(paths.reports_dir() / name))
        self.assertEqual(len(report_files(paths.reports_dir())), 4)


class ForensicsTests(SwordTestCase):
    def setUp(self):
        super().setUp()
        self.sample = os.path.join(self.tmp, "sample.bin")
        with open(self.sample, "wb") as handle:
            handle.write(b"\x7fELF\x00\x01" + b"hello world strings here\x00\x01\x02" + bytes(range(256)))

    def menu(self, *answers, exec_=None):
        with mock.patch("core.executor.run", exec_ or RecordingExec()), self.scripted_input(*answers, "0"):
            forensics.forensics_menu()

    def test_external_tools_get_argv_and_separator(self):
        with self.fake_path(**{"file": "echo", "strings": "echo", "xxd": "echo", "exiftool": "echo"}):
            exec_ = RecordingExec()
            self.menu("1", self.sample, "", "2", self.sample, "", "3", self.sample, "", "4", self.sample, "", exec_=exec_)
        self.assertEqual([c[1:] for c in exec_.calls], [["--", self.sample], ["-n", "6", "--", self.sample], ["--", self.sample], ["-l", "320", self.sample]])

    def test_missing_tools_use_builtin_fallbacks(self):
        with mock.patch("core.tools.is_available", lambda key: False):
            exec_ = RecordingExec()
            self.menu("1", self.sample, "", "2", self.sample, "", "4", self.sample, "", exec_=exec_)
        self.assertEqual(exec_.calls, [])
        out = self.output()
        self.assertIn("ELF executable/library", out)
        self.assertIn("hello world strings here", out)
        self.assertIn("00000000: 7f 45 4c 46", out)
        self.assertEqual(len(report_files(paths.reports_dir())), 3)

    def test_validation_summary(self):
        self.menu("5", self.sample, "")
        out = self.output()
        self.assertIn(f"Size: {os.path.getsize(self.sample)} bytes", out)
        self.assertIn("SHA-256: ", out)

    def test_bad_paths_never_reach_tools(self):
        exec_ = RecordingExec()
        for bad in ("/nonexistent", self.tmp, "-rf", "", "/dev/null", "a\0b"):
            self.menu("1", bad, "", "2", bad, "", "3", bad, "", "4", bad, "", "5", bad, "", exec_=exec_)
        self.assertEqual(exec_.calls, [])
        self.assertIn("Invalid file", self.output())

    def test_strings_extractor_limits_and_block_boundaries(self):
        big = os.path.join(self.tmp, "big.bin")
        with open(big, "wb") as handle:
            handle.write(b"\x00" * (1024 * 1024 - 5) + b"ABCDEFGHIJ" + b"\x00" * 10)  # run spans the 1 MiB block boundary
        lines, truncated = forensics.extract_strings(big)
        self.assertEqual((lines, truncated), (["ABCDEFGHIJ"], False))
        many = os.path.join(self.tmp, "many.bin")
        with open(many, "wb") as handle:
            handle.write((b"abcdefgh\x00") * (forensics.MAX_STRINGS_LINES + 100))
        lines, truncated = forensics.extract_strings(many)
        self.assertEqual((len(lines), truncated), (forensics.MAX_STRINGS_LINES, True))
        self.assertEqual(forensics.extract_strings(self.sample, 400)[0], [])
        endless = os.path.join(self.tmp, "endless.bin")
        with open(endless, "wb") as handle:
            handle.write(b"A" * (3 * 1024 * 1024))
        lines, _ = forensics.extract_strings(endless)
        self.assertEqual(sum(len(x) for x in lines), 3 * 1024 * 1024)
        self.assertLessEqual(max(len(x) for x in lines), forensics.MAX_RUN)

    def test_identify_builtin_variants(self):
        for data, name in ((b"%PDF-1.4", "PDF"), (b"\x89PNG\r\n\x1a\n", "PNG"), (b"plain text\n", "ASCII text"), (b"\x00\x01\x02", "unknown")):
            path = os.path.join(self.tmp, "x"); write_file(path, ""); open(path, "wb").write(data) if False else None
            with open(path, "wb") as handle:
                handle.write(data)
            self.assertIn(name, forensics.identify_builtin(path))

    def test_hexdump_format(self):
        self.assertEqual(forensics.hexdump(b"AB\x00"), "00000000: 41 42 00" + " " * 41 + "AB.")


class CustomPluginTests(SwordTestCase):
    def plugin(self, name, body):
        directory = paths.plugins_dir()
        directory.mkdir(parents=True, exist_ok=True)
        write_file(directory / name, body)

    def menu(self, *answers):
        with self.scripted_input(*answers, "0"):
            custom.custom_menu()

    def test_no_plugins_message_uses_platform_path(self):
        prompts = []
        with mock.patch("builtins.input", side_effect=lambda prompt="": prompts.append(prompt) or ""):
            custom.custom_menu()
        self.assertIn(str(paths.plugins_dir()), prompts[-1])  # input() prompts are not part of the console output
        self.assertNotIn("termux", prompts[-1].lower())

    def test_warning_confirmation_and_execution(self):
        self.plugin("hello.py", "import sys; print('plugin says hi'); print('err', file=sys.stderr)")
        self.menu("1", "n", "1", "y", "")
        out = self.output()
        self.assertIn("NOT sandboxed", out)
        self.assertEqual(out.count("plugin says hi"), 1)  # declined once, ran once
        self.assertIn("err", out)
        (name,) = report_files(paths.reports_dir())
        self.assertEqual(json.loads(read_file(paths.reports_dir() / name))["command"], "Script: hello.py")

    def test_timeout_failure_and_crash_do_not_kill_the_app(self):
        self.plugin("a_slow.py", "import time; time.sleep(30)")
        self.plugin("b_crash.py", "raise SystemExit(3)")
        self.plugin("c_bad.py", "def (:")
        with mock.patch.object(custom, "get_settings", lambda: {**sm.DEFAULTS, "command_timeout": 1}):
            self.menu("1", "y", "", "2", "y", "", "3", "y", "")
        out = self.output()
        self.assertIn("timed out (1 seconds)", out)
        self.assertIn("exited with code 3", out)
        self.assertIn("SyntaxError", out)

    def test_runs_with_current_interpreter_no_shell(self):
        self.plugin("whoami.py", "import sys; print(sys.executable)")
        result = custom.run_plugin("whoami.py")
        self.assertEqual(result.output.strip(), sys.executable)

    def test_symlinks_and_traversal_are_refused(self):
        outside = os.path.join(self.tmp, "outside.py")
        write_file(outside, "print('escaped')")
        paths.plugins_dir().mkdir(parents=True)
        os.symlink(outside, paths.plugins_dir() / "link.py")
        self.assertEqual(custom.get_custom_scripts(), [])
        for bad in ("link.py", "../outside.py", "/etc/passwd", "x.txt"):
            self.assertIsNone(custom.run_plugin(bad))

    def test_plugin_names_cannot_inject_markup(self):
        self.plugin("[bold]x[red].py", "print(1)")  # a file name cannot contain "/", so no closing tags
        self.menu("0")
        self.assertIn("[bold]x[red].py", self.output())

    def test_output_is_capped(self):
        self.plugin("spam.py", "while True: print('x' * 1000)")
        with mock.patch.object(custom, "get_settings", lambda: {**sm.DEFAULTS, "max_output_kb": 16, "command_timeout": 20}):
            result = custom.run_plugin("spam.py")
        self.assertTrue(result.truncated)
        self.assertLess(len(result.output), 20000)


class ReportsTests(SwordTestCase):
    def make(self, module="Net", output="out"):
        from core.logger import save_report
        return save_report(module, "cmd", output)

    def menu(self, *answers):
        with self.scripted_input(*answers, "0"):
            reports.reports_menu()

    def test_html_is_escaped_utf8_and_private(self):
        name = self.make("<script>alert(1)</script>", "</div><script>x</script> & ünï")
        data = json.loads(read_file(paths.reports_dir() / name))
        path = reports.generate_html(name, data)
        html = read_file(path)
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertIn("ünï", html)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_structured_data_is_escaped_too(self):
        data = {"module": "m", "date": "d", "command": "c", "output": "o", "data": {"x": "<img src=x onerror=alert(1)>"}}
        html = read_file(reports.generate_html(self.make(), data))
        self.assertNotIn("<img", html)
        self.assertIn("&lt;img", html)

    def test_view_delete_and_delete_all(self):
        a, b = self.make("A"), self.make("B")
        self.menu("1", "2", "y", "", "D", "y", "")
        self.assertEqual(report_files(paths.reports_dir()), [])
        self.assertIn("deleted", self.output())

    def test_delete_removes_html_sibling_and_refuses_traversal(self):
        name = self.make()
        reports.generate_html(name, json.loads(read_file(paths.reports_dir() / name)))
        with self.scripted_input("y", ""):
            reports.delete_single_report(name)
        self.assertEqual(os.listdir(paths.reports_dir()), [])
        victim = os.path.join(self.tmp, "victim.json")
        write_file(victim, "{}")
        with self.scripted_input("y", ""):
            reports.delete_single_report("../victim.json")
        self.assertTrue(os.path.exists(victim))
        self.assertIn("Refusing to delete", self.output())

    def test_delete_all_ignores_other_files_and_symlinks(self):
        self.make()
        keep = paths.reports_dir() / "notes.txt"
        write_file(keep, "keep me")
        outside = os.path.join(self.tmp, "outside.json")
        write_file(outside, "{}")
        os.symlink(outside, paths.reports_dir() / "link.json")
        with self.scripted_input("y", ""):
            reports.delete_all_reports()
        self.assertTrue(keep.exists())
        self.assertTrue(os.path.exists(outside))

    def test_view_sanitizes_and_opens_html_through_platform(self):
        name = self.make("Mod[/x]", "\x1b[2J[red]boom")
        opened = []
        with mock.patch.object(reports, "open_html_report", lambda p: opened.append(p)), self.scripted_input("1", "1", "", "0"):
            reports.reports_menu()
        out = self.output()
        self.assertNotIn("\x1b", out)
        self.assertIn("[red]boom", out)
        self.assertEqual(len(opened), 1)
        self.assertTrue(opened[0].endswith(".html"))

    def test_browser_failure_message(self):
        self.make()
        platform = platform_manager.get_platform()
        with mock.patch.object(type(platform), "open_url", lambda self, url, env=None: OpenResult(False, "", "No browser launcher found")), \
                mock.patch("core.report_server.get_setting", lambda k: 5), self.scripted_input("1", "1", "", "0"):
            reports.reports_menu()
        self.assertIn("self-contained HTML file; open it manually", self.output())

    def test_corrupt_report_is_reported(self):
        write_file(paths.reports_dir() / "bad.json", "{nope") if paths.reports_dir().exists() else (paths.reports_dir().mkdir(parents=True), write_file(paths.reports_dir() / "bad.json", "{nope"))
        self.menu("1", "")
        self.assertIn("Error reading report", self.output())


class SettingsTests(SwordTestCase):
    def menu(self, *answers):
        with self.scripted_input(*answers, "0"):
            settings.settings_menu()

    def test_original_numbering_and_new_entries(self):
        self.menu()
        out = self.output()
        for text in ("[1]", "[5]", "[11]", "Full Website Audit", "Scan All Nearby Devices", "Color Theme", "Platform & Tool Status"):
            self.assertIn(text, out)

    def test_language_can_be_switched_back_to_english(self):
        self.menu("1", "2", "", "1", "1", "")
        self.assertEqual(sm.get_settings()["language"], "English")
        self.menu("1", "2", "")
        self.assertEqual(sm.get_settings()["language"], "Persian (فارسی)")

    def test_animation_toggle_and_reset(self):
        self.menu("2")
        self.assertFalse(sm.get_settings()["animations"])
        self.menu("5", "")
        self.assertTrue(sm.get_settings()["animations"])

    def test_proxy_set_masked_invalid_and_disabled(self):
        self.menu("3", "http://user:s3cret@127.0.0.1:8080", "")
        out = self.output()
        self.assertNotIn("s3cret", out)
        self.assertIn("user:***@127.0.0.1:8080", out)
        self.assertEqual(os.environ["HTTPS_PROXY"], "http://user:s3cret@127.0.0.1:8080")
        self.assertEqual(stat.S_IMODE(os.stat(paths.settings_file()).st_mode), 0o600)
        self.menu("3", "", "")  # shows current (masked) then disables
        self.assertNotIn("s3cret", self.output())
        self.assertNotIn("HTTPS_PROXY", os.environ)
        self.assertEqual(sm.get_settings()["proxy"], "")
        self.menu("3", "ftp://x:1", "")
        self.assertIn("Invalid proxy", self.output())
        self.assertEqual(sm.get_settings()["proxy"], "")
        self.menu("3", "socks5://127.0.0.1:9050", "")
        self.assertIn("refuse to run rather than bypass", self.output())

    def test_theme_logging_and_advanced(self):
        self.menu("13", "3")
        self.assertEqual(sm.get_settings()["theme"], "mono")
        self.menu("14", "4", "c", "")
        self.assertEqual(sm.get_settings()["log_level"], "info")
        self.menu("15", "30", "", "", "")
        self.assertEqual(sm.get_settings()["command_timeout"], 30)
        self.menu("15", "1", "", "", "")
        self.assertIn("Must be between", self.output())
        self.assertEqual(sm.get_settings()["command_timeout"], 30)
        from core import ui
        ui.apply_theme("default")

    def test_tool_status_view(self):
        self.menu("16", "")
        self.assertIn("Platform & Tool Status", self.output())
        self.assertIn("nmap", self.output())

    def test_update_uses_fast_forward_updater(self):
        from core import updater
        with mock.patch.object(updater, "check", return_value=updater.UpdateStatus("behind", "2 update(s) available")), \
                mock.patch.object(updater, "apply", return_value=(True, "Sword was updated.")) as apply, self.scripted_input("", ""):
            settings.update_sword()
        apply.assert_called_once()
        with mock.patch.object(updater, "check", return_value=updater.UpdateStatus("diverged", "have diverged")), self.scripted_input(""):
            settings.update_sword()
        self.assertIn("have diverged", self.output())

    def test_preset_network_scan_autodetects_and_validates(self):
        from platforms.base import NetworkInfo
        exec_ = RecordingExec()
        info = NetworkInfo("wlan0", "192.168.1.23", 24)
        with mock.patch.object(type(platform_manager.get_platform()), "network_info", lambda self: info), mock.patch("core.executor.run", exec_), self.scripted_input("", ""):
            settings.preset_network_scan()
        self.assertEqual(exec_.calls, [["nmap", "-sn", "192.168.1.0/24"], ["nmap", "-F", "192.168.1.0/24"]])
        exec_ = RecordingExec()
        with mock.patch("core.executor.run", exec_), self.scripted_input("1.2.3.4; id", ""):
            settings.preset_network_scan()
        self.assertEqual(exec_.calls, [])

    def test_preset_website_audit_validates_and_uses_argv(self):
        exec_ = RecordingExec(default_output="HTTP/1.1 200 OK\r\nServer: x\r\n\r\n")
        with mock.patch("core.executor.run", exec_), mock.patch("modules.web.check_ssl", lambda h, port=443: "SSL OK"), \
                mock.patch("socket.getaddrinfo", side_effect=OSError), self.scripted_input("https://example.com/path", ""):
            settings.preset_website_audit()
        self.assertEqual(exec_.calls[0], ["curl", "-s", "-I", "--proto", "=http,https", "--connect-timeout", "10", "--max-time", "30", "--", "https://example.com/path"])
        self.assertIn(["dig", "example.com", "ANY", "+noall", "+answer"], exec_.calls)
        (name,) = report_files(paths.reports_dir())
        self.assertIn("SSL OK", read_file(paths.reports_dir() / name))
        exec_ = RecordingExec()
        for bad in ("file:///etc/passwd", "https://a;b", "-oX"):
            with mock.patch("core.executor.run", exec_), self.scripted_input(bad, ""):
                settings.preset_website_audit()
        self.assertEqual(exec_.calls, [])

    def test_preset_osint(self):
        from modules.osint import geo
        result = geo.GeoResult("8.8.8.8", "US", "X", "G", "ip-api.com")
        with mock.patch.object(geo, "lookup", return_value=(result, [])), self.scripted_input("8.8.8.8", ""):
            settings.preset_osint()
        self.assertIn("IP Info fetched.", self.output())
        from core import httpclient
        seen = []
        def fake(url, **kw):
            seen.append(url)
            return httpclient.HttpResponse(200 if "github" in url else 302, {}, b"")
        with mock.patch.object(httpclient, "request", fake), self.scripted_input("someone", ""):
            settings.preset_osint()
        self.assertEqual(len(seen), 5)
        self.assertTrue(all(u.startswith("https://") for u in seen))
        self.assertIn("Possible match on GitHub", self.output())
        for bad in ("-h", "a b;c"):
            with self.scripted_input(bad, ""):
                settings.preset_osint()
        self.assertEqual(len(seen), 5)


if __name__ == "__main__":
    unittest.main()
