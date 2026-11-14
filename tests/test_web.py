import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

from core import paths, platform_manager
from core.executor import ExecResult
from modules import web
from modules.web import checks
from tests import tlsfixture
from tests.helpers import RecordingExec, SwordTestCase, make_fake_bin, read_file, report_files, write_file

HEADERS_OK = ("HTTP/2 200 \r\nserver: nginx\r\nstrict-transport-security: max-age=63072000\r\n"
              "x-content-type-options: nosniff\r\ncontent-type: text/html\r\n\r\n")
HEADERS_REDIRECT = "HTTP/1.1 301 Moved Permanently\r\nLocation: https://evil.example/[red]x\x1b[2J\r\nServer: Apache\r\n\r\n"


class WebMenuTests(SwordTestCase):
    def run_menu(self, *answers, exec_=None):
        exec_ = exec_ or RecordingExec()
        with mock.patch("core.executor.run", exec_), self.scripted_input(*answers, "0"):
            web.web_menu()
        return exec_

    def test_menu_entries_and_missing_tool_tags(self):
        with self.fake_path():
            self.run_menu()
        out = self.output()
        for label in ("WEB TOOLS", "SQL Injection Scan (sqlmap)", "Directory Bruteforce (ffuf)", "Technology Detection (whatweb)",
                      "Subdomain Finder (nslookup NS)", "Header Scanner (curl -I)", "SSL/TLS Check", "DNS Records"):
            self.assertIn(label, out)
        self.assertIn("(missing: sqlmap)", out)

    def test_sqlmap_uses_resolved_tool_and_needs_authorization(self):
        with self.fake_path(sqlmap="echo"):
            exec_ = self.run_menu("1", "https://192.168.1.10/page?id=1", "y", "")
            path = os.path.join(self.tmp, "bin", "sqlmap")
            self.assertEqual(exec_.calls, [[path, "-u", "https://192.168.1.10/page?id=1", "--batch", "--dbs"]])
            self.assertIn("written permission", self.output())
            self.assertEqual(self.run_menu("1", "https://192.168.1.10/", "n").calls, [])
            self.assertEqual(self.run_menu("1", "https://192.168.1.10/", "").calls, [])  # default: no

    def test_sqlmap_home_checkout_runs_with_current_python(self):
        script = os.path.join(self.home, "sqlmap", "sqlmap.py")
        os.makedirs(os.path.dirname(script))
        write_file(script)
        with mock.patch.dict(os.environ, {"PATH": "/nonexistent"}):
            exec_ = self.run_menu("1", "https://10.0.0.1/", "y", "")
        self.assertEqual(exec_.calls[0][:2], [sys.executable, script])
        self.assertNotEqual(exec_.calls[0][0], "python")

    def test_missing_tool_shows_install_hint_not_a_crash(self):
        exec_ = RecordingExec(responses={("ffuf", "-u", "https://10.0.0.1/FUZZ", "-w", __file__): ExecResult(-1, "Command not found: ffuf", error="not-found")})
        with self.fake_path():
            self.run_menu("2", "https://10.0.0.1/", __file__, "y", "", exec_=exec_)
        self.assertIn("'ffuf' is not installed", self.output())
        self.assertIn("sudo apt install ffuf", self.output())

    def test_ffuf_argv_and_wordlist_validation(self):
        wl = os.path.join(self.tmp, "words.txt")
        write_file(wl, "admin\n")
        with self.fake_path(ffuf="echo"):
            exec_ = self.run_menu("2", "https://192.168.1.10/app/", wl, "y", "")
            self.assertEqual(exec_.calls[0][1:], ["-u", "https://192.168.1.10/app/FUZZ", "-w", wl])  # no '//FUZZ'
        colon = os.path.join(self.tmp, "a:b.txt")
        write_file(colon, "x")
        for bad in (colon, "/nonexistent/list", "", self.tmp, "-w"):
            with self.subTest(bad=bad):
                self.assertEqual(self.run_menu("2", "https://192.168.1.10/", bad, "y").calls, [])
        self.assertIn("Invalid input", self.output())

    def test_ffuf_default_wordlist_on_enter(self):
        wl = os.path.join(self.tmp, "common.txt")
        write_file(wl, "x")
        with mock.patch.object(checks, "default_wordlist", lambda: wl), self.fake_path(ffuf="echo"):
            exec_ = self.run_menu("2", "https://192.168.1.10/", "", "y", "")
        self.assertEqual(exec_.calls[0][-1], wl)

    def test_whatweb_and_public_target_confirmation(self):
        with self.fake_path(whatweb="echo"):
            self.assertEqual(len(self.run_menu("3", "https://192.168.1.10/", "").calls), 1)
            self.assertEqual(self.run_menu("3", "https://example.com/", "n").calls, [])
            self.assertEqual(len(self.run_menu("3", "https://example.com/", "y", "").calls), 1)

    def test_ns_lookup(self):
        self.assertEqual(self.run_menu("4", "example.com", "").calls, [["nslookup", "-type=ns", "example.com"]])

    def test_urls_and_domains_are_validated(self):
        bad_urls = ["file:///etc/passwd", "javascript:alert(1)", "ftp://x", "https://u:p@h.com", "https://a b", "https://-x.com", "http://x.com:99999"]
        for choice in ("1", "2", "3", "5"):
            for bad in bad_urls:
                with self.subTest(choice=choice, bad=bad):
                    self.assertEqual(self.run_menu(choice, bad, "").calls, [])
        for bad in ("-oX", "x;id", "$(id)", "a b"):
            self.assertEqual(self.run_menu("4", bad, "").calls, [])
            self.assertEqual(self.run_menu("7", bad, "").calls, [])

    def test_header_scan_command_and_summary(self):
        exec_ = RecordingExec(default_output=HEADERS_OK)
        self.run_menu("5", "https://192.168.1.10/", "", exec_=exec_)
        self.assertEqual(exec_.calls, [["curl", "-I", "--proto", "=http,https", "--connect-timeout", "10", "--max-time", "30", "--", "https://192.168.1.10/"]])
        out = self.output()
        self.assertIn("[present] Strict-Transport-Security", out)
        self.assertIn("[MISSING] Content-Security-Policy", out)
        self.assertIn("Information disclosure: server: nginx", out)

    def test_redirects_are_reported_never_followed(self):
        exec_ = RecordingExec(default_output=HEADERS_REDIRECT)
        self.run_menu("5", "https://192.168.1.10/", "", exec_=exec_)
        self.assertEqual(len(exec_.calls), 1)
        self.assertNotIn("-L", exec_.calls[0])
        out = self.output()
        self.assertIn("redirects to: https://evil.example/[red]x", out)
        self.assertIn("never followed automatically", out)
        self.assertNotIn("\x1b", out)

    def test_dns_records_single_report(self):
        with self.fake_path(dig="echo"):
            exec_ = self.run_menu("7", "example.com", "")
        self.assertEqual([c[1:] for c in exec_.calls], [["+short", t, "example.com"] for t in ("A", "AAAA", "MX", "NS", "TXT")])
        (name,) = report_files(paths.reports_dir())
        self.assertEqual(json.loads(read_file(paths.reports_dir() / name))["module"], "Web_DNS")

    def test_dns_records_without_dig(self):
        with self.fake_path():
            self.run_menu("7", "example.com", "", exec_=RecordingExec(responses={("dig", "example.com"): ExecResult(-1, "x", error="not-found")}))
        self.assertIn("'dig' is not installed", self.output())

    def test_ssl_menu_flow_saves_report_and_warns_about_proxy(self):
        with mock.patch.object(web, "check_ssl", lambda host, port=443: f"Not Before: x\nchecked {host}:{port}"), \
                mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:8080"}), self.scripted_input("6", "https://example.com:8443/x", "", "0"):
            web.web_menu()
        out = self.output()
        self.assertIn("checked example.com:8443", out)
        self.assertIn("proxy is not used", out)
        (name,) = report_files(paths.reports_dir())
        data = json.loads(read_file(paths.reports_dir() / name))
        self.assertEqual((data["module"], data["command"]), ("Web_SSL", "SSL Check for example.com"))

    def test_ssl_menu_rejects_bad_input_and_blank(self):
        with mock.patch.object(web, "check_ssl", side_effect=AssertionError("must not be called")), \
                self.scripted_input("6", "file:///etc/passwd", "", "6", "", "", "0"):
            web.web_menu()
        self.assertIn("Invalid input", self.output())


class HeaderHelperTests(unittest.TestCase):
    def test_parse_headers_uses_last_response_block(self):
        text = "HTTP/1.1 301 Moved\r\nLocation: https://x/\r\n\r\nHTTP/1.1 200 OK\r\nServer: a\r\n\r\n"
        self.assertEqual(checks.parse_headers(text), {"server": "a"})
        self.assertIsNone(checks.extract_redirect(text))
        self.assertEqual(checks.extract_redirect("HTTP/1.1 302 Found\nLocation: /next\n\n"), "/next")
        self.assertEqual(checks.parse_headers(""), {})
        self.assertIn("No HTTP headers", checks.summarize_security_headers(""))


@unittest.skipUnless(tlsfixture.HAVE_OPENSSL, "openssl CLI not available")
class TlsCheckTests(unittest.TestCase):
    @classmethod
    def tearDownClass(cls):
        tlsfixture.cleanup()

    def serve(self, cert_name):
        return tlsfixture.serve_tls(self, cert_name)

    def trusting_context(self):
        return tlsfixture.trusting_context()

    def test_verified_certificate_details(self):
        port = self.serve("good")
        with mock.patch.object(ssl, "create_default_context", self.trusting_context):
            out = checks.check_ssl("localhost", port)
        for text in ("Not Before:", "Not After:", "Days remaining: 1", "Subject: commonName=good", "Issuer: commonName=Sword Test CA",
                     "DNS:localhost", "TLS version: TLSv1", "Cipher:", "verified: yes"):
            self.assertIn(text, out)
        self.assertTrue(out.startswith("Not Before:"))  # original output format kept first

    def test_untrusted_ca_is_rejected_not_bypassed(self):
        port = self.serve("good")
        out = checks.check_ssl("localhost", port)  # default trust store does not know the test CA
        self.assertTrue(out.startswith("SSL Error: certificate verification failed"), out)
        self.assertNotIn("Subject:", out)  # no certificate details from an unverified connection

    def test_hostname_mismatch_is_rejected(self):
        port = self.serve("other")
        with mock.patch.object(ssl, "create_default_context", self.trusting_context):
            out = checks.check_ssl("localhost", port)
        self.assertTrue(out.startswith("SSL Error: certificate verification failed"), out)
        self.assertIn("mismatch", out.lower())

    def test_connection_refused_and_non_tls_peer(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            closed = probe.getsockname()[1]
        self.assertTrue(checks.check_ssl("127.0.0.1", closed, timeout=2).startswith("SSL Error:"))
        plain = socket.socket()
        plain.bind(("127.0.0.1", 0))
        plain.listen(1)
        self.addCleanup(plain.close)

        def junk():
            try:
                conn, _ = plain.accept()
                conn.sendall(b"HTTP/1.1 400 not tls\r\n\r\n")
                conn.close()
            except OSError:
                pass

        threading.Thread(target=junk, daemon=True).start()
        self.assertTrue(checks.check_ssl("127.0.0.1", plain.getsockname()[1], timeout=3).startswith("SSL Error:"))

    def test_verification_is_never_disabled_in_source(self):
        source = read_file(os.path.join(os.path.dirname(checks.__file__), "checks.py"))
        for forbidden in ("CERT_NONE", "_create_unverified_context", "check_hostname = False", "verify=False"):
            self.assertNotIn(forbidden, source)


class FormatCertificateTests(unittest.TestCase):
    CERT = {"notBefore": "Jan  1 00:00:00 2020 GMT", "notAfter": "Jan  1 00:00:00 2021 GMT", "serialNumber": "ABCD",
            "subject": ((("commonName", "example.com"),), (("organizationName", "Ex"),)),
            "issuer": ((("commonName", "CA"),),), "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com"))}

    def test_expired_and_soon(self):
        out = checks.format_certificate(self.CERT, "TLSv1.3", ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256), "example.com", now=ssl.cert_time_to_seconds("Jan  1 00:00:00 2021 GMT") + 86400)
        self.assertIn("(EXPIRED)", out)
        soon = checks.format_certificate(self.CERT, "TLSv1.3", None, "example.com", now=ssl.cert_time_to_seconds("Dec 15 00:00:00 2020 GMT"))
        self.assertIn("(expires soon)", soon)
        self.assertIn("Subject: commonName=example.com, organizationName=Ex", soon)

    def test_missing_fields_do_not_crash(self):
        out = checks.format_certificate({}, None, None, "h")
        self.assertIn("Subject: n/a", out)
        self.assertIn("Alternative names: none", out)


if __name__ == "__main__":
    unittest.main()
