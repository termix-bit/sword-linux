import http.server as stdlib_server
import json
import os
import ssl
import threading
import time
import unittest
from unittest import mock

from core import httpclient as http, paths
from core.executor import ExecResult
from modules import osint
from modules.osint import geo
from platforms.base import OpenResult
from tests import tlsfixture
from tests.helpers import RecordingExec, SwordTestCase, read_file, report_files


class LocalServer:
    """Loopback HTTP server whose behaviour is a function(path) -> (status, headers, body)."""

    def __init__(self, behaviour):
        self.hits = []
        outer = self

        class Handler(stdlib_server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.hits.append(self.path)
                status, headers, body = behaviour(self.path)
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.server = stdlib_server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)


class HttpClientTests(SwordTestCase):
    def serve(self, behaviour):
        server = LocalServer(behaviour)
        self.addCleanup(server.close)
        return server

    def test_json_and_status_handling(self):
        s = self.serve(lambda p: (200, {}, b'{"a": 1}') if p == "/ok" else (429 if p == "/rl" else 500, {}, b"x"))
        self.assertEqual(http.fetch_json(s.url + "/ok", allow_http=True), {"a": 1})
        with self.assertRaisesRegex(http.HttpError, "429"):
            http.fetch_json(s.url + "/rl", allow_http=True)
        with self.assertRaisesRegex(http.HttpError, "HTTP 500"):
            http.fetch_json(s.url + "/boom", allow_http=True)

    def test_invalid_json(self):
        s = self.serve(lambda p: (200, {}, b"<html>"))
        with self.assertRaisesRegex(http.HttpError, "valid JSON"):
            http.fetch_json(s.url, allow_http=True)

    def test_redirects_are_returned_not_followed(self):
        s = self.serve(lambda p: (302, {"Location": "/other"}, b"") if p == "/" else (200, {}, b"followed!"))
        response = http.request(s.url + "/", allow_http=True)
        self.assertEqual((response.status, response.headers.get("Location")), (302, "/other"))
        self.assertEqual(s.hits, ["/"])
        with self.assertRaisesRegex(http.HttpError, "HTTP 302"):
            http.fetch_json(s.url + "/", allow_http=True)

    def test_size_and_time_limits(self):
        s = self.serve(lambda p: (200, {}, b"x" * 5000))
        with self.assertRaisesRegex(http.HttpError, "larger"):
            http.request(s.url, allow_http=True, max_bytes=100)

        def slow(path):
            time.sleep(1.5)
            return 200, {}, b"{}"

        slow_server = self.serve(slow)
        with self.assertRaises(http.HttpError):
            http.request(slow_server.url, allow_http=True, timeout=0.3)

    def test_scheme_and_credentials_refused(self):
        for url in ("http://127.0.0.1:1/", "file:///etc/passwd", "ftp://x/", "https://u:p@example.com/", "javascript:1", "", "https:///x"):
            with self.subTest(url=url), self.assertRaises(http.HttpError):
                http.request(url)

    def test_socks_proxy_fails_closed(self):
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "socks5://127.0.0.1:9050"}):
            with self.assertRaisesRegex(http.HttpError, "SOCKS"):
                http.request("https://example.com/")

    def test_connection_failure_is_an_httperror(self):
        with self.assertRaises(http.HttpError):
            http.request("http://127.0.0.1:1/", allow_http=True, timeout=2)

    @unittest.skipUnless(tlsfixture.HAVE_OPENSSL, "openssl CLI not available")
    def test_untrusted_certificate_is_refused(self):
        port = tlsfixture.serve_tls(self, "good", handler=lambda tls: tls.recv(1))
        with self.assertRaisesRegex(http.HttpError, "verification failed"):
            http.request(f"https://localhost:{port}/", timeout=3)

    @unittest.skipUnless(tlsfixture.HAVE_OPENSSL, "openssl CLI not available")
    def test_trusted_certificate_works_over_https(self):
        def answer(tls):
            tls.recv(4096)
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{\"v\":1}")

        port = tlsfixture.serve_tls(self, "good", handler=answer)
        with mock.patch.object(ssl, "create_default_context", tlsfixture.trusting_context):
            self.assertEqual(http.fetch_json(f"https://localhost:{port}/", timeout=3), {"v": 1})

    def tearDown(self):
        super().tearDown()


class GeoTests(unittest.TestCase):
    def test_parsers(self):
        r = geo.parse_ip_api({"status": "success", "query": "8.8.8.8", "country": "US", "city": "Mountain View", "isp": "Google"}, "8.8.8.8")
        self.assertEqual((r.country, r.city, r.isp, r.provider), ("US", "Mountain View", "Google", "ip-api.com"))
        self.assertIn("ISP: Google", r.text())
        r = geo.parse_ipwho({"ip": "1.1.1.1", "success": True, "country": "AU", "city": "", "connection": {"isp": "Cloudflare"}}, "1.1.1.1")
        self.assertEqual((r.city, r.isp, r.provider), ("N/A", "Cloudflare", "ipwho.is"))
        for bad, fn in (({"status": "fail", "message": "SSL unavailable for this endpoint, order a key"}, geo.parse_ip_api),
                        ([], geo.parse_ip_api), ({"success": False, "message": "Invalid IP address"}, geo.parse_ipwho), ("x", geo.parse_ipwho)):
            with self.assertRaises(http.HttpError):
                fn(bad, "1.1.1.1")

    def test_fallback_order_and_problem_reporting(self):
        calls = []

        def fetch(url, **kw):
            calls.append(url)
            if "ip-api" in url:
                return {"status": "fail", "message": "SSL unavailable for this endpoint, order a key"}
            return {"success": True, "ip": "8.8.8.8", "country": "US", "city": "X", "connection": {"isp": "G"}}

        result, problems = geo.lookup("8.8.8.8", fetch)
        self.assertEqual((result.provider, len(problems)), ("ipwho.is", 1))
        self.assertEqual(calls, ["https://ip-api.com/json/8.8.8.8", "https://ipwho.is/8.8.8.8"])
        self.assertIn("order a key", problems[0])

    def test_all_providers_fail(self):
        def fetch(url, **kw):
            raise http.HttpError("Connection failed: boom")

        result, problems = geo.lookup("8.8.8.8", fetch)
        self.assertIsNone(result)
        self.assertEqual(len(problems), 2)

    def test_only_https_urls(self):
        for _, template, _ in geo.PROVIDERS:
            self.assertTrue(template.startswith("https://"))

    def test_is_public(self):
        self.assertTrue(geo.is_public("8.8.8.8"))
        for ip in ("192.168.1.1", "127.0.0.1", "10.0.0.1", "169.254.1.1", "::1", "fe80::1"):
            self.assertFalse(geo.is_public(ip), ip)


class OsintMenuTests(SwordTestCase):
    def run_menu(self, *answers, exec_=None):
        exec_ = exec_ or RecordingExec()
        with mock.patch("core.executor.run", exec_), self.scripted_input(*answers, "0"):
            osint.osint_menu()
        return exec_

    def test_menu_and_original_entries(self):
        with self.fake_path():
            self.run_menu()
        out = self.output()
        for label in ("OSINT TOOLS", "WHOIS Lookup", "DNS Lookup", "IP Geolocation", "Email Breach Check", "Username Search (Maigret)"):
            self.assertIn(label, out)
        self.assertIn("(missing: maigret)", out)

    def test_whois_dns_maigret_argv(self):
        with self.fake_path(maigret="echo"):
            exec_ = self.run_menu("1", "example.com", "", "2", "example.com", "", "5", "john_doe", "")
        self.assertEqual(exec_.calls[0], ["whois", "example.com"])
        self.assertEqual(exec_.calls[1], ["nslookup", "example.com"])
        self.assertEqual(exec_.calls[2][1:], ["john_doe", "--top-sites", "100", "--dns-resolver", "threaded"])

    def test_injection_attempts_rejected(self):
        for choice in ("1", "2"):
            for bad in ("-h", "x;id", "$(id)", "a b", "+short"):
                self.assertEqual(self.run_menu(choice, bad, "").calls, [])
        for bad in ("-h", "x;id", "a b", "--top-sites"):
            self.assertEqual(self.run_menu("5", bad, "").calls, [])
        self.assertEqual(self.run_menu("3", "1.2.3.4; id", "").calls, [])

    def test_missing_tool_hint_on_linux(self):
        exec_ = RecordingExec(responses={("whois", "example.com"): ExecResult(-1, "Command not found: whois", error="not-found")})
        self.run_menu("1", "example.com", "", exec_=exec_)
        self.assertIn("sudo apt install whois", self.output())

    def test_geolocation_report_and_privacy_notice(self):
        result = geo.GeoResult("8.8.8.8", "US", "MV", "Google", "ip-api.com")
        with mock.patch.object(geo, "lookup", return_value=(result, [])) as lookup, self.scripted_input("3", "8.8.8.8", "", "0"):
            osint.osint_menu()
        lookup.assert_called_once_with("8.8.8.8")
        out = self.output()
        self.assertIn("Sending 8.8.8.8 to a public geolocation service over HTTPS", out)
        self.assertIn("Country: US", out)
        (name,) = report_files(paths.reports_dir())
        data = json.loads(read_file(paths.reports_dir() / name))
        self.assertEqual((data["module"], data["command"]), ("OSINT_IP", "IP Geolocation for 8.8.8.8"))

    def test_private_ip_is_not_sent_anywhere(self):
        with mock.patch.object(geo, "lookup", side_effect=AssertionError("must not be called")), self.scripted_input("3", "192.168.1.5", "", "0"):
            osint.osint_menu()
        self.assertIn("Nothing was sent anywhere", self.output())

    def test_geolocation_failure_and_markup_in_provider_output(self):
        with mock.patch.object(geo, "lookup", return_value=(None, ["ip-api.com: [/red]boom", "ipwho.is: x"])), self.scripted_input("3", "8.8.8.8", "", "0"):
            osint.osint_menu()
        self.assertIn("[/red]boom", self.output())
        evil = geo.GeoResult("8.8.8.8", "[red]US\x1b[2J", "C", "I", "p")
        with mock.patch.object(geo, "lookup", return_value=(evil, [])), self.scripted_input("3", "8.8.8.8", "", "0"):
            osint.osint_menu()
        self.assertNotIn("\x1b", self.output())
        self.assertIn("[red]US", self.output())

    def test_email_check_opens_url_via_platform(self):
        opened = []
        with mock.patch.object(type(osint.get_platform()), "open_url", lambda self, url, env=None: (opened.append(url), OpenResult(True, "xdg-open"))[1]), \
                self.scripted_input("4", "a+b@example.com", "", "0"):
            osint.osint_menu()
        self.assertEqual(opened, ["https://haveibeenpwned.com/account/a%2Bb%40example.com"])
        self.assertIn("Opened in your browser", self.output())

    def test_email_check_falls_back_to_printing_the_link(self):
        with mock.patch.object(type(osint.get_platform()), "open_url", lambda self, url, env=None: OpenResult(False, "", "No browser launcher found")), \
                self.scripted_input("4", "a@example.com", "", "0"):
            osint.osint_menu()
        out = self.output()
        self.assertIn("Could not open a browser: No browser launcher found", out)
        self.assertIn("https://haveibeenpwned.com/account/a%40example.com", out)

    def test_email_validation(self):
        with mock.patch.object(type(osint.get_platform()), "open_url", side_effect=AssertionError("must not open")):
            for bad in ("not-an-email", "a b@c.com", "a@-x.com", "x@y@z.com"):
                with self.scripted_input("4", bad, "", "0"):
                    osint.osint_menu()
        self.assertIn("Invalid input", self.output())


if __name__ == "__main__":
    unittest.main()
