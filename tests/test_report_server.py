import http.client
import os
import socket
import unittest
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from core import paths, report_server
from platforms.base import OpenResult
from tests.helpers import SwordTestCase


class FakePlatform:
    """open_url() behaviour is injected so tests can play the browser."""

    def __init__(self, action):
        self.action = action
        self.urls = []

    def open_url(self, url, env=None):
        self.urls.append(url)
        return self.action(url)


def fetch(url, headers=None):
    request = urllib.request.Request(url, headers=headers or {})
    return urllib.request.urlopen(request, timeout=5)  # test helper hitting loopback only


class ReportServerTests(SwordTestCase):
    def setUp(self):
        super().setUp()
        paths.reports_dir().mkdir(parents=True)
        self.html = paths.reports_dir() / "r.html"
        self.html.write_text("<html><body>hello &lt;b&gt;</body></html>", encoding="utf-8")

    def assert_closed(self, url):
        parts = urlsplit(url)
        with socket.socket() as sock:
            sock.settimeout(1)
            self.assertNotEqual(sock.connect_ex((parts.hostname, parts.port)), 0, "server still listening")

    def test_success_serves_once_and_shuts_down(self):
        seen = {}

        def browser(url):
            with fetch(url) as response:
                seen.update(status=response.status, body=response.read(), headers=dict(response.headers))
            return OpenResult(True, "fake")

        platform = FakePlatform(browser)
        report_server.open_html_report(self.html, platform=platform, wait_seconds=5)
        self.assertEqual(seen["status"], 200)
        self.assertEqual(seen["body"], self.html.read_bytes())
        h = {k.lower(): v for k, v in seen["headers"].items()}
        self.assertIn("default-src 'none'", h["content-security-policy"])
        self.assertEqual(h["x-content-type-options"], "nosniff")
        self.assertEqual(h["cache-control"], "no-store")
        self.assert_closed(platform.urls[0])

    def test_loopback_random_port_and_long_token(self):
        platform = FakePlatform(lambda url: (fetch(url).close(), OpenResult(True))[1])
        report_server.open_html_report(self.html, platform=platform, wait_seconds=5)
        parts = urlsplit(platform.urls[0])
        self.assertEqual(parts.hostname, "127.0.0.1")
        self.assertGreater(parts.port, 1023)
        self.assertGreaterEqual(len(parts.path.strip("/")), 40)

    def test_wrong_token_and_traversal_get_404_and_report_times_out(self):
        codes = []

        def browser(url):
            base = url.rsplit("/", 1)[0]
            for path in ("/wrong", "/", "/../../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd", "/favicon.ico"):
                try:
                    fetch(base + path).close()
                except urllib.error.HTTPError as exc:
                    codes.append(exc.code)
            return OpenResult(True)

        with self.assertRaises(TimeoutError):
            report_server.open_html_report(self.html, platform=FakePlatform(browser), wait_seconds=1)
        self.assertEqual(set(codes), {404})
        self.assertEqual(len(codes), 5)

    def test_wrong_host_header_rejected(self):
        result = {}

        def browser(url):
            parts = urlsplit(url)
            conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=5)
            conn.request("GET", parts.path, headers={"Host": "evil.example"})
            result["evil"] = conn.getresponse().status
            conn.close()
            fetch(url).close()  # the legitimate fetch still works
            return OpenResult(True)

        report_server.open_html_report(self.html, platform=FakePlatform(browser), wait_seconds=5)
        self.assertEqual(result["evil"], 404)

    def test_post_is_not_served(self):
        result = {}

        def browser(url):
            parts = urlsplit(url)
            conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=5)
            conn.request("POST", parts.path, body=b"x")
            result["post"] = conn.getresponse().status
            conn.close()
            fetch(url).close()
            return OpenResult(True)

        report_server.open_html_report(self.html, platform=FakePlatform(browser), wait_seconds=5)
        self.assertEqual(result["post"], 501)

    def test_opener_failure_names_the_file_and_shuts_down(self):
        platform = FakePlatform(lambda url: OpenResult(False, "", "No browser launcher found"))
        with self.assertRaises(RuntimeError) as ctx:
            report_server.open_html_report(self.html, platform=platform, wait_seconds=5)
        self.assertIn(str(self.html), str(ctx.exception))
        self.assertIn("No browser launcher found", str(ctx.exception))
        self.assert_closed(platform.urls[0])

    def test_timeout_shuts_down(self):
        platform = FakePlatform(lambda url: OpenResult(True))
        with self.assertRaises(TimeoutError):
            report_server.open_html_report(self.html, platform=platform, wait_seconds=1)
        self.assert_closed(platform.urls[0])

    def test_path_restrictions(self):
        outside = os.path.join(self.tmp, "outside.html")
        with open(outside, "w") as handle:
            handle.write("x")
        link = paths.reports_dir() / "link.html"
        os.symlink(outside, link)
        (paths.reports_dir() / "r.json").write_text("{}")
        sub = paths.reports_dir() / "sub"
        sub.mkdir()
        (sub / "n.html").write_text("x")
        platform = FakePlatform(lambda url: OpenResult(True))
        for bad in (outside, link, paths.reports_dir() / "r.json", sub / "n.html", paths.reports_dir()):
            with self.subTest(bad=str(bad)), self.assertRaises(ValueError):
                report_server.open_html_report(bad, platform=platform)
        with self.assertRaises(FileNotFoundError):
            report_server.open_html_report(paths.reports_dir() / "missing.html", platform=platform)
        self.assertEqual(platform.urls, [])


if __name__ == "__main__":
    unittest.main()
