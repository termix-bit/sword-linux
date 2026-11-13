"""Serve one HTML report to the user's browser exactly once, on loopback only.

Random port + random URL token, Host-header check, strict CSP, GET only; the server is
always shut down (success, failure or timeout).  If no browser launcher works, a
RuntimeError names the HTML file so the user can open it manually (it is self-contained).
"""
import hmac
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from core import paths
from core.settings_manager import get_setting


def open_html_report(report_path, platform=None, wait_seconds=None):
    """Open *report_path* (an .html file inside the reports directory) in the browser.

    Raises ValueError (bad path), RuntimeError (no working launcher; message includes the
    file location) or TimeoutError (browser never loaded the page).
    """
    report_path = Path(report_path).resolve(strict=True)
    reports_root = Path(paths.reports_dir()).resolve()

    if not report_path.is_file() or report_path.suffix.lower() != ".html" or report_path.parent != reports_root:
        raise ValueError("Invalid HTML report path")

    if platform is None:
        from core.platform_manager import get_platform
        platform = get_platform()
    if wait_seconds is None:
        wait_seconds = get_setting("browser_wait")

    html_data = report_path.read_bytes()
    token = secrets.token_urlsafe(32)
    served = threading.Event()

    class ReportHandler(BaseHTTPRequestHandler):
        server_version = "SwordReport"
        sys_version = ""

        def do_GET(self):
            port = self.server.server_address[1]
            host_ok = self.headers.get("Host", "") in (f"127.0.0.1:{port}", f"localhost:{port}")
            if not host_ok or not hmac.compare_digest(self.path, f"/{token}"):
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(html_data)
            served.set()

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), ReportHandler)
    server.daemon_threads = True
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    url = f"http://127.0.0.1:{port}/{token}"
    try:
        result = platform.open_url(url)
        if not result.ok:
            raise RuntimeError(
                f"Could not open a browser ({result.message}). "
                f"The report is a self-contained HTML file; open it manually: {report_path}"
            )
        if not served.wait(timeout=wait_seconds):
            raise TimeoutError("Browser did not load HTML report")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
