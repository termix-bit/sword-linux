"""Small HTTP client for Sword's own lookups (geolocation, social profile probes).

Defaults are deliberately strict: HTTPS only, full certificate + hostname verification,
redirects are *never* followed (they are returned so the caller can decide), bounded
time and response size.  HTTP(S) proxies from the environment are honoured; a SOCKS
proxy makes the request fail instead of silently bypassing the proxy.
"""
from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Mapping, Optional
from urllib.parse import urlsplit

MAX_BYTES = 1024 * 1024
USER_AGENT = "Mozilla/5.0 (compatible; Sword)"


class HttpError(Exception):
    """Network-level failure; the message is user-facing."""


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise HttpError("The server did not return valid JSON.") from None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _proxy_problem() -> Optional[str]:
    for key in ("https_proxy", "HTTPS_PROXY"):
        if os.environ.get(key, "").lower().startswith("socks"):
            return ("The configured proxy is a SOCKS proxy, which Sword's built-in HTTP client cannot use. "
                    "Use an http(s) proxy, or disable the proxy for this feature.")
    return None


def request(url: str, *, method: str = "GET", timeout: float = 10, max_bytes: int = MAX_BYTES,
            headers: Optional[Mapping[str, str]] = None, allow_http: bool = False) -> HttpResponse:
    parts = urlsplit(url)
    allowed = ("https", "http") if allow_http else ("https",)
    if parts.scheme not in allowed or not parts.hostname or parts.username or parts.password:
        raise HttpError(f"Refusing to request {parts.scheme or 'this'} URL (only {'/'.join(allowed)} is allowed).")
    problem = _proxy_problem()
    if problem:
        raise HttpError(problem)
    req = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT, **(headers or {})})
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect())
    try:
        with opener.open(req, timeout=timeout) as response:  # scheme validated above; redirects disabled
            body = response.read(max_bytes + 1)
            status, hdrs = response.status, dict(response.headers.items())
    except urllib.error.HTTPError as exc:  # 3xx (not followed), 4xx, 5xx are answers, not failures
        try:
            body = exc.read(max_bytes + 1)
        except OSError:
            body = b""
        status, hdrs = exc.code, dict(exc.headers.items()) if exc.headers else {}
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, ssl.SSLCertVerificationError):
            raise HttpError(f"TLS certificate verification failed: {reason.verify_message}") from None
        raise HttpError(f"Connection failed: {reason}") from None
    except (TimeoutError, OSError, ValueError) as exc:
        raise HttpError(f"Request failed: {exc}") from None
    if len(body) > max_bytes:
        raise HttpError("The response was larger than the allowed limit.")
    return HttpResponse(status, hdrs, body)


def fetch_json(url: str, **kwargs):
    response = request(url, **kwargs)
    if response.status == 429:
        raise HttpError("Rate limited by the service (HTTP 429). Try again later.")
    if response.status >= 400 or 300 <= response.status < 400:
        raise HttpError(f"The service answered HTTP {response.status}.")
    return response.json()
