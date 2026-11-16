"""Pure / network helpers for the Web module (no menu code)."""
from __future__ import annotations

import os
import re
import socket
import ssl
import time
from typing import Optional

from core.ui import sanitize

SECURITY_HEADERS = (
    ("Strict-Transport-Security", "HSTS: forces HTTPS"),
    ("Content-Security-Policy", "CSP: restricts what the page may load/run"),
    ("X-Frame-Options", "Clickjacking protection (or CSP frame-ancestors)"),
    ("X-Content-Type-Options", "Disables MIME sniffing"),
    ("Referrer-Policy", "Controls the Referer header"),
    ("Permissions-Policy", "Restricts browser features"),
)
WORDLIST_CANDIDATES = (
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/dirb/wordlists/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
)


def default_wordlist() -> Optional[str]:
    for candidate in WORDLIST_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    return None


def validate_wordlist(path: str) -> str:
    """Existing regular file whose path ffuf will not misparse ('path:KEYWORD' syntax)."""
    from core.validators import validate_file_path

    resolved = validate_file_path(path)
    if ":" in resolved:
        raise ValueError("Wordlist path must not contain ':' (ffuf treats it as a keyword separator)")
    return resolved


def parse_headers(output: str) -> dict:
    """Lower-cased header name -> value of the *last* response block in ``curl -I`` output."""
    blocks = re.split(r"\r?\n\r?\n", output.strip())
    headers = {}
    for line in blocks[-1].splitlines()[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    return headers


def extract_redirect(output: str) -> Optional[str]:
    """Location target of a 3xx response (never followed automatically)."""
    blocks = re.split(r"\r?\n\r?\n", output.strip())
    status = re.match(r"HTTP/\S+\s+(\d{3})", blocks[-1]) if blocks and blocks[-1] else None
    if status and status.group(1).startswith("3"):
        return parse_headers(output).get("location")
    return None


def summarize_security_headers(output: str) -> str:
    headers = parse_headers(output)
    if not headers:
        return "No HTTP headers could be parsed."
    lines = ["Security header summary:"]
    for name, meaning in SECURITY_HEADERS:
        present = name.lower() in headers
        lines.append(f"  [{'present' if present else 'MISSING'}] {name} - {meaning}")
    if "server" in headers or "x-powered-by" in headers:
        banner = ", ".join(f"{k}: {headers[k]}" for k in ("server", "x-powered-by") if k in headers)
        lines.append(f"  Information disclosure: {banner}")
    return "\n".join(lines)


def _name(rdns) -> str:
    parts = []
    for rdn in rdns or ():
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def format_certificate(cert: dict, version: Optional[str], cipher, hostname: str, now: Optional[float] = None) -> str:
    """Human-readable certificate details (first two lines keep the original format)."""
    lines = [f"Not Before: {cert.get('notBefore')}", f"Not After: {cert.get('notAfter')}"]
    try:
        remaining = (ssl.cert_time_to_seconds(cert["notAfter"]) - (now if now is not None else time.time())) / 86400
        status = "EXPIRED" if remaining < 0 else ("expires soon" if remaining < 30 else "ok")
        lines.append(f"Days remaining: {int(remaining)} ({status})")
    except (KeyError, ValueError):
        pass  # certificate without a parsable notAfter: omit the optional 'days remaining' line
    lines.append(f"Subject: {_name(cert.get('subject')) or 'n/a'}")
    lines.append(f"Issuer: {_name(cert.get('issuer')) or 'n/a'}")
    sans = [f"{kind}:{value}" for kind, value in cert.get("subjectAltName", ())]
    lines.append("Alternative names: " + (", ".join(sans[:20]) + (" ..." if len(sans) > 20 else "") if sans else "none"))
    if cert.get("serialNumber"):
        lines.append(f"Serial: {cert['serialNumber']}")
    lines.append(f"TLS version: {version or 'unknown'}")
    if cipher:
        lines.append(f"Cipher: {cipher[0]} ({cipher[2]} bits)")
    lines.append(f"Certificate chain and hostname '{hostname}' verified: yes")
    return "\n".join(lines)


def check_ssl(domain: str, port: int = 443, timeout: float = 10) -> str:
    """Connect with full certificate and hostname verification (never disabled) and describe the certificate."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert()
                version, cipher = tls.version(), tls.cipher()
    except ssl.SSLCertVerificationError as e:
        return f"SSL Error: certificate verification failed: {e.verify_message} (code {e.verify_code})"
    except (OSError, ssl.SSLError, ValueError) as e:
        return f"SSL Error: {e}"
    return sanitize(format_certificate(cert, version, cipher, domain))
