"""Input validation for everything a user can type that ends up in a command line, URL or path.

All validators raise ``ValueError`` with a short message.  The rules exist so that user
input can never turn into an unintended option (leading '-', '+', '@'), a second command,
a different URL scheme, or a path outside its directory.  Values are always passed to
programs as separate argv elements (see ``core.executor``) - validation is defence in depth.
"""
from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import urlsplit

_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_PORT_SPEC = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")
_IFACE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,14}$")
_EMAIL = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[^@\s]{1,255}$")
_PROXY_SCHEMES = ("http", "https", "socks4", "socks4a", "socks5", "socks5h")


def _has_control_or_space(value: str) -> bool:
    return any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value)


def validate_ip(value):
    try:
        return str(ipaddress.ip_address(value.strip()))
    except (ValueError, AttributeError):
        raise ValueError("Invalid IP address") from None


def validate_subnet(value):
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except (ValueError, AttributeError):
        raise ValueError("Invalid subnet") from None


def subnet_size(value: str) -> int:
    """Number of addresses in an already validated subnet."""
    return ipaddress.ip_network(value, strict=False).num_addresses


def is_private_target(value: str) -> bool:
    """True for loopback / private / link-local addresses and networks (used to decide whether to warn)."""
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return False
    return network.is_private or network.is_loopback or network.is_link_local


def validate_port(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError("Invalid port") from None
    if not 1 <= port <= 65535:
        raise ValueError("Invalid port")
    return str(port)


def validate_port_spec(value: str) -> str:
    """nmap-style port list: '22', '1-1024', '22,80,8000-8100'."""
    value = (value or "").strip().replace(" ", "")
    if not value or len(value) > 200 or not _PORT_SPEC.match(value):
        raise ValueError("Invalid port list (use e.g. 22,80,443 or 1-1024)")
    for part in value.split(","):
        low, _, high = part.partition("-")
        low_i, high_i = int(low), int(high or low)
        if not (1 <= low_i <= 65535 and 1 <= high_i <= 65535 and low_i <= high_i):
            raise ValueError("Port out of range")
    return value


def validate_hostname(value, allow_underscore: bool = False) -> str:
    """RFC 1123 hostname (IDN accepted and converted to punycode); returns lower-case ASCII."""
    if not isinstance(value, str):
        raise ValueError("Invalid hostname")
    value = value.strip()
    if not value or _has_control_or_space(value):
        raise ValueError("Invalid hostname")
    if value.startswith(("-", "+", "@")):
        raise ValueError("Hostname must not start with '-', '+' or '@'")
    if value.endswith(".") and len(value) > 1:
        value = value[:-1]
    try:
        ascii_name = value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("Invalid hostname") from None
    if not ascii_name or len(ascii_name) > 253:
        raise ValueError("Invalid hostname length")
    labels = ascii_name.split(".")
    for label in labels:
        if not _HOST_LABEL.match(label) or (not allow_underscore and "_" in label):
            raise ValueError("Invalid hostname label")
    if labels[-1].isdigit():
        raise ValueError("Invalid hostname")
    return ascii_name


def validate_domain(value):
    """Hostname or domain name (kept for the original API; stricter than before)."""
    if isinstance(value, str) and value.strip() and all(c.isdigit() or c == "." for c in value.strip()):
        return validate_ip(value)  # the original accepted dotted numbers (whois works on IPs)
    return validate_hostname(value)


def validate_target(value) -> str:
    """An IP address or a hostname, safe to pass as a positional argument."""
    text = (value or "").strip() if isinstance(value, str) else ""
    try:
        return validate_ip(text)
    except ValueError:
        pass
    return validate_hostname(text, allow_underscore=True)


def validate_url(value):
    value = value.strip()
    if not value or _has_control_or_space(value) or "\\" in value:
        raise ValueError("Invalid URL")
    if "://" not in value:
        value = "https://" + value
    parsed = urlsplit(value)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Invalid URL scheme")
    if not parsed.hostname:
        raise ValueError("Invalid hostname")
    if parsed.username or parsed.password:
        raise ValueError("URL credentials not allowed")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid URL port") from None
    if port == 0:
        raise ValueError("Invalid URL port")
    host = parsed.hostname
    try:
        ipaddress.ip_address(host)
    except ValueError:
        validate_hostname(host, allow_underscore=True)
    return value


def validate_file_path(value, max_size: Optional[int] = None):
    """Existing regular file -> absolute resolved path. Raises ValueError (never OSError)."""
    try:
        path = Path(value).expanduser().resolve(strict=True)
        if not path.is_file():
            raise ValueError("Not a regular file")
        if not os.access(path, os.R_OK):
            raise ValueError("File is not readable")
        if max_size is not None and path.stat().st_size > max_size:
            raise ValueError(f"File is larger than {max_size} bytes")
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Cannot use path: {exc.__class__.__name__}") from None
    return str(path)


def validate_username(value):
    value = value.strip()
    if not value or len(value) > 50:
        raise ValueError("Invalid username length")
    if not all(c.isalnum() or c in "._-" for c in value):
        raise ValueError("Invalid username characters")
    if value.startswith("-"):
        raise ValueError("Username must not start with '-'")
    return value


def validate_email(value: str) -> str:
    value = (value or "").strip()
    if not _EMAIL.match(value) or _has_control_or_space(value):
        raise ValueError("Invalid email address")
    domain = value.rsplit("@", 1)[1]
    validate_hostname(domain)
    return value


def validate_interface_name(value: str) -> str:
    value = (value or "").strip()
    if not _IFACE.match(value):
        raise ValueError("Invalid network interface name")
    return value


def validate_choice(value: str, allowed: Iterable[str]) -> str:
    value = (value or "").strip()
    if value not in set(allowed):
        raise ValueError("Invalid choice")
    return value


def validate_int_range(value, low: int, high: int) -> int:
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError("Not a whole number") from None
    if not low <= number <= high:
        raise ValueError(f"Must be between {low} and {high}")
    return number


def validate_proxy_url(value: str) -> str:
    """http/https/socks proxy URL; credentials are allowed (proxies need them) but never displayed."""
    value = (value or "").strip()
    if not value or _has_control_or_space(value):
        raise ValueError("Invalid proxy URL")
    parsed = urlsplit(value)
    if parsed.scheme not in _PROXY_SCHEMES:
        raise ValueError(f"Proxy scheme must be one of: {', '.join(_PROXY_SCHEMES)}")
    if not parsed.hostname:
        raise ValueError("Proxy URL has no host")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid proxy port") from None
    if port is None or port == 0:
        raise ValueError("Proxy URL needs a port, e.g. http://127.0.0.1:8080")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Proxy URL must not contain a path or query")
    try:
        ipaddress.ip_address(parsed.hostname)
    except ValueError:
        validate_hostname(parsed.hostname, allow_underscore=True)
    return value


def mask_proxy_url(value: str) -> str:
    """Hide the password (and keep the user name) of a proxy URL for display and logs."""
    try:
        parsed = urlsplit(value)
        if parsed.password is None and parsed.username is None:
            return value
        host = parsed.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        netloc = f"{parsed.username}:***@{host}" if parsed.password is not None else f"{parsed.username}@{host}"
        if parsed.port:
            netloc += f":{parsed.port}"
        return parsed._replace(netloc=netloc).geturl()
    except ValueError:
        return "***"


def validate_directory(value) -> str:
    """Existing directory -> absolute resolved path. Raises ValueError (never OSError)."""
    try:
        path = Path(value).expanduser().resolve(strict=True)
        if not path.is_dir():
            raise ValueError("Not a directory")
        if not os.access(path, os.R_OK | os.X_OK):
            raise ValueError("Directory is not readable")
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Cannot use path: {exc.__class__.__name__}") from None
    return str(path)


def validate_name(value: str, maxlen: int = 50) -> str:
    """Simple identifier for files we create (letters, digits, '.', '_', '-')."""
    value = (value or "").strip()
    if not value or len(value) > maxlen or not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", value) or ".." in value:
        raise ValueError(f"Name: 1-{maxlen} characters: letters, digits, '.', '_' or '-' (not starting with a symbol)")
    return value
