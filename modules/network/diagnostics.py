"""Read-only connectivity diagnostics: route -> gateway -> DNS -> TCP.

Nothing here changes system state or needs root. Every step reports one of five statuses:
PASS (evidence it works), FAIL (evidence it does not), WARN (ambiguous evidence),
SKIP (not run because an earlier step makes it meaningless) and UNAVAILABLE (cannot be
determined here: missing tool, permission, unreadable data). Unknown never becomes PASS or FAIL.
External commands go through core.executor; collaborators are injectable and resolved at call time.
"""
from __future__ import annotations

import errno
import os
import socket
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from core import executor, validators
from core.logger import get_logger
from platforms.base import NetworkInfoUnavailable

PASS, FAIL, WARN, SKIP, UNAVAILABLE = "PASS", "FAIL", "WARN", "SKIP", "UNAVAILABLE"
PROC_ROUTE = "/proc/net/route"
RESOLV_CONF = "/etc/resolv.conf"
MAX_ROUTE_LINES = 15
MAX_ADDRESSES = 4
MAX_PENDING_DNS = 4


@dataclass(frozen=True)
class Check:
    key: str  # route | gateway | resolvers | dns | tcp
    name: str
    status: str
    detail: str
    advice: str = ""
    reason: str = ""  # machine-readable cause, e.g. refused | timeout | unreachable | permission | not-found
    lines: Tuple[str, ...] = ()  # extra report lines (routing table)


@dataclass(frozen=True)
class Route:
    iface: str
    destination: str
    gateway: str
    mask: str
    metric: int
    flags: int

    @property
    def is_default(self) -> bool:
        # B104 false positive: comparing parsed /proc/net/route fields, never binding a socket.
        return (self.destination == "0.0.0.0" and self.mask == "0.0.0.0"  # nosec B104
                and bool(self.flags & 0x1))


# ---------------------------------------------------------------- data sources
def _ipv4(hex_text: str) -> str:
    return socket.inet_ntoa(struct.pack("<L", int(hex_text, 16)))


def read_proc_routes(path: Optional[str] = None) -> Optional[List[Route]]:
    """IPv4 routing table from /proc/net/route; None when it cannot be read (distinct from 'empty')."""
    try:
        with open(path or PROC_ROUTE, encoding="utf-8", errors="replace") as handle:
            rows = handle.read().splitlines()[1:]
    except OSError as exc:
        get_logger().debug("cannot read routing table: %s", exc)
        return None
    routes = []
    for row in rows:
        f = row.split()
        try:
            routes.append(Route(f[0], _ipv4(f[1]), _ipv4(f[2]), _ipv4(f[7]), int(f[6]), int(f[3], 16)))
        except (IndexError, ValueError, struct.error):
            continue  # malformed row: ignore it, keep the rest
    return routes


def best_default(routes: Optional[List[Route]]) -> Optional[Route]:
    defaults = [r for r in routes or [] if r.is_default]
    return min(defaults, key=lambda r: r.metric) if defaults else None


def read_resolvers(path: Optional[str] = None) -> Optional[List[str]]:
    """nameserver entries from resolv.conf; None when the file cannot be read."""
    try:
        with open(path or RESOLV_CONF, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError as exc:
        get_logger().debug("cannot read resolver configuration: %s", exc)
        return None
    return [p[1] for p in (line.split() for line in lines) if len(p) >= 2 and p[0] == "nameserver"]


def environment_notes(root: str = "/") -> List[str]:
    """Context that changes how results should be read."""
    notes = []
    if any(os.path.exists(os.path.join(root, marker)) for marker in (".dockerenv", "run/.containerenv")):
        notes.append("Running inside a container: the gateway/DNS seen here may be the container's, and ICMP may be restricted.")
    return notes


# ---------------------------------------------------------------- DNS / TCP primitives

_dns_slots = threading.BoundedSemaphore(MAX_PENDING_DNS)


def resolve(host: str, timeout: float = 5.0, lookup: Optional[Callable] = None) -> Tuple[List[str], str, str]:
    """Resolve DNS with a timeout and a bounded number of pending worker threads."""
    lookup = lookup or socket.getaddrinfo

    if not _dns_slots.acquire(blocking=False):
        return [], "too many DNS lookups still pending", "busy"

    outcome: dict = {}

    def work() -> None:
        try:
            try:
                outcome["infos"] = lookup(host, None, 0, socket.SOCK_STREAM)
            except (OSError, UnicodeError, ValueError) as exc:
                outcome["error"] = exc
        finally:
            _dns_slots.release()

    try:
        worker = threading.Thread(target=work, name="sword-dns", daemon=True)
        worker.start()
    except Exception:
        _dns_slots.release()
        raise

    worker.join(timeout)

    if worker.is_alive():
        get_logger().warning("DNS lookup of %s abandoned after %.1f s", host, timeout)
        return [], f"no answer within {timeout:g} s", "timeout"

    if "infos" in outcome:
        return sorted({info[4][0] for info in outcome["infos"]}), "", ""

    error = outcome.get("error")
    if error is None:
        return [], "the lookup ended without a result", "error"

    code = getattr(error, "errno", None)
    reason = {socket.EAI_NONAME: "not-found", socket.EAI_AGAIN: "temporary"}.get(code, "error")
    return [], str(error), reason


def classify_connect_error(exc: OSError) -> str:
    if isinstance(exc, ConnectionRefusedError):
        return "refused"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "timeout"
    if isinstance(exc, PermissionError):
        return "permission"
    if getattr(exc, "errno", None) in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN):
        return "unreachable"
    return "error"


def tcp_connect(address: str, port: int, timeout: float = 5.0, connector: Optional[Callable] = None) -> Tuple[Optional[float], str, str]:
    """(milliseconds, error text, reason); the socket is always closed."""
    connector = connector or socket.create_connection
    start = time.monotonic()
    try:
        with connector((address, port), timeout=timeout):
            return (time.monotonic() - start) * 1000, "", ""
    except OSError as exc:
        get_logger().debug("tcp connect %s:%s failed: %r", address, port, exc)
        return None, str(exc), classify_connect_error(exc)


# ---------------------------------------------------------------- individual checks
def check_route(platform, proc_route: Optional[str] = None) -> Tuple[Check, str]:
    """Returns (route check, gateway address or '')."""
    info, error = None, ""
    try:
        info = platform.network_info()
    except NetworkInfoUnavailable as exc:
        error = str(exc)
    routes = read_proc_routes(proc_route)
    default = best_default(routes)
    table = tuple(f"{r.destination}/{r.mask} via {r.gateway} dev {r.iface} metric {r.metric}" for r in (routes or [])[:MAX_ROUTE_LINES])
    gateway = (info.gateway if info and info.gateway else "") or (default.gateway if default else "")
    if info or default:
        iface = (info.interface if info else "") or (default.iface if default else "")
        where = f"{info.ipv4} on {iface or '?'}" if info else f"interface {iface}"
        via = f"via {gateway}" if gateway else "directly attached (no gateway)"
        return Check("route", "Default route", PASS, f"{where} {via}", lines=table), gateway
    if routes is not None:
        return Check("route", "Default route", FAIL, "the routing table has no default route",
                     "Connect to a network (cable/Wi-Fi) or check your network manager.", "no-default-route", table), ""
    return Check("route", "Default route", UNAVAILABLE, error or "routing information could not be read",
                 "Install iproute2 or run on a system exposing /proc/net/route.", "unreadable"), ""


def check_gateway(gateway: str, route: Check, runner: Callable, which: Callable) -> Check:
    name = "Gateway reachable"
    if route.status == FAIL:
        return Check("gateway", name, SKIP, "no route, so no gateway to test")
    if not gateway:
        return Check("gateway", name, SKIP, "no gateway known (directly attached network or unknown)")
    try:
        validators.validate_ip(gateway)
    except ValueError:
        return Check("gateway", name, SKIP, "the reported gateway is not a valid IP address", reason="invalid")
    ping = which("ping")
    if not ping:
        return Check("gateway", name, UNAVAILABLE, "ping is not installed", "Install iputils-ping (or your distribution's equivalent).", "no-tool")
    result = runner([ping, "-c", "1", "-W", "2", gateway], timeout=10)
    text = (result.output or "").lower()
    if result.ok:
        return Check("gateway", name, PASS, f"ping {gateway}: reply received")
    if result.error == "permission" or "operation not permitted" in text or "permission denied" in text:
        return Check("gateway", name, UNAVAILABLE, "ping is not permitted for this user", "Needs cap_net_raw or net.ipv4.ping_group_range.", "permission")
    if result.timed_out:
        return Check("gateway", name, WARN, f"ping {gateway} timed out", "ICMP may be filtered; this alone does not prove a problem.", "timeout")
    if "unreachable" in text:
        return Check("gateway", name, FAIL, f"ping {gateway}: network/host unreachable", "The local link or router is down.", "unreachable")
    if result.returncode == 1:
        return Check("gateway", name, WARN, f"ping {gateway}: no reply", "Many routers drop ping; check the other steps before concluding.", "no-reply")
    return Check("gateway", name, WARN, f"ping exited with code {result.returncode}", "", "error")


def check_resolvers(path: Optional[str] = None) -> Check:
    servers = read_resolvers(path)
    if servers is None:
        return Check("resolvers", "DNS servers", UNAVAILABLE, "the resolver configuration could not be read", reason="unreadable")
    if not servers:
        return Check("resolvers", "DNS servers", WARN, "no nameserver entries in resolv.conf",
                     "Names may still resolve through other mechanisms; the DNS test below decides.", "none-configured")
    stub = any(s.startswith("127.") or s == "::1" for s in servers)
    note = " (local stub resolver, e.g. systemd-resolved: upstream servers are not visible here)" if stub else ""
    return Check("resolvers", "DNS servers", PASS, ", ".join(servers) + note)


def is_ip(text: str) -> bool:
    try:
        validators.validate_ip(text)
        return True
    except ValueError:
        return False


def check_dns(host: str, timeout: float, lookup: Optional[Callable]) -> Tuple[Check, List[str]]:
    name = f"Resolve {host}"
    if is_ip(host):
        return Check("dns", name, SKIP, "the target is an IP address; no name resolution needed"), [host]

    addresses, error, reason = resolve(host, timeout, lookup)

    if addresses:
        families = {"IPv6" if ":" in a else "IPv4" for a in addresses}
        return Check("dns", name, PASS, f"{', '.join(addresses[:MAX_ADDRESSES])} ({'/'.join(sorted(families))})"), addresses

    if reason == "busy":
        return Check(
            "dns", name, UNAVAILABLE, error,
            "Previous DNS lookups are still pending. Wait and try again.",
            reason
        ), []

    advice = {
        "timeout": "The resolver did not answer: check the resolver address and the network path to it.",
        "temporary": "Temporary resolver failure: the resolver is unreachable or overloaded.",
        "not-found": "The resolver answered that the name does not exist (check spelling)."
    }.get(reason, "")

    return Check("dns", name, FAIL, error, advice, reason), []


def check_tcp(host: str, port: int, addresses: List[str], timeout: float, connector: Optional[Callable]) -> Check:
    name = f"TCP {host}:{port}"
    if not addresses:
        return Check("tcp", name, SKIP, "skipped: the name did not resolve")
    failures: List[Tuple[str, str, str]] = []
    for address in addresses[:MAX_ADDRESSES]:
        millis, error, reason = tcp_connect(address, port, timeout, connector)
        if millis is not None:
            return Check("tcp", name, PASS, f"connected to {address} in {millis:.0f} ms")
        failures.append((address, error, reason))
    reasons = {r for _, _, r in failures}
    summary = "; ".join(f"{a}: {e or 'failed'}" for a, e, _ in failures)
    if reasons == {"permission"}:
        return Check("tcp", name, UNAVAILABLE, f"denied by local policy ({summary})", "A local firewall or sandbox refuses outgoing connections.", "permission")
    for reason, advice in (("refused", "The host is reachable but nothing accepts the connection (closed port or firewall REJECT)."),
                           ("timeout", "No answer: packets are dropped (firewall) or the host is down."),
                           ("unreachable", "No route to that address (IPv6-only or missing route?).")):
        if reason in reasons:
            return Check("tcp", name, FAIL, f"{reason}: {summary}", advice, reason)
    return Check("tcp", name, FAIL, summary, "", "error")


# ---------------------------------------------------------------- orchestration
def run_diagnostics(platform, host: str = "example.com", port: int = 443, *, runner: Optional[Callable] = None,
                    which: Optional[Callable] = None, lookup: Optional[Callable] = None, connector: Optional[Callable] = None,
                    resolv_path: Optional[str] = None, proc_route: Optional[str] = None,
                    dns_timeout: float = 5.0, tcp_timeout: float = 5.0) -> List[Check]:
    """Run all checks. Raises ValueError for an invalid host or port *before* anything is executed."""
    host = validators.validate_target(host)
    port = int(validators.validate_port(port))
    runner, which = runner or executor.run, which or executor.find_executable
    route, gateway = check_route(platform, proc_route)
    gateway_check = check_gateway(gateway, route, runner, which)
    resolvers = check_resolvers(resolv_path)
    dns, addresses = check_dns(host, dns_timeout, lookup)
    tcp = check_tcp(host, port, addresses, tcp_timeout, connector)
    return [route, gateway_check, resolvers, dns, tcp]


def verdict(checks: List[Check]) -> str:
    """One-sentence conclusion from the evidence; safe for incomplete or empty result lists."""
    by = {c.key: c for c in checks}
    if not by:
        return "No diagnostics were performed."
    def status(key):
        return by[key].status if key in by else None

    unclear = [c.name for c in checks if c.status in (WARN, SKIP, UNAVAILABLE)]
    missing = [k for k in ("route", "gateway", "dns", "tcp") if k not in by]
    faults = [c.name for c in checks if c.status == FAIL]
    if status("tcp") == PASS and not faults and not unclear and not missing:
        return "All checks passed."
    if status("tcp") == PASS:
        text = "The target is reachable: the connection succeeded."
        if faults:
            text += f" ({', '.join(faults)} reported a failure that evidently does not block this target)."
        text += f" Not conclusive: {', '.join(unclear)}." if unclear else ""
        return text + (f" Missing checks: {', '.join(missing)}." if missing else "")
    if status("route") == FAIL:
        return "No default route: this machine has no usable network path."
    if status("gateway") == FAIL:
        return "The gateway is unreachable: likely a local link or router problem."
    if status("dns") == FAIL:
        reason = by["dns"].reason
        return {"not-found": "The name does not exist according to the resolver.",
                "timeout": "DNS is not answering (timeout): resolver unreachable or blocked.",
                "temporary": "DNS failed temporarily: resolver unreachable."}.get(reason, "DNS resolution failed.")
    if status("tcp") == FAIL:
        return {"refused": "The host is reachable but refuses the connection (closed port or firewall).",
                "timeout": "The connection timed out: packets are dropped or the host is down.",
                "unreachable": "No route to the target address."}.get(by["tcp"].reason, "The TCP connection failed.")
    detail = ""
    if unclear:
        detail += f" Not conclusive: {', '.join(unclear)}."
    if missing:
        detail += f" Missing checks: {', '.join(missing)}."
    return "No definite fault was found." + detail if detail else "All checks passed."
