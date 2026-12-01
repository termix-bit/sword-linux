import errno
import json
import os
import socket
import threading
import time
import unittest
from unittest import mock

from core import paths, platform_manager
from core.executor import ExecResult
from modules import network
from modules.network import diagnostics as d
from modules.network.diagnostics import FAIL, PASS, SKIP, UNAVAILABLE, WARN, Check
from platforms.base import NetworkInfo, NetworkInfoUnavailable
from tests.helpers import FakeRunner, SwordTestCase, read_file, report_files, write_file

ROUTES = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
          "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
          "wlan0\t00000000\t0100000A\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
          "eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
          "short line\n")
RESOLV_OK = "# generated\nnameserver 192.168.1.1\nnameserver 2001:db8::53\nsearch lan\n"
INFO = NetworkInfo("eth0", "192.168.1.23", 24, "192.168.1.1", source="ip route")


class FakePlatform:
    name = "linux"

    def __init__(self, info=INFO, error=None):
        self.info, self.error = info, error

    def network_info(self):
        if self.error:
            raise NetworkInfoUnavailable(self.error)
        return self.info


def infos(*addrs):
    return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0)) for a in addrs]


class FakeSocket:
    def __init__(self, log):
        self.log = log

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.log.append("closed")


class DiagCase(SwordTestCase):
    def files(self, routes=ROUTES, resolv=RESOLV_OK):
        route_path, resolv_path = os.path.join(self.tmp, "route"), os.path.join(self.tmp, "resolv.conf")
        if routes is not None:
            write_file(route_path, routes)
        if resolv is not None:
            write_file(resolv_path, resolv)
        return route_path, resolv_path

    def run_diag(self, platform=None, host="example.com", port=443, ping=None, lookup=None,
                 connector=None, routes=ROUTES, resolv=RESOLV_OK, which=None):
        route_path, resolv_path = self.files(routes, resolv)
        self.closed = []
        if ping is None:
            ping = ExecResult(0, "1 packets transmitted, 1 received")
        runner = FakeRunner(default=ping)
        self.runner = runner
        checks = d.run_diagnostics(platform or FakePlatform(), host, port, runner=runner,
                                   which=which or (lambda n: "/bin/ping" if n == "ping" else None),
                                   lookup=lookup or (lambda h, p, *a: infos("93.184.216.34")),
                                   connector=connector or (lambda addr, timeout=None: FakeSocket(self.closed)),
                                   resolv_path=resolv_path, proc_route=route_path, dns_timeout=0.5, tcp_timeout=0.5)
        return {c.key: c for c in checks}


class RouteSourceTests(DiagCase):
    def test_proc_routes_parse_and_default_selection(self):
        route_path, _ = self.files()
        routes = d.read_proc_routes(route_path)
        self.assertEqual(len(routes), 3)  # malformed row ignored
        best = d.best_default(routes)
        self.assertEqual((best.iface, best.gateway, best.metric), ("eth0", "192.168.1.1", 100))
        self.assertEqual(routes[2].destination, "192.168.1.0")
        self.assertFalse(routes[2].is_default)
        self.assertIsNone(d.best_default([]))
        self.assertIsNone(d.best_default(None))

    def test_unreadable_vs_empty_are_different(self):
        self.assertIsNone(d.read_proc_routes(os.path.join(self.tmp, "nope")))
        route_path, _ = self.files(routes="Iface\tDestination\n")
        self.assertEqual(d.read_proc_routes(route_path), [])

    def test_resolvers(self):
        _, resolv = self.files()
        self.assertEqual(d.read_resolvers(resolv), ["192.168.1.1", "2001:db8::53"])
        self.assertIsNone(d.read_resolvers(os.path.join(self.tmp, "none")))

    def test_container_note(self):
        root = os.path.join(self.tmp, "root")
        os.makedirs(root)
        self.assertEqual(d.environment_notes(root), [])
        write_file(os.path.join(root, ".dockerenv"), "")
        self.assertIn("container", d.environment_notes(root)[0])


class HealthyTests(DiagCase):
    def test_everything_passes_and_uses_exact_commands(self):
        c = self.run_diag()
        self.assertEqual({k: v.status for k, v in c.items()}, {"route": PASS, "gateway": PASS, "resolvers": PASS, "dns": PASS, "tcp": PASS})
        self.assertEqual(self.runner.calls, [("/bin/ping", "-c", "1", "-W", "2", "192.168.1.1")])
        self.assertIn("192.168.1.23 on eth0 via 192.168.1.1", c["route"].detail)
        self.assertEqual(len(c["route"].lines), 3)
        self.assertIn("93.184.216.34 (IPv4)", c["dns"].detail)
        self.assertEqual(self.closed, ["closed"])  # socket was closed
        self.assertEqual(d.verdict(list(c.values())), "All checks passed.")


class RouteTests(DiagCase):
    def test_ip_utility_missing_proc_fallback_still_finds_gateway(self):
        c = self.run_diag(platform=FakePlatform(error="No active IPv4 connection detected."))
        self.assertEqual(c["route"].status, PASS)
        self.assertIn("via 192.168.1.1", c["route"].detail)
        self.assertEqual(c["gateway"].status, PASS)

    def test_no_default_route_is_a_failure_with_evidence(self):
        c = self.run_diag(platform=FakePlatform(error="No active IPv4 connection detected."), routes="Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n")
        self.assertEqual((c["route"].status, c["route"].reason), (FAIL, "no-default-route"))
        self.assertEqual(c["gateway"].status, SKIP)
        self.assertEqual(self.runner.calls, [])

    def test_unreadable_everything_is_unavailable_not_fail(self):
        c = self.run_diag(platform=FakePlatform(error="No active IPv4 connection detected."), routes=None)
        self.assertEqual(c["route"].status, UNAVAILABLE)
        self.assertEqual(c["gateway"].status, SKIP)

    def test_directly_attached_without_gateway(self):
        c = self.run_diag(platform=FakePlatform(info=NetworkInfo("eth0", "10.0.0.2", 24)), routes="Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n")
        self.assertEqual(c["route"].status, PASS)
        self.assertIn("directly attached", c["route"].detail)
        self.assertEqual(c["gateway"].status, SKIP)

    def test_garbage_gateway_is_not_pinged(self):
        c = self.run_diag(platform=FakePlatform(info=NetworkInfo("eth0", "10.0.0.2", 24, "-f")), routes=None)
        self.assertEqual(c["gateway"].status, SKIP)
        self.assertEqual(self.runner.calls, [])


class GatewayTests(DiagCase):
    def gw(self, ping, which=None):
        return self.run_diag(ping=ping, which=which)["gateway"]

    def test_outcomes(self):
        self.assertEqual(self.gw(ExecResult(1, "1 packets transmitted, 0 received, 100% packet loss")).status, WARN)
        self.assertEqual(self.gw(ExecResult(1, "1 packets transmitted, 0 received")).reason, "no-reply")
        self.assertEqual(self.gw(ExecResult(-1, "Command timed out.", timed_out=True)).reason, "timeout")
        self.assertEqual(self.gw(ExecResult(2, "From 192.168.1.23 icmp_seq=1 Destination Host Unreachable")).status, FAIL)
        self.assertEqual(self.gw(ExecResult(2, "ping: socket: Operation not permitted")).status, UNAVAILABLE)
        self.assertEqual(self.gw(ExecResult(2, "ping: Permission denied")).reason, "permission")
        self.assertEqual(self.gw(ExecResult(-1, "Permission denied: ping", error="permission")).status, UNAVAILABLE)
        self.assertEqual(self.gw(ExecResult(2, "weird")).status, WARN)

    def test_missing_ping_utility(self):
        c = self.gw(ExecResult(0, ""), which=lambda name: None)
        self.assertEqual((c.status, c.reason), (UNAVAILABLE, "no-tool"))
        self.assertIn("not installed", c.detail)

    def test_runner_injection_is_used_not_the_real_executor(self):
        with mock.patch("core.executor.run", side_effect=AssertionError("real executor used")):
            self.run_diag()
        self.assertEqual(len(self.runner.calls), 1)


class ResolverAndDnsTests(DiagCase):
    def test_resolver_config_states(self):
        self.assertEqual(self.run_diag(resolv=None)["resolvers"].status, UNAVAILABLE)
        empty = self.run_diag(resolv="search lan\n")["resolvers"]
        self.assertEqual((empty.status, empty.reason), (WARN, "none-configured"))
        stub = self.run_diag(resolv="nameserver 127.0.0.53\n")["resolvers"]
        self.assertEqual(stub.status, PASS)
        self.assertIn("stub resolver", stub.detail)

    def test_missing_resolver_config_does_not_stop_dns_test(self):
        c = self.run_diag(resolv=None)
        self.assertEqual((c["dns"].status, c["tcp"].status), (PASS, PASS))

    def test_dns_failures_are_classified(self):
        for exc, reason in ((socket.gaierror(socket.EAI_NONAME, "Name or service not known"), "not-found"),
                            (socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution"), "temporary"),
                            (OSError("odd"), "error"), (UnicodeError("bad label"), "error")):
            def lookup(h, p, *a, _e=exc):
                raise _e
            c = self.run_diag(lookup=lookup)
            self.assertEqual((c["dns"].status, c["dns"].reason), (FAIL, reason), exc)
            self.assertEqual(c["tcp"].status, SKIP)
            self.assertEqual(self.closed, [])  # no connection attempted without an address

    def test_ip_literal_skips_dns_and_connects_directly(self):
        seen = []
        c = self.run_diag(host="203.0.113.7", lookup=lambda *a: self.fail("DNS must not run"), connector=lambda addr, timeout=None: (seen.append(addr), FakeSocket([]))[1])
        self.assertEqual((c["dns"].status, c["tcp"].status), (SKIP, PASS))
        self.assertEqual(seen, [("203.0.113.7", 443)])

    def test_ipv6_literal(self):
        seen = []
        c = self.run_diag(host="2001:db8::1", connector=lambda addr, timeout=None: (seen.append(addr), FakeSocket([]))[1])
        self.assertEqual(seen, [("2001:db8::1", 443)])
        self.assertEqual(c["tcp"].status, PASS)

    def test_dns_timeout_returns_promptly_and_never_blocks_shutdown(self):
        release = threading.Event()
        started = time.monotonic()
        addresses, error, reason = d.resolve("slow.example", timeout=0.2, lookup=lambda *a: (release.wait(10), infos("1.2.3.4"))[1])
        self.assertEqual((addresses, reason), ([], "timeout"))
        self.assertLess(time.monotonic() - started, 2)
        workers = [t for t in threading.enumerate() if t.name == "sword-dns"]
        self.assertTrue(workers and all(t.daemon for t in workers))  # daemon: cannot hold the interpreter open
        release.set()
        for t in workers:
            t.join(2)
        self.assertEqual([t for t in threading.enumerate() if t.name == "sword-dns"], [])  # resource cleaned up once the lookup ends

    def test_dns_pending_workers_are_bounded_and_capacity_recovers(self):
        releases = [threading.Event() for _ in range(d.MAX_PENDING_DNS)]
        started = [threading.Event() for _ in range(d.MAX_PENDING_DNS)]
        overflow_calls = []

        def blocked_lookup(index):
            def lookup(*args):
                started[index].set()
                releases[index].wait(5)
                return infos("1.2.3.4")
            return lookup

        try:
            for index in range(d.MAX_PENDING_DNS):
                addresses, error, reason = d.resolve(
                    f"slow{index}.example",
                    timeout=0.05,
                    lookup=blocked_lookup(index),
                )
                self.assertEqual((addresses, reason), ([], "timeout"))

            for event in started:
                self.assertTrue(event.wait(1))

            workers = [t for t in threading.enumerate() if t.name == "sword-dns"]
            self.assertEqual(len(workers), d.MAX_PENDING_DNS)

            addresses, error, reason = d.resolve(
                "overflow.example",
                timeout=0.1,
                lookup=lambda *args: (overflow_calls.append(args), infos("1.2.3.4"))[1],
            )
            self.assertEqual((addresses, reason), ([], "busy"))
            self.assertEqual(overflow_calls, [])
            self.assertEqual(
                len([t for t in threading.enumerate() if t.name == "sword-dns"]),
                d.MAX_PENDING_DNS,
            )

            c = self.run_diag(lookup=lambda *args: (overflow_calls.append(args), infos("1.2.3.4"))[1])
            self.assertEqual((c["dns"].status, c["dns"].reason, c["tcp"].status), (UNAVAILABLE, "busy", SKIP))
            self.assertEqual(overflow_calls, [])
        finally:
            for event in releases:
                event.set()
            for t in threading.enumerate():
                if t.name == "sword-dns":
                    t.join(2)

        self.assertEqual([t for t in threading.enumerate() if t.name == "sword-dns"], [])

        addresses, error, reason = d.resolve(
            "recovered.example",
            timeout=2,
            lookup=lambda *args: infos("1.2.3.4"),
        )
        self.assertEqual((reason, addresses), ("", ["1.2.3.4"]))
        self.assertEqual([t for t in threading.enumerate() if t.name == "sword-dns"], [])

    def test_dns_thread_start_failure_releases_slot(self):
        with mock.patch.object(d.threading.Thread, "start", side_effect=RuntimeError("cannot start thread")):
            for _ in range(d.MAX_PENDING_DNS + 1):
                with self.assertRaises(RuntimeError):
                    d.resolve("example.com", timeout=0.5, lookup=lambda *a: infos("1.2.3.4"))
        addresses, error, reason = d.resolve("example.com", timeout=1, lookup=lambda *a: infos("1.2.3.4"))
        self.assertEqual((reason, addresses), ("", ["1.2.3.4"]))
        self.assertEqual([t for t in threading.enumerate() if t.name == "sword-dns"], [])

    def test_dns_timeout_through_run_diagnostics(self):
        release = threading.Event()

        def cleanup():
            release.set()
            for t in threading.enumerate():
                if t.name == "sword-dns":
                    t.join(2)

        self.addCleanup(cleanup)
        c = self.run_diag(lookup=lambda *a: (release.wait(10), [])[1])
        self.assertEqual((c["dns"].status, c["dns"].reason, c["tcp"].status), (FAIL, "timeout", SKIP))
        self.assertIn("answer", c["dns"].advice)

    def test_multiple_addresses_deduplicated_and_families_reported(self):
        c = self.run_diag(lookup=lambda *a: infos("93.184.216.34", "2606:2800::1", "93.184.216.34"))
        self.assertIn("IPv4/IPv6", c["dns"].detail)


class TcpTests(DiagCase):
    def failing(self, exc):
        def connector(addr, timeout=None):
            raise exc
        return connector

    def test_failure_modes(self):
        cases = [(ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused"), FAIL, "refused"),
                 (socket.timeout("timed out"), FAIL, "timeout"), (TimeoutError("timed out"), FAIL, "timeout"),
                 (OSError(errno.ENETUNREACH, "Network is unreachable"), FAIL, "unreachable"),
                 (OSError(errno.EHOSTUNREACH, "No route to host"), FAIL, "unreachable"),
                 (PermissionError(errno.EPERM, "Operation not permitted"), UNAVAILABLE, "permission"),
                 (OSError(errno.EIO, "I/O error"), FAIL, "error")]
        for exc, status, reason in cases:
            c = self.run_diag(connector=self.failing(exc))["tcp"]
            self.assertEqual((c.status, c.reason), (status, reason), repr(exc))
            self.assertTrue(c.detail)

    def test_second_address_succeeds_after_first_fails(self):
        attempts = []

        def connector(addr, timeout=None):
            attempts.append(addr[0])
            if addr[0] == "2606:2800::1":
                raise OSError(errno.ENETUNREACH, "Network is unreachable")
            return FakeSocket(self.closed)
        c = self.run_diag(lookup=lambda *a: infos("2606:2800::1", "93.184.216.34"), connector=connector)["tcp"]
        self.assertEqual(c.status, PASS)
        self.assertEqual(attempts, ["2606:2800::1", "93.184.216.34"])
        self.assertIn("93.184.216.34", c.detail)

    def test_refused_wins_over_unreachable_as_evidence_of_reachability(self):
        def connector(addr, timeout=None):
            raise ConnectionRefusedError(errno.ECONNREFUSED, "refused") if addr[0] == "93.184.216.34" else OSError(errno.ENETUNREACH, "unreach")
        c = self.run_diag(lookup=lambda *a: infos("2606:2800::1", "93.184.216.34"), connector=connector)["tcp"]
        self.assertEqual(c.reason, "refused")

    def test_address_count_is_bounded(self):
        attempts = []
        many = [f"198.51.100.{i}" for i in range(1, 20)]

        def connector(addr, timeout=None):
            attempts.append(addr)
            raise TimeoutError("timed out")
        self.run_diag(lookup=lambda *a: infos(*many), connector=connector)
        self.assertEqual(len(attempts), d.MAX_ADDRESSES)

    def test_tcp_connect_closes_the_socket_and_measures(self):
        log = []
        millis, error, reason = d.tcp_connect("1.2.3.4", 80, 1, lambda addr, timeout=None: FakeSocket(log))
        self.assertEqual((error, reason, log), ("", "", ["closed"]))
        self.assertGreaterEqual(millis, 0)

    def test_real_loopback_connection_and_refusal_without_internet(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        millis, error, _ = d.tcp_connect("127.0.0.1", port, 2)
        self.assertIsNotNone(millis, error)
        listener.close()
        millis, error, reason = d.tcp_connect("127.0.0.1", port, 2)
        self.assertEqual((millis, reason), (None, "refused"))


class ValidationTests(DiagCase):
    def test_invalid_hosts_never_reach_runner_dns_or_socket(self):
        for bad in ("-oX", "a b", "x;id", "$(id)", "http://x", "a..b", "", "999.1.1.1", "+short", "@8.8.8.8", "a\nb"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.run_diag(host=bad, lookup=lambda *a: self.fail("dns"), connector=lambda *a, **k: self.fail("tcp"))
            self.assertEqual(self.runner.calls, [])

    def test_valid_ipv4_ipv6_and_hostnames(self):
        for ok in ("192.0.2.1", "::1", "2001:db8::1", "Example.COM", "xn--exmple-cua.de", "localhost", "my-host.internal"):
            self.run_diag(host=ok)

    def test_port_boundaries(self):
        for bad in (0, 65536, -1, "x", "", "1e3", " ", None, 99999):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.run_diag(port=bad)
        for ok in (1, 65535, "443", "22"):
            seen = []
            self.run_diag(port=ok, connector=lambda addr, timeout=None, s=seen: (s.append(addr[1]), FakeSocket([]))[1])
            self.assertEqual(seen, [int(ok)])


class VerdictTests(unittest.TestCase):
    def mk(self, **statuses):
        reasons = statuses.pop("reasons", {})
        return [Check(k, k.title(), s, "x", reason=reasons.get(k, "")) for k, s in statuses.items()]

    def test_decision_table(self):
        table = [
            (dict(route=PASS, gateway=PASS, dns=PASS, tcp=PASS), "All checks passed."),
            (dict(route=FAIL, gateway=SKIP, dns=PASS, tcp=SKIP), "No default route"),
            (dict(route=PASS, gateway=FAIL, dns=PASS, tcp=SKIP), "gateway is unreachable"),
            (dict(route=PASS, gateway=PASS, dns=FAIL, tcp=SKIP, reasons={"dns": "not-found"}), "does not exist"),
            (dict(route=PASS, gateway=PASS, dns=FAIL, tcp=SKIP, reasons={"dns": "timeout"}), "not answering"),
            (dict(route=PASS, gateway=PASS, dns=FAIL, tcp=SKIP, reasons={"dns": "temporary"}), "temporarily"),
            (dict(route=PASS, gateway=PASS, dns=FAIL, tcp=SKIP), "DNS resolution failed"),
            (dict(route=PASS, gateway=PASS, dns=PASS, tcp=FAIL, reasons={"tcp": "refused"}), "refuses the connection"),
            (dict(route=PASS, gateway=PASS, dns=PASS, tcp=FAIL, reasons={"tcp": "timeout"}), "timed out"),
            (dict(route=PASS, gateway=PASS, dns=PASS, tcp=FAIL, reasons={"tcp": "unreachable"}), "No route to the target"),
            (dict(route=PASS, gateway=PASS, dns=PASS, tcp=FAIL), "TCP connection failed"),
            (dict(route=PASS, gateway=WARN, dns=PASS, tcp=PASS), "reachable"),
            (dict(route=PASS, gateway=FAIL, dns=PASS, tcp=PASS), "does not block this target"),
            (dict(route=UNAVAILABLE, gateway=SKIP, dns=PASS, tcp=UNAVAILABLE), "No definite fault"),
            (dict(route=PASS, gateway=UNAVAILABLE, dns=PASS, tcp=SKIP), "Not conclusive: Gateway"),
        ]
        for statuses, expected in table:
            self.assertIn(expected, d.verdict(self.mk(**statuses)), statuses)

    def test_incomplete_and_empty_results_never_raise(self):
        self.assertEqual(d.verdict([]), "No diagnostics were performed.")
        for keys in (["route"], ["gateway", "dns"], ["tcp"], ["route", "tcp"], ["dns"]):
            checks = [Check(k, k, PASS, "x") for k in keys]
            text = d.verdict(checks)
            self.assertIsInstance(text, str)
        self.assertIn("Missing checks: gateway, dns, tcp", d.verdict([Check("route", "r", PASS, "x")]))
        self.assertNotIn("All checks passed", d.verdict([Check("route", "r", PASS, "x"), Check("gateway", "g", PASS, "x")]))

    def test_every_status_combination_yields_a_sentence(self):
        import itertools
        for combo in itertools.product((PASS, FAIL, WARN, SKIP, UNAVAILABLE), repeat=4):
            text = d.verdict(self.mk(route=combo[0], gateway=combo[1], dns=combo[2], tcp=combo[3]))
            self.assertTrue(text.endswith("."), (combo, text))
            if all(s == PASS for s in combo):
                self.assertEqual(text, "All checks passed.")
            elif FAIL not in combo and combo[3] != PASS:
                self.assertNotIn("All checks passed", text)


class FlowAndEnvironmentTests(DiagCase):
    def flow(self, *answers, checks=None):
        route_path, resolv_path = self.files()
        patches = [mock.patch.object(d, "PROC_ROUTE", route_path), mock.patch.object(d, "RESOLV_CONF", resolv_path),
                   mock.patch.object(type(platform_manager.get_platform()), "network_info", lambda self: INFO),
                   mock.patch.object(d.socket, "getaddrinfo", lambda h, p, *a: infos("93.184.216.34")),
                   mock.patch.object(d.socket, "create_connection", lambda addr, timeout=None: FakeSocket([])),
                   mock.patch("core.executor.run", FakeRunner(default=ExecResult(0, "ok")))]
        if checks is not None:
            patches.append(mock.patch.object(d, "run_diagnostics", lambda *a, **k: checks))
        with self.fake_path(ping="exit 0"):
            for p in patches:
                p.start()
                self.addCleanup(p.stop)
            with self.scripted_input(*answers, "0"):
                network.diagnostics_flow()

    def test_flow_output_and_report(self):
        self.flow("", "", "")
        out = self.output()
        for text in ("[PASS] Default route", "[PASS] Gateway reachable", "[PASS] Resolve example.com", "[PASS] TCP example.com:443", "All checks passed."):
            self.assertIn(text, out)
        (name,) = report_files(paths.reports_dir())
        data = json.loads(read_file(paths.reports_dir() / name))
        self.assertEqual((data["module"], data["command"]), ("Network_Diagnostics", "connectivity diagnostics (example.com:443)"))
        self.assertIn("All checks passed.", data["output"])

    def test_flow_rejects_bad_host_and_port_before_running(self):
        for answers in (("-oX", "", ""), ("example.com", "99999", ""), ("a;b", "443", "")):
            with mock.patch.object(d, "run_diagnostics", side_effect=AssertionError("must not run")), self.scripted_input(*answers):
                with self.assertRaises(ValueError):
                    network.diagnostics_flow()

    def test_flow_escapes_untrusted_text_in_screen_and_report(self):
        evil = [Check("route", "Default route", PASS, "[/bold][red]x\x1b[2J \x1b]0;title\x07", advice="[blink]adv"),
                Check("tcp", "TCP h:1", FAIL, "boom", reason="error")]
        self.flow("", "", "", checks=evil)
        out = self.output()
        self.assertIn("[/bold][red]x", out)
        self.assertNotIn("\x1b", out)
        (name,) = report_files(paths.reports_dir())
        report = read_file(paths.reports_dir() / name)
        self.assertNotIn("\\u001b", report)
        self.assertNotIn("\\u0007", report)

    def test_menu_lists_diagnostics_on_linux_only(self):
        with self.scripted_input("0"):
            network.network_menu()
        self.assertIn("Connectivity Diagnostics", self.output())

    def test_runs_without_any_optional_tool_and_without_systemd(self):
        """No ping, no ip, no systemctl: the feature degrades to UNAVAILABLE/SKIP instead of failing."""
        with self.fake_path():
            c = self.run_diag(platform=FakePlatform(error="No active IPv4 connection detected."), which=lambda n: None)
        self.assertEqual(c["gateway"].status, UNAVAILABLE)
        self.assertEqual(c["tcp"].status, PASS)
        self.assertNotIn("systemctl", " ".join(" ".join(x) for x in self.runner.calls))

    def test_works_as_the_current_unprivileged_or_root_user(self):
        c = self.run_diag()
        self.assertEqual(c["tcp"].status, PASS)  # nothing in the code path needs root; geteuid is never consulted
        import inspect
        self.assertNotIn("geteuid", inspect.getsource(d))


class TermuxSeparationTests(SwordTestCase):
    platform_name = "termux"

    def test_not_offered_on_termux(self):
        with self.scripted_input("0"):
            network.network_menu()
        self.assertNotIn("Connectivity Diagnostics", self.output())


if __name__ == "__main__":
    unittest.main()
