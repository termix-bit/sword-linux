import os
import unittest
from unittest import mock

import main
from core import paths, platform_manager, ui
from core.menu import show_main_menu
from core.executor import ExecResult
from modules import system
from modules.system import hostinfo
from tests.helpers import RecordingExec, SwordTestCase, make_platform, report_files, write_file

TCP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22222 1 0000000000000000 100 0 0 10 0
   2: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 33333 1 0000000000000000 100 0 0 10 0
   3: garbage
"""
TCP6 = """  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 44444 1 0 100 0 0 10 0
   1: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 55555 1 0 100 0 0 10 0
"""
UDP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout ref pointer drops
   0: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 66666 2 0 0
"""


def make_proc(root):
    os.makedirs(os.path.join(root, "net"))
    for name, text in (("tcp", TCP), ("tcp6", TCP6), ("udp", UDP)):
        write_file(os.path.join(root, "net", name), text)
    for pid, name, uid, rss, cmd, inode in ((100, "webapp", 1000, 20480, b"/usr/bin/webapp\0--port\0" + b"8080", 12345), (200, "sshd", 0, 5120, b"sshd: /usr/sbin/sshd", 22222)):
        d = os.path.join(root, str(pid))
        os.makedirs(os.path.join(d, "fd"))
        write_file(os.path.join(d, "comm"), name + "\n")
        write_file(os.path.join(d, "status"), f"Name:\t{name}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nVmRSS:\t{rss} kB\n")
        with open(os.path.join(d, "cmdline"), "wb") as handle:
            handle.write(cmd)
        os.symlink(f"socket:[{inode}]", os.path.join(d, "fd", "3"))
    os.makedirs(os.path.join(root, "self-not-a-pid"))
    os.makedirs(os.path.join(root, "300"))  # process with no readable files -> skipped, not a crash


class HostInfoTests(SwordTestCase):
    def setUp(self):
        super().setUp()
        self.proc = os.path.join(self.tmp, "proc")
        make_proc(self.proc)

    def test_listening_sockets_with_owners(self):
        sockets, unreadable = hostinfo.list_sockets(self.proc)
        got = {(s.proto, s.local, s.port): s for s in sockets}
        self.assertEqual(set(got), {("tcp", "127.0.0.1", 8080), ("tcp", "0.0.0.0", 22), ("tcp6", "::1", 631), ("tcp6", "::", 80), ("udp", "0.0.0.0", 68)})
        self.assertEqual((got[("tcp", "127.0.0.1", 8080)].pid, got[("tcp", "127.0.0.1", 8080)].process), (100, "webapp"))
        self.assertEqual(got[("tcp", "0.0.0.0", 22)].process, "sshd")
        self.assertIsNone(got[("tcp6", "::", 80)].pid)  # owner not visible
        self.assertTrue(got[("tcp", "0.0.0.0", 22)].exposed and got[("tcp6", "::", 80)].exposed)
        self.assertFalse(got[("tcp", "127.0.0.1", 8080)].exposed or got[("tcp6", "::1", 631)].exposed)
        self.assertEqual([s.port for s in sockets], sorted(s.port for s in sockets))

    def test_all_states_and_malformed_rows(self):
        sockets, _ = hostinfo.list_sockets(self.proc, listening_only=False)
        self.assertIn("ESTABLISHED", {s.state for s in sockets})
        self.assertEqual(len([s for s in sockets if s.proto == "tcp"]), 3)  # the 'garbage' row is skipped

    def test_udp_states(self):
        self.assertEqual(hostinfo._state("udp", "07", 0), "LISTEN")
        self.assertEqual(hostinfo._state("udp", "07", 53), "UNCONNECTED")
        self.assertEqual(hostinfo._state("udp6", "01", 53), "ESTABLISHED")
        self.assertEqual(hostinfo._state("tcp", "0A", 0), "LISTEN")
        self.assertEqual(hostinfo._state("tcp6", "99", 0), "99")

    def test_missing_tables_do_not_crash(self):
        os.remove(os.path.join(self.proc, "net", "tcp6"))
        sockets, _ = hostinfo.list_sockets(self.proc)
        self.assertNotIn("tcp6", {s.proto for s in sockets})

    def test_unreadable_processes_are_counted_deterministically(self):
        """Works for root and non-root: the permission error is injected instead of relying on file modes."""
        real_iterdir = type(__import__("pathlib").Path("/")).iterdir

        def deny_fd_of_200(path):
            if path.parent.name == "200" and path.name == "fd":
                raise PermissionError(13, "denied", str(path))
            return real_iterdir(path)

        with mock.patch("pathlib.Path.iterdir", deny_fd_of_200):
            sockets, unreadable = hostinfo.list_sockets(self.proc)
        self.assertEqual(unreadable, 1)
        owners = {s.port: s.pid for s in sockets}
        self.assertEqual((owners[8080], owners[22]), (100, None))  # pid 200 (sshd) is hidden, 100 still mapped

    def test_unreadable_processes_with_real_permissions(self):
        if os.geteuid() == 0:
            self.skipTest("root bypasses file permissions; the deterministic test above covers this path for root")
        os.chmod(os.path.join(self.proc, "200", "fd"), 0)
        self.addCleanup(os.chmod, os.path.join(self.proc, "200", "fd"), 0o755)
        self.assertEqual(hostinfo.list_sockets(self.proc)[1], 1)

    def test_processes(self):
        procs = hostinfo.list_processes(self.proc)
        self.assertEqual([p.name for p in procs], ["webapp", "sshd"])  # by memory, unreadable pid 300 skipped
        self.assertEqual((procs[0].pid, procs[0].rss_kb, procs[0].cmdline), (100, 20480, "/usr/bin/webapp --port 8080"))
        self.assertEqual(procs[1].user, "root")
        self.assertEqual(len(hostinfo.list_processes(self.proc, limit=1)), 1)

    def test_address_decoding(self):
        self.assertEqual(hostinfo._hex_addr("0100007F"), "127.0.0.1")
        self.assertEqual(hostinfo._hex_addr("00000000000000000000000001000000"), "::1")
        self.assertEqual(hostinfo._hex_addr("B80D01200000000000000000" "01000000"), "2001:db8::1")

    def test_real_proc_does_not_crash(self):
        if not os.path.isdir("/proc/net"):
            self.skipTest("no /proc")
        sockets, _ = hostinfo.list_sockets()
        self.assertIsInstance(sockets, list)
        self.assertTrue(any(p.pid == os.getpid() for p in hostinfo.list_processes(limit=100000)))


class HardeningTests(SwordTestCase):
    def setUp(self):
        super().setUp()
        self.proc, self.etc = os.path.join(self.tmp, "proc"), os.path.join(self.tmp, "etc")
        for rel, value in (("kernel/randomize_va_space", "2"), ("net/ipv4/ip_forward", "0"), ("kernel/kptr_restrict", "1"),
                           ("net/ipv4/conf/all/accept_redirects", "0"), ("net/ipv4/tcp_syncookies", "1")):
            path = os.path.join(self.proc, "sys", rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            write_file(path, value + "\n")
        os.makedirs(os.path.join(self.etc, "ssh"))
        write_file(os.path.join(self.etc, "passwd"), "root:x:0:0::/root:/bin/bash\nuser:x:1000:1000::/home/user:/bin/bash\n")
        write_file(os.path.join(self.etc, "ssh", "sshd_config"), "# PermitRootLogin yes\nPasswordAuthentication no\n")

    def codes(self):
        return {f.code: f for f in hostinfo.hardening_findings(self.proc, self.etc)}

    def test_clean_system(self):
        self.assertEqual(set(self.codes()), {"OK"})

    def test_findings(self):
        write_file(os.path.join(self.proc, "sys", "kernel/randomize_va_space"), "0\n")
        write_file(os.path.join(self.proc, "sys", "net/ipv4/ip_forward"), "1\n")
        write_file(os.path.join(self.etc, "passwd"), "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/:/bin/sh\n")
        write_file(os.path.join(self.etc, "ssh", "sshd_config"), "PermitRootLogin yes\nPasswordAuthentication yes\n")
        got = self.codes()
        self.assertEqual({k: v.severity for k, v in got.items()}, {"ASLR": "high", "IP_FORWARD": "low", "UID0": "high", "SSH_ROOT": "high", "SSH_PASSWORD": "low"})
        self.assertIn("toor", got["UID0"].detail)
        self.assertIn("randomize_va_space = 0", got["ASLR"].detail)

    def test_sshd_include_dropins_match_and_defaults(self):
        os.makedirs(os.path.join(self.etc, "ssh", "sshd_config.d"))
        write_file(os.path.join(self.etc, "ssh", "sshd_config"), "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nMatch User bob\n  PermitRootLogin yes\n")
        write_file(os.path.join(self.etc, "ssh", "sshd_config.d", "50-hardening.conf"), "PasswordAuthentication no\n")
        self.assertEqual(set(self.codes()), {"OK"})  # drop-in wins (first value), settings after Match are conditional
        write_file(os.path.join(self.etc, "ssh", "sshd_config"), "Include sshd_config.d/*.conf\nPermitRootLogin yes\n")
        write_file(os.path.join(self.etc, "ssh", "sshd_config.d", "50-hardening.conf"), "# nothing set here\n")
        got = self.codes()
        self.assertEqual(set(got), {"SSH_ROOT", "SSH_PASSWORD"})
        self.assertIn("OpenSSH default", got["SSH_PASSWORD"].detail)

    def test_effective_sshd_settings_limits(self):
        loop = os.path.join(self.etc, "ssh", "sshd_config")
        write_file(loop, "Include sshd_config\nPermitRootLogin no\n")
        self.assertEqual(hostinfo.effective_sshd_settings(__import__("pathlib").Path(loop), __import__("pathlib").Path(self.etc, "ssh"))["permitrootlogin"], "no")
        self.assertIsNone(hostinfo.effective_sshd_settings(__import__("pathlib").Path(self.etc, "ssh", "missing"), __import__("pathlib").Path(self.etc)))

    def test_no_sshd_file_means_no_ssh_findings(self):
        os.remove(os.path.join(self.etc, "ssh", "sshd_config"))
        self.assertEqual(set(self.codes()), {"OK"})

    def test_unreadable_items_are_reported_not_guessed(self):
        os.remove(os.path.join(self.proc, "sys", "kernel/kptr_restrict"))
        os.remove(os.path.join(self.etc, "passwd"))
        got = self.codes()
        self.assertEqual(got["KPTR"].severity, "info")
        self.assertIn("could not read", got["KPTR"].title)
        self.assertEqual(got["PASSWD"].severity, "info")
        self.assertNotIn("OK", got)

    def test_real_host_runs(self):
        self.assertTrue(hostinfo.hardening_findings())


class SystemMenuTests(SwordTestCase):
    @staticmethod
    def systemd_booted(value):
        """Fake only /run/systemd/system; every other isdir() (e.g. inside shutil.which) stays real."""
        real = os.path.isdir
        return mock.patch("modules.system.os.path.isdir", lambda p: value if p == "/run/systemd/system" else real(p))

    def menu(self, *answers):
        with self.scripted_input(*answers, "0"):
            system.system_menu()

    def test_sockets_report_and_markup_safety(self):
        evil = hostinfo.Socket("tcp", "0.0.0.0", 4444, "0.0.0.0", 0, "LISTEN", 1, 0, 9, "[/bold]evil\x1b[2J")
        with mock.patch.object(hostinfo, "list_sockets", return_value=([evil], 2)):
            self.menu("1", "")
        out = self.output()
        self.assertIn("[/bold]evil", out)
        self.assertNotIn("\x1b", out)
        self.assertIn("all interfaces", out)
        self.assertIn("2 process(es) belong to other users", out)
        self.assertEqual(report_files(paths.reports_dir())[0].startswith("System_Sockets"), True)

    def test_processes_and_hardening(self):
        self.menu("2", "", "4", "")
        out = self.output()
        self.assertIn("Top processes by memory", out)
        self.assertIn("Quick Hardening", out)
        self.assertEqual(len(report_files(paths.reports_dir())), 2)

    def test_services_use_argv_and_missing_systemctl(self):
        exec_ = RecordingExec()
        with self.fake_path(systemctl="echo"), mock.patch("core.executor.run", exec_), self.systemd_booted(True):
            self.menu("3", "")
        self.assertEqual([c[1:] for c in exec_.calls], [["list-units", "--type=service", "--state=running", "--no-pager", "--plain", "--no-legend"],
                                                        ["--failed", "--no-pager", "--plain", "--no-legend"]])
        os.remove(os.path.join(self.tmp, "bin", "systemctl"))
        with self.fake_path():
            self.menu("3", "")
        self.assertIn("systemd is not running here", self.output())

    def test_container_without_booted_systemd(self):
        exec_ = RecordingExec()
        with self.fake_path(systemctl="echo"), mock.patch("core.executor.run", exec_), self.systemd_booted(False):
            self.menu("3", "")
        self.assertEqual(exec_.calls, [])
        self.assertIn("systemd is not running here", self.output())

    def test_loopback_classification(self):
        for addr, expected in (("127.0.0.1", True), ("127.5.5.5", True), ("::1", True), ("192.168.1.2", False), ("0.0.0.0", False), ("bad", False)):
            self.assertEqual(system._loopback(addr), expected, addr)

    def test_main_menu_entry_only_on_linux(self):
        with self.scripted_input("0"):
            show_main_menu()
        self.assertIn("System Inspection", self.output())
        self.assertIn("10", self.output())
        self.assertIn("modules.system", main.LINUX_ONLY_MODULES["10"][0])

    def test_modules_import_and_dispatch(self):
        called = []
        with mock.patch.object(system, "system_menu", lambda: called.append(1)):
            main.run_module("10", main.LINUX_ONLY_MODULES)
        self.assertEqual(called, [1])


class SystemMenuTermuxTests(SwordTestCase):
    platform_name = "termux"

    def test_not_offered_on_termux(self):
        with self.scripted_input("0"):
            show_main_menu()
        self.assertNotIn("System Inspection", self.output())


if __name__ == "__main__":
    unittest.main()
