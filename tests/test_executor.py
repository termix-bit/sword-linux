import os
import signal
import sys
import threading
import time
import unittest

from core import executor
from tests.helpers import SwordTestCase, make_fake_bin


class ExecutorTests(SwordTestCase):
    def test_runs_and_merges_stderr_in_order(self):
        r = executor.run(["sh", "-c", "echo out; echo err 1>&2; exit 3"])
        self.assertEqual(r.returncode, 3)
        self.assertEqual(r.output, "out\nerr\n")
        self.assertFalse(r.ok)

    def test_missing_executable_is_a_result_not_an_exception(self):
        r = executor.run(["definitely-not-installed-xyz"])
        self.assertEqual((r.returncode, r.error), (-1, "not-found"))
        self.assertIn("Command not found", r.output)

    def test_permission_denied(self):
        path = os.path.join(self.tmp, "noexec")
        with open(path, "w") as handle:
            handle.write("#!/bin/sh\n")
        r = executor.run([path])
        self.assertIn(r.error, ("not-found", "permission"))
        self.assertNotEqual(r.returncode, 0)

    def test_rejects_bad_argument_lists(self):
        for bad in ([], ["echo", 5], ["echo", "a\0b"], [""], "echo hi", None):
            with self.subTest(bad=bad):
                self.assertEqual(executor.run(bad).error, "invalid-args")

    def test_shell_metacharacters_stay_literal(self):
        marker = os.path.join(self.tmp, "pwned")
        payload = f"x; touch {marker} && echo $(id) | cat `id` > {marker}2"
        r = executor.run(["echo", payload])
        self.assertEqual(r.output.strip(), payload)
        self.assertFalse(os.path.exists(marker))
        self.assertFalse(os.path.exists(marker + "2"))

    def test_stdin_is_closed(self):
        t = time.time()
        r = executor.run(["cat"], timeout=10)
        self.assertEqual((r.returncode, r.output), (0, ""))
        self.assertLess(time.time() - t, 5)

    def test_timeout_returns_partial_output_and_kills_group(self):
        marker = os.path.join(self.tmp, "grandchild-ran")
        script = f"echo started; (sleep 3; echo late > {marker}) & sleep 30"
        t = time.time()
        r = executor.run(["sh", "-c", script], timeout=1)
        self.assertTrue(r.timed_out)
        self.assertEqual(r.returncode, -1)
        self.assertIn("started", r.output)
        self.assertTrue(r.output.rstrip().endswith("Command timed out."))
        self.assertLess(time.time() - t, 8)
        time.sleep(3.5)
        self.assertFalse(os.path.exists(marker), "grandchild survived the timeout")

    def test_output_is_capped(self):
        r = executor.run(["sh", "-c", "yes aaaaaaaaaaaaaaaa"], timeout=10, max_output=4096)
        self.assertTrue(r.truncated)
        self.assertLess(len(r.output), 4096 + 200)
        self.assertIn("truncated", r.output)

    def test_binary_output_is_decoded_safely(self):
        r = executor.run(["sh", "-c", "printf '\\377\\376\\000abc'"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("abc", r.output)

    def test_env_overrides_and_removal(self):
        r = executor.run(["sh", "-c", 'echo "$FOO|${LANGUAGE-unset}"'], env={"FOO": "bar", "LANGUAGE": None})
        self.assertEqual(r.output.strip(), "bar|unset")

    def test_missing_cwd(self):
        self.assertEqual(executor.run(["pwd"], cwd="/nonexistent-dir-xyz").error, "os-error")

    def test_bad_timeouts_fall_back_to_default(self):
        for bad in (0, -5, float("nan"), "x", None):
            self.assertEqual(executor._clamp_timeout(bad), executor.DEFAULT_TIMEOUT)
        self.assertEqual(executor._clamp_timeout(10**9), executor.MAX_TIMEOUT)

    def test_legacy_run_command_interface(self):
        self.assertEqual(executor.run_command(["echo", "x"]), (0, "x\n"))
        code, out = executor.run_command(["nope-xyz"])
        self.assertEqual(code, -1)
        self.assertIn("not found", out.lower())

    def test_ctrl_c_interrupts_and_cleans_up(self):
        timer = threading.Timer(0.4, lambda: os.kill(os.getpid(), signal.SIGINT))
        timer.start()
        t = time.time()
        r = executor.run(["sleep", "20"], timeout=30)
        timer.cancel()
        self.assertTrue(r.interrupted)
        self.assertEqual(r.returncode, -2)
        self.assertLess(time.time() - t, 8)

    def test_new_session_false_keeps_terminal_session(self):
        r = executor.run(["sh", "-c", "ps -o sid= -p $$ >/dev/null 2>&1; echo ok"], new_session=False)
        self.assertEqual(r.output.strip(), "ok")

    def test_fake_path_is_hermetic_host_tools_cannot_leak(self):
        host_tool = os.path.realpath(executor.find_executable("ls") or "")
        self.assertTrue(host_tool, "sanity: the host has ls")
        with self.fake_path(**{"xdg-open": "echo fake"}) as directory:
            self.assertEqual(executor.find_executable("xdg-open"), os.path.join(directory, "xdg-open"))
            for host_only in ("ls", "traceroute", "nmap", "python3", "git", "curl"):
                found = executor.find_executable(host_only)
                self.assertTrue(found is None or os.path.dirname(found) == directory, (host_only, found))
            self.assertEqual(os.environ["PATH"], directory)
        self.assertNotEqual(os.environ.get("PATH"), directory)

    def test_launch_does_not_wait_for_lingering_children(self):
        t = time.time()
        r = executor.launch(["sh", "-c", "(sleep 3; echo done) & echo started"], timeout=10)
        self.assertEqual(r.returncode, 0)
        self.assertIn("started", r.output)
        self.assertLess(time.time() - t, 2)

    def test_launch_timeout_and_missing(self):
        r = executor.launch(["sleep", "20"], timeout=1)
        self.assertTrue(r.timed_out)
        self.assertEqual(executor.launch(["nope-xyz"]).error, "not-found")

    def test_find_executable_includes_interpreter_dir(self):
        venv_bin = os.path.join(self.tmp, "venv", "bin")
        make_fake_bin(venv_bin, "venv-only-tool", "echo hi")
        fake_python = os.path.join(venv_bin, "python")
        with open(fake_python, "w"):
            pass
        from unittest import mock

        with mock.patch.object(sys, "executable", fake_python):
            self.assertEqual(executor.find_executable("venv-only-tool"), os.path.join(venv_bin, "venv-only-tool"))
        self.assertIsNone(executor.find_executable("venv-only-tool"))


if __name__ == "__main__":
    unittest.main()
