"""Full-install strategies, fallbacks, privilege routing and verification tests."""
import hashlib
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from core import installer
from core.executor import ExecResult


class InstallerTests(unittest.TestCase):
    def test_repository_strategy_uses_central_privilege(self):
        with mock.patch("core.installer.verify", side_effect=[False, True]), \
             mock.patch("core.installer.privilege.confirm_elevation", return_value=True), \
             mock.patch("core.installer.privilege.run_privileged", return_value=ExecResult(0, "ok")) as run:
            result = installer.install("exiftool", "apt", strategy="repository")
        self.assertTrue(result["ok"])
        self.assertEqual(result["strategy"], "repository")
        self.assertEqual(run.call_args[0][0][:3], ["apt-get", "install", "-y"])

    def test_idempotent_when_already_verified(self):
        with mock.patch("core.installer.verify", return_value=True):
            result = installer.install("rustscan", "apt")
        self.assertTrue(result["ok"])
        self.assertEqual(result["strategy"], "already-installed")

    def test_unsupported_architecture_reports_failure_with_attempts(self):
        with mock.patch("core.installer.verify", return_value=False), \
             mock.patch("core.dependencies.machine_arch", return_value="riscv64"), \
             mock.patch("core.installer.install_repository", return_value={"ok": False, "message": "no package"}), \
             mock.patch("core.installer.install_release", return_value={"ok": False, "message": "no asset"}), \
             mock.patch("core.installer.install_cargo", return_value={"ok": False, "message": "no cargo"}), \
             mock.patch("core.installer.install_git", return_value={"ok": False, "message": "no repo"}):
            result = installer.install("rustscan", "apt")
        self.assertFalse(result["ok"])
        self.assertEqual(len(result["attempts"]), 4)

    def test_fallback_chain_uses_cargo_after_release_failure(self):
        with mock.patch("core.installer.verify", side_effect=[False, True]), \
             mock.patch("core.installer.install_repository", return_value={"ok": False, "message": "not packaged"}), \
             mock.patch("core.installer.install_release", return_value={"ok": False, "message": "checksum missing"}), \
             mock.patch("core.installer.install_cargo", return_value={"ok": True, "message": "built"}):
            result = installer.install("rustscan", "apt")
        self.assertTrue(result["ok"])
        self.assertEqual(result["strategy"], "cargo")

    def test_venv_install_uses_virtualenv_pip_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bin" / "python"
            path.parent.mkdir()
            path.touch()
            responses = [ExecResult(-1, "not installed"), ExecResult(0, "installed")]
            with mock.patch("core.installer.verify", side_effect=[False, True]), \
                 mock.patch("core.installer.executor.run", side_effect=responses) as run:
                result = installer.install("maigret", "apt", tmp, fetch=True)
            self.assertTrue(result["ok"])
            self.assertEqual(run.call_args_list[1][0][0][1:4], ["-m", "pip", "install"])

    def test_git_install_uses_pinned_tag(self):
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.dict(os.environ, {"HOME": tmp}), \
             mock.patch("core.installer.verify", side_effect=[False, True]), \
             mock.patch("core.installer.executor.find_executable", return_value="/usr/bin/git"), \
             mock.patch("core.installer.executor.run", side_effect=self._create_sqlmap) as run:
            result = installer.install("sqlmap", "apt", fetch=True, strategy="git")
        self.assertTrue(result["ok"])
        self.assertIn("--branch", run.call_args[0][0])
        self.assertIn("1.10.12", run.call_args[0][0])

    @staticmethod
    def _create_sqlmap(*args, **kwargs):
        path = Path(os.path.expanduser("~/sqlmap/sqlmap.py"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        return ExecResult(0, "")

    def test_release_checksum_is_verified(self):
        payload = b"PK\x03\x04fake-zip"
        digest = hashlib.sha256(payload).hexdigest()
        assets = {
            "x86_64-linux-rustscan.tar.gz.zip": "https://example.invalid/asset",
            "checksums.txt": "https://example.invalid/checksums",
        }
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch("core.installer._get_json", return_value={"assets": [
                 {"name": name, "browser_download_url": url} for name, url in assets.items()]}), \
             mock.patch("core.installer._download", side_effect=lambda url, path: path.write_bytes(
                 payload if url.endswith("asset") else f"{digest}  x86_64-linux-rustscan.tar.gz.zip\n".encode())), \
             mock.patch("core.installer._safe_zip",
                        side_effect=lambda *a: (Path(tmp, "rustscan").touch(), Path(tmp, "rustscan"))[1]), \
             mock.patch("core.installer._finalize", return_value={"ok": True, "message": "stub"}):
            result = installer.install_release("rustscan", tmp, "x86_64")
        self.assertTrue(result["ok"])
        self.assertTrue(result["checksum_verified"])

    def test_release_rejects_bad_checksum(self):
        assets = {"x86_64-linux-rustscan.tar.gz.zip": "https://example.invalid/asset",
                  "checksums.txt": "https://example.invalid/checksums"}
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch("core.installer._get_json", return_value={"assets": [
                 {"name": n, "browser_download_url": u} for n, u in assets.items()]}), \
             mock.patch("core.installer._download", side_effect=lambda url, path: path.write_bytes(
                 b"bad" if url.endswith("asset") else b"0" * 64 + "  x86_64-linux-rustscan.tar.gz.zip\n".encode())):
            result = installer.install_release("rustscan", tmp, "x86_64")
        self.assertFalse(result["ok"])
        self.assertIn("SHA-256", result["message"])

    def test_go_and_cargo_fallbacks(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp, "go_bin", "ffuf"); binary.parent.mkdir(); binary.touch()
            venv = Path(tmp, "venv"); (venv / "bin").mkdir(parents=True)
            with mock.patch("core.installer.executor.find_executable", return_value="/usr/bin/go"), \
                 mock.patch("core.installer.executor.run", return_value=ExecResult(0, "")), \
                 mock.patch("core.installer.os.path.expanduser", return_value=str(binary)):
                result = installer.install_go("ffuf", str(venv))
            self.assertTrue(result["ok"])
            self.assertTrue((venv / "bin" / "ffuf").is_file())

    def test_repair_report_categories(self):
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(installer, "REPORT_FILE", Path(tmp, "report.json")), \
             mock.patch("core.dependencies.install_plan", return_value=[
                 {"key": "nmap", "method": "repository", "packages": ["nmap"]},
                 {"key": "ffuf", "method": "official-release", "packages": ["ffuf"]}]), \
             mock.patch("core.installer.install", side_effect=[
                 {"ok": True, "message": "ok"}, {"ok": False, "message": "failed", "manual": "go install"}]), \
             redirect_stdout(io.StringIO()):
            report = installer.repair("apt", tmp)
        self.assertEqual(report["installed"], ["nmap"])
        self.assertEqual(report["failed"], ["ffuf"])
        self.assertIn("go install", report["manual"]["ffuf"])


class PrivilegeCliTests(unittest.TestCase):
    def test_run_forwards_exact_argv_and_honours_cancellation(self):
        from core import privilege

        with mock.patch.object(privilege, "confirm_elevation", return_value=True), \
             mock.patch.object(privilege, "run_privileged", return_value=ExecResult(0, "ok")) as run:
            with redirect_stdout(io.StringIO()):
                self.assertEqual(privilege._cli(["run", "--yes", "--", "apt-get", "install", "-y", "nmap"]), 0)
        self.assertEqual(run.call_args[0][0], ["apt-get", "install", "-y", "nmap"])
        with mock.patch.object(privilege, "confirm_elevation", return_value=False):
            self.assertEqual(privilege._cli(["run", "--", "echo", "x"]), 130)


if __name__ == "__main__":
    unittest.main()
