"""Shared test helpers: isolated directories, forced platform, captured console, fake binaries."""
import contextlib
import io
import os
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

from core import platform_manager, ui
from core.executor import ExecResult
from core.platform_manager import DistroInfo, PackageManager

UBUNTU = DistroInfo("ubuntu", ("debian",), "Ubuntu 24.04 LTS", "24.04", "debian")
APT = PackageManager("apt", "apt-get")


def make_platform(name="linux", **kwargs):
    if name == "termux":
        from platforms.termux import TermuxPlatform

        return TermuxPlatform()
    from platforms.linux import LinuxPlatform

    kwargs.setdefault("distro", UBUNTU)
    kwargs.setdefault("package_manager", APT)
    return LinuxPlatform(**kwargs)


def make_fake_bin(directory, name, body):
    """Create an executable shell script <directory>/<name>."""
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("#!/bin/sh\n" + body + "\n")
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class FakeRunner:
    """Stand-in for core.executor.run: maps argv (tuple) to an ExecResult and records calls."""

    def __init__(self, responses=None, default=None):
        self.responses = {tuple(k): v for k, v in (responses or {}).items()}
        self.default = default or ExecResult(-1, "Command not found", error="not-found")
        self.calls = []

    def __call__(self, argv, timeout=15, **kwargs):
        self.calls.append(tuple(argv))
        return self.responses.get(tuple(argv), self.default)

    def called(self, *prefix):
        return [c for c in self.calls if c[: len(prefix)] == prefix]


def read_file(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def write_file(path, text=""):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def ok(text=""):
    return ExecResult(0, text)


def fail(text="", code=1):
    return ExecResult(code, text)


class SwordTestCase(unittest.TestCase):
    """Isolated config/data/state dirs + HOME, forced platform, captured Rich console."""

    platform_name = "linux"

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sword-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(self.home)
        env = {
            "HOME": self.home,
            "SWORD_CONFIG_DIR": os.path.join(self.tmp, "config"),
            "SWORD_DATA_DIR": os.path.join(self.tmp, "data"),
            "SWORD_STATE_DIR": os.path.join(self.tmp, "state"),
            "SWORD_CACHE_DIR": os.path.join(self.tmp, "cache"),
        }
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            os.environ.pop(key, None)
        platform_manager.set_platform(make_platform(self.platform_name))
        self.addCleanup(platform_manager.reset_platform_cache)
        ui._notices_shown.clear()
        self._buffer = io.StringIO()
        previous = ui.console.file
        ui.console.file = self._buffer
        self.addCleanup(setattr, ui.console, "file", previous)
        previous_width = ui.console._width
        ui.console.width = 400  # no line wrapping in captured output
        self.addCleanup(setattr, ui.console, "_width", previous_width)

    def output(self):
        return self._buffer.getvalue()

    BASIC_UTILS = ("sleep", "cat", "env", "head", "tr", "yes", "touch", "true", "false", "id", "ps", "sh")

    @contextlib.contextmanager
    def fake_path(self, **scripts):
        """Hermetic PATH: ONLY the temp dir holding the given fake tools plus symlinks to a few basic utilities.

        The interpreter's directory is redirected too (the executor appends it to PATH), so a real xdg-open,
        traceroute, nmap, ... installed on the machine running the tests can never be found.
        """
        directory = os.path.join(self.tmp, "bin")
        os.makedirs(directory, exist_ok=True)
        for util in self.BASIC_UTILS:
            real = shutil.which(util)
            target = os.path.join(directory, util)
            if real and not os.path.lexists(target):
                os.symlink(real, target)
        for name, body in scripts.items():
            target = os.path.join(directory, name)
            if os.path.islink(target):
                os.unlink(target)
            make_fake_bin(directory, name, body)
        with mock.patch.dict(os.environ, {"PATH": directory}), mock.patch.object(sys, "executable", os.path.join(directory, "python")):
            yield directory

    def scripted_input(self, *answers):
        return mock.patch("builtins.input", side_effect=list(answers))


class RecordingExec:
    """Patch target for core.executor.run: records argv, returns canned results."""

    def __init__(self, default_output="OUTPUT\n", responses=None):
        self.calls = []
        self.default_output = default_output
        self.responses = responses or {}

    def __call__(self, argv, timeout=120, **kwargs):
        self.calls.append(list(argv))
        key = tuple(argv)
        if key in self.responses:
            return self.responses[key]
        return ExecResult(0, self.default_output)

    def commands(self):
        return [" ".join(c) for c in self.calls]


def report_files(directory):
    try:
        return sorted(f for f in os.listdir(directory) if f.endswith(".json"))
    except FileNotFoundError:
        return []
