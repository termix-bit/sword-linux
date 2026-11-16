"""The single, audited place where Sword starts external programs.

Guarantees for every call:
  * argument *lists* only, ``shell=False`` - never a shell string
  * stdin is closed, so a tool can never hang waiting for input
  * an explicit timeout; the whole process group is cleaned up on timeout / Ctrl+C
  * captured output is size-limited and decoded safely (undecodable bytes replaced)
  * missing executables, permission problems and bad arguments become results,
    not exceptions

Nothing else in Sword imports ``subprocess``; ``tests/test_security.py`` enforces that.
``run_command`` keeps the original ``(returncode, output)`` interface.
"""
from __future__ import annotations

import contextlib
import os
import selectors
import shutil
import signal
import subprocess  # nosec B404 - this module is the one audited subprocess choke point
import sys
import tempfile
import time
from dataclasses import dataclass
from typing import Mapping, Optional, Sequence

DEFAULT_TIMEOUT = 120.0
MAX_TIMEOUT = 24 * 3600.0
DEFAULT_MAX_OUTPUT = 1024 * 1024  # bytes of output kept per command
TERMINATE_GRACE = 2.0  # seconds between SIGTERM and SIGKILL

# Environment for tools whose output Sword parses: English text, UTF-8 (SSIDs!), no LANGUAGE override.
PARSE_ENV: Mapping[str, Optional[str]] = {"LC_ALL": "C.UTF-8", "LANG": "C.UTF-8", "LANGUAGE": None}


@dataclass(frozen=True)
class ExecResult:
    returncode: int
    output: str
    timed_out: bool = False
    truncated: bool = False
    interrupted: bool = False
    error: str = ""  # "", "invalid-args", "not-found", "permission", "os-error"
    duration: float = 0.0

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.error and not self.timed_out and not self.interrupted


def _search_path() -> str:
    """PATH plus the directory of the running interpreter (so tools pip-installed into the venv are found)."""
    parts = os.environ.get("PATH", os.defpath).split(os.pathsep)
    venv_bin = os.path.dirname(os.path.abspath(sys.executable))
    if venv_bin and venv_bin not in parts:
        parts.append(venv_bin)
    return os.pathsep.join(parts)


def find_executable(name: str) -> Optional[str]:
    """Absolute path of *name* (searched on PATH + the interpreter's directory), or None."""
    if not isinstance(name, str) or not name or "\0" in name:
        return None
    if os.sep in name:
        return name if os.path.isfile(name) and os.access(name, os.X_OK) else None
    return shutil.which(name, path=_search_path())


def check_args(args: object) -> Optional[str]:
    """Return a problem description for a bad argv, or None when it is acceptable."""
    if not isinstance(args, (list, tuple)) or not args:
        return "Invalid command arguments."
    if not all(isinstance(arg, str) for arg in args):
        return "All command arguments must be strings."
    if any("\0" in arg for arg in args):
        return "Invalid null byte in arguments."
    if not args[0].strip():
        return "Invalid command arguments."
    return None


def _clamp_timeout(timeout: object) -> float:
    try:
        value = float(timeout)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return DEFAULT_TIMEOUT
    if value != value or value <= 0:  # NaN or non-positive
        return DEFAULT_TIMEOUT
    return min(value, MAX_TIMEOUT)


def _child_env(overrides: Optional[Mapping[str, Optional[str]]]) -> dict:
    env = dict(os.environ)
    env["PATH"] = _search_path()
    for key, value in (overrides or {}).items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = str(value)
    return env


def _group_kwargs(new_session: bool) -> tuple:
    """(Popen kwargs, whether the child leads its own process group)."""
    if new_session:
        return {"start_new_session": True}, True
    if sys.version_info >= (3, 11):
        return {"process_group": 0}, True
    return {}, False


def _signal(proc: "subprocess.Popen", sig: int, group: bool) -> None:
    try:
        if group:
            os.killpg(proc.pid, sig)
        else:
            proc.send_signal(sig)
    except ProcessLookupError:
        pass  # the process (group) already exited: exactly the state we wanted
    except PermissionError:
        with contextlib.suppress(OSError):
            proc.send_signal(sig)


def _terminate(proc: "subprocess.Popen", group: bool) -> None:
    """SIGTERM, a short grace period, then SIGKILL; always reaps the child."""
    if proc.poll() is None or group:
        _signal(proc, signal.SIGTERM, group)
    try:
        proc.wait(timeout=TERMINATE_GRACE)
    except subprocess.TimeoutExpired:
        _signal(proc, signal.SIGKILL, group)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=TERMINATE_GRACE)


def _drain(stream, buffer: bytearray, limit: int) -> bool:
    """Read whatever is immediately available without blocking; True if the limit was hit."""
    sel = selectors.DefaultSelector()
    try:
        sel.register(stream, selectors.EVENT_READ)
        while True:
            if not sel.select(timeout=0):
                return False
            try:
                data = os.read(stream.fileno(), 65536)
            except OSError:
                return False
            if not data:
                return False
            room = limit - len(buffer)
            if len(data) > room:
                buffer += data[: max(room, 0)]
                return True
            buffer += data
    finally:
        sel.close()


def run(
    args: Sequence[str],
    timeout: float = DEFAULT_TIMEOUT,
    *,
    max_output: int = DEFAULT_MAX_OUTPUT,
    env: Optional[Mapping[str, Optional[str]]] = None,
    cwd: Optional[str] = None,
    new_session: bool = True,
    kill_tree: bool = True,
) -> ExecResult:
    """Run *args* (argv list) and capture stdout+stderr (interleaved, in order).

    ``new_session=False`` keeps the child in Sword's terminal session (needed for sudo
    credential caching); ``kill_tree=False`` only signals the direct child on cleanup.
    """
    problem = check_args(args)
    if problem:
        return ExecResult(-1, problem, error="invalid-args")
    timeout = _clamp_timeout(timeout)
    max_output = max(1024, int(max_output))
    exe = find_executable(args[0])
    if exe is None:
        return ExecResult(-1, f"Command not found: {args[0]}", error="not-found")
    if cwd is not None and not os.path.isdir(cwd):
        return ExecResult(-1, f"Working directory not found: {cwd}", error="os-error")

    popen_extra, leads_group = _group_kwargs(new_session)
    start = time.monotonic()
    try:
        proc = subprocess.Popen(  # nosec B603 - argv list, shell=False, argv validated by check_args
            [exe, *args[1:]],
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=_child_env(env),
            cwd=cwd,
            bufsize=0,
            close_fds=True,
            **popen_extra,
        )
    except FileNotFoundError:
        return ExecResult(-1, f"Command not found: {args[0]}", error="not-found")
    except PermissionError:
        return ExecResult(-1, f"Permission denied: {args[0]}", error="permission")
    except OSError as exc:
        return ExecResult(-1, str(exc), error="os-error")

    group = leads_group and kill_tree
    buffer = bytearray()
    stream = proc.stdout
    assert stream is not None  # PIPE requested
    timed_out = truncated = interrupted = eof = False
    deadline = start + timeout
    sel = selectors.DefaultSelector()
    try:
        sel.register(stream, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            if sel.select(timeout=min(remaining, 0.2)):
                data = os.read(stream.fileno(), 65536)
                if not data:
                    eof = True
                    break
                room = max_output - len(buffer)
                if len(data) > room:
                    buffer += data[: max(room, 0)]
                    truncated = True
                    break
                buffer += data
            elif proc.poll() is not None:
                # Child is gone; collect what is left but do not wait for stragglers holding the pipe.
                truncated = _drain(stream, buffer, max_output)
                break
    except KeyboardInterrupt:
        interrupted = True
    finally:
        sel.close()

    if timed_out or truncated or interrupted:
        _terminate(proc, group)
        if not truncated and len(buffer) < max_output:
            truncated = _drain(stream, buffer, max_output)
    else:
        try:
            proc.wait(timeout=max(0.0, deadline - time.monotonic()) or 0.1)
        except subprocess.TimeoutExpired:
            timed_out = True
            _terminate(proc, group)
        else:
            if group and not eof:
                # Something else still holds our pipe open: do not leave it running.
                _signal(proc, signal.SIGTERM, True)
    with contextlib.suppress(OSError):
        stream.close()

    text = buffer.decode("utf-8", errors="replace")
    returncode = proc.returncode if proc.returncode is not None else -1
    if truncated:
        text += f"\n[output truncated after {max_output} bytes]"
        returncode = -1
    if timed_out:
        text = (text + "\n" if text and not text.endswith("\n") else text) + "Command timed out."
        returncode = -1
    if interrupted:
        text = (text + "\n" if text and not text.endswith("\n") else text) + "Interrupted by user."
        returncode = -2
    return ExecResult(
        returncode,
        text,
        timed_out=timed_out,
        truncated=truncated,
        interrupted=interrupted,
        duration=time.monotonic() - start,
    )


def run_command(args: Sequence[str], timeout: float = DEFAULT_TIMEOUT) -> tuple:
    """Original interface: returns ``(returncode, output)`` and never raises."""
    result = run(args, timeout=timeout)
    return result.returncode, result.output


def launch(args: Sequence[str], timeout: float = 15.0, env: Optional[Mapping[str, Optional[str]]] = None) -> ExecResult:
    """Run a *launcher* (browser opener, ...) and wait only for the launcher itself.

    Output goes to an anonymous temp file instead of a pipe, so a browser that keeps
    running after the launcher exits never gets SIGPIPE, and on timeout only the
    launcher - never the browser it started - is signalled.
    """
    problem = check_args(args)
    if problem:
        return ExecResult(-1, problem, error="invalid-args")
    exe = find_executable(args[0])
    if exe is None:
        return ExecResult(-1, f"Command not found: {args[0]}", error="not-found")
    start = time.monotonic()
    timed_out = False
    with tempfile.TemporaryFile() as sink:
        try:
            proc = subprocess.Popen(  # nosec B603 - argv list, shell=False, argv validated by check_args
                [exe, *args[1:]],
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=sink,
                stderr=sink,
                env=_child_env(env),
                close_fds=True,
                start_new_session=True,
            )
        except FileNotFoundError:
            return ExecResult(-1, f"Command not found: {args[0]}", error="not-found")
        except PermissionError:
            return ExecResult(-1, f"Permission denied: {args[0]}", error="permission")
        except OSError as exc:
            return ExecResult(-1, str(exc), error="os-error")
        try:
            returncode = proc.wait(timeout=_clamp_timeout(timeout))
        except subprocess.TimeoutExpired:
            timed_out = True
            _terminate(proc, group=False)
            returncode = -1
        except KeyboardInterrupt:
            _terminate(proc, group=False)
            return ExecResult(-2, "Interrupted by user.", interrupted=True, duration=time.monotonic() - start)
        sink.seek(0)
        text = sink.read(65536).decode("utf-8", errors="replace")
    if timed_out:
        text += "\nLauncher timed out."
    return ExecResult(returncode, text, timed_out=timed_out, duration=time.monotonic() - start)


def run_interactive(args: Sequence[str], timeout: float = 300.0) -> int:
    """Run with the terminal attached (used for ``sudo -v`` so the password goes to sudo itself).

    Returns the exit code, or -1 if the program could not run, 130 on Ctrl+C.
    """
    problem = check_args(args)
    if problem:
        return -1
    exe = find_executable(args[0])
    if exe is None:
        return -1
    try:
        completed = subprocess.run(  # nosec B603 - argv list, shell=False, argv validated by check_args
            [exe, *args[1:]], shell=False, check=False, timeout=_clamp_timeout(timeout), env=_child_env(None)
        )
    except subprocess.TimeoutExpired:
        return -1
    except KeyboardInterrupt:
        return 130
    except OSError:
        return -1
    return completed.returncode
