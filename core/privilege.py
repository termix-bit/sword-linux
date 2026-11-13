"""Per-command privilege elevation (Linux) - Sword itself never runs as root.

Flow: explain why root is needed and show the exact command, ask for confirmation, let
``sudo`` authenticate the user directly (Sword never sees the password), then run only
that one command through ``sudo -n``.  Termux has no sudo; there the command simply runs
and fails if the device is not rooted (the original behaviour).
"""
from __future__ import annotations

import shlex
from typing import Optional, Sequence

from core import executor
from core.logger import redact


def sudo_path() -> Optional[str]:
    return executor.find_executable("sudo")


def display(argv: Sequence[str]) -> str:
    return redact(shlex.join(list(argv)))


def confirm_elevation(argv: Sequence[str], reason: str) -> bool:
    """Tell the user exactly what will be elevated and why; True if they agree."""
    from core import ui

    ui.print_warning("This operation needs elevated privileges (root).")
    if reason:
        ui.print_info(reason)
    ui.print_info(f"Only this command will be run through sudo: {display(argv)}")
    ui.print_info("Sword keeps running as your normal user; sudo (not Sword) asks for your password.")
    return ui.confirm("Continue?")


def run_privileged(
    argv: Sequence[str],
    timeout: float = executor.DEFAULT_TIMEOUT,
    max_output: int = executor.DEFAULT_MAX_OUTPUT,
    authenticate: bool = True,
    platform=None,
) -> executor.ExecResult:
    """Run *argv* as root for this one command. Returns an ExecResult (never raises)."""
    if platform is None:
        from core.platform_manager import get_platform

        platform = get_platform()
    if platform.name == "termux" or platform.is_root():
        return executor.run(argv, timeout=timeout, max_output=max_output)
    sudo = sudo_path()
    if not sudo:
        return executor.ExecResult(
            -1,
            f"sudo is not installed. Run this yourself as root:\n  {display(argv)}",
            error="no-sudo",
        )
    cached = executor.run([sudo, "-n", "true"], timeout=10, new_session=False)
    if not cached.ok and authenticate:
        if executor.run_interactive([sudo, "-v"]) != 0:
            return executor.ExecResult(-1, "sudo authentication failed or was cancelled.", error="auth")
    result = executor.run([sudo, "-n", "--", *argv], timeout=timeout, max_output=max_output, new_session=False)
    if not result.ok and "password is required" in result.output.lower():
        return executor.ExecResult(
            -1,
            "sudo needs a password but could not ask for one here. Run this yourself as root:\n  " + display(argv),
            error="auth",
        )
    return result
