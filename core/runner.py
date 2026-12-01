"""Shared "run a command, show the result, save a report" flow used by every module."""
from __future__ import annotations

import shlex
from typing import Optional, Sequence

from core import executor, privilege, tools, ui
from core.logger import redact, save_report
from core.platform_manager import get_platform
from core.settings_manager import get_settings


def display_command(argv: Sequence[str]) -> str:
    return redact(shlex.join([str(a) for a in argv]))


def run_and_report(
    module_name: str,
    argv: Sequence[str],
    *,
    timeout: Optional[float] = None,
    privileged: bool = False,
    reason: str = "",
    pause: bool = True,
    report_name: Optional[str] = None,
    show_failure_code: bool = True,
    unprivileged_fallback: Optional[Sequence[str]] = None,
) -> Optional[executor.ExecResult]:
    """Run *argv*, print the output, record a report. Returns the result, or None if cancelled."""
    settings = get_settings()
    timeout = timeout or settings["command_timeout"]
    max_output = settings["max_output_kb"] * 1024
    platform = get_platform()
    command_text = display_command(argv)

    if privileged and not platform.is_root():
        if platform.name == "termux":  # original flow: no way to elevate, warn and let the user decide
            ui.print_warning(reason or "This operation requires root.")
            ui.say("If your device is not rooted, this will fail.\n")
            if ui.ask("Continue? (y/n): ").lower() != "y":
                ui.say("Cancelled.")
                ui.pause("Press Enter...")
                return None
        elif not privilege.confirm_elevation(argv, reason):
            if unprivileged_fallback and ui.confirm("Run without elevated privileges instead (reduced functionality)?"):
                argv, privileged = list(unprivileged_fallback), False
                command_text = display_command(argv)
            else:
                ui.say("Cancelled.")
                ui.pause("Press Enter...")
                return None

    ui.print_info(f"Running: {command_text}")
    ui.say()
    if privileged:
        result = privilege.run_privileged(argv, timeout=timeout, max_output=max_output)
    else:
        result = executor.run(argv, timeout=timeout, max_output=max_output)

    if result.error == "not-found":
        key = tools.key_for_binary(argv[0]) or argv[0]
        ui.print_error(f"'{argv[0]}' is not installed or not on PATH.")
        ui.print_info(f"Install it with: {platform.install_hint(key)}")
        if pause:
            ui.pause()
        return result

    ui.show_output(result.output)
    if result.timed_out:
        ui.print_error(f"Command timed out after {int(timeout)} seconds")
    elif result.interrupted:
        ui.print_warning("Interrupted - returning to the menu.")
    elif result.truncated:
        ui.print_warning("Output was truncated (adjust the limit in Settings > Advanced).")
    elif result.returncode != 0 and show_failure_code:
        ui.print_error(f"Command failed (exit code: {result.returncode})")
    filename = save_report(report_name or module_name, command_text, result.output)
    ui.print_success(f"Report saved: {filename}")
    if pause:
        ui.pause()
    return result
