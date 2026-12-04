"""Linux-only Bluetooth menu: read-only information and explicit, user-started scans."""
from __future__ import annotations

from typing import Callable, Optional

from core import dependencies, i18n, privilege, validators
from core import ui
from core.logger import save_report
from core.ui import clear, draw_menu, print_error, print_info, print_success, print_warning
from modules.wireless import bluetooth as bt

BOUNDARY_NOTICE = (
    "Bluetooth tools only inspect adapters and discover devices. They never pair, connect, spoof, jam or change "
    "adapter settings. Only observe devices you are allowed to observe."
)


def _styles():
    return {bt.PASS: "success", bt.FAIL: "error", bt.WARN: "warning",
            bt.SKIP: "note", bt.UNAVAILABLE: "note"}


def _dependency_notice(key):
    item = dependencies.status(key)
    if item["status"] == dependencies.READY:
        return
    print_warning(f"{item['key']}: {item['status']} - {item['reason']}")
    print_info(f"Install it with: {item['hint']}")


def _show_checks(checks, heading):
    styles = _styles()
    ui.say(heading, style="heading")
    lines = [i18n.t(heading)]
    for check in checks:
        text = f"[{check.status}] {check.name}: {check.detail}"
        ui.say(text, style=styles[check.status])
        lines.append(text)
        if check.advice:
            ui.say(f"    Advice: {check.advice}", style="note")
            lines.append(f"    Advice: {check.advice}")
    return lines


def adapter_view(runner=None, which=None):
    print_info("Reading Bluetooth adapter information...")
    _dependency_notice("bluetoothctl")
    adapters = bt.adapter_info(runner=runner, which=which)
    if not adapters:
        ui.say("No Bluetooth adapter is available (UNAVAILABLE).", style="note")
        ui.pause()
        return
    lines = []
    for index, adapter in enumerate(adapters, 1):
        ui.say(f"Adapter {index}:", style="heading")
        for line in adapter.lines():
            ui.say(line)
        lines += [f"Adapter {index}:", *adapter.lines(), ""]
    report = save_report("Bluetooth_Adapters", "bluetoothctl list/show", chr(10).join(lines),
                         data={"adapters": [vars(a) for a in adapters]})
    print_success(f"Report saved: {report}")
    ui.pause()


def scan_view(runner=None, which=None):
    _dependency_notice("bluetoothctl")
    block = bt.blocker_state(runner, which=which)
    if block.kind == bt.HARD:
        print_error(f"Bluetooth is hard-blocked; no scan was started. {block.details}")
        ui.pause()
        return
    if block.kind == bt.SOFT:
        print_warning(f"Bluetooth is soft-blocked: {block.details}")
        if ui.confirm("Unblock Bluetooth now (requires root confirmation) and retry the scan?"):
            if unblock_view(runner, which):
                block = bt.blocker_state(runner, which=which)
        if block.blocked:
            ui.pause()
            return
    if not ui.confirm("Start a Bluetooth scan now? It is read-only and lasts a few seconds."):
        return
    raw = ui.ask(f"Scan timeout in seconds [{int(bt.SCAN_TIMEOUT)}]: ").strip()
    try:
        timeout = validators.validate_int_range(raw or str(int(bt.SCAN_TIMEOUT)), 5, bt.MAX_SCAN_TIMEOUT)
    except ValueError as exc:
        print_error(f"Invalid input: {exc}")
        ui.pause("Press Enter...")
        return
    print_info(f"Scanning for up to {timeout} seconds... press Ctrl+C to stop early.")
    result = bt.scan(timeout=timeout, runner=runner, which=which)
    for warning in result.warnings:
        print_warning(warning)
    if result.timed_out:
        print_info("Scan finished after its timeout.")
    if result.interrupted:
        print_info("Scan stopped by user.")
    if not result.devices:
        ui.say("No nearby Bluetooth devices were found.", style="note")
        ui.pause()
        return
    lines = []
    for device in result.devices:
        for line in device.lines():
            ui.say(line)
        lines += device.lines() + [""]
    report = save_report("Bluetooth_Scan", f"bluetoothctl scan on ({timeout}s)", chr(10).join(lines),
                         data={"devices": [vars(d) for d in result.devices]})
    print_success(f"Report saved: {report}")
    ui.pause()


def paired_view(runner=None, which=None):
    print_info("Reading paired Bluetooth devices...")
    _dependency_notice("bluetoothctl")
    devices = bt.paired_devices(runner=runner, which=which)
    if not devices:
        ui.say("No paired Bluetooth devices were found.", style="note")
        ui.pause()
        return
    lines = []
    for device in devices:
        for line in device.lines():
            ui.say(line)
        lines += device.lines() + [""]
    report = save_report("Bluetooth_Paired", "bluetoothctl devices Paired", chr(10).join(lines),
                         data={"devices": [vars(d) for d in devices]})
    print_success(f"Report saved: {report}")
    ui.pause()


def unblock_view(runner=None, which=None, sysfs_root: str = "/sys") -> bool:
    """Explicit, user-confirmed soft-block removal. Hard blocks are never bypassed."""
    _dependency_notice("rfkill")
    block = bt.blocker_state(runner, which=which)
    if block.kind == bt.HARD:
        print_error(f"Bluetooth is hard-blocked: {block.details}")
        print_info("Sword never bypasses a hard block. Use the hardware switch or UEFI setting.")
        ui.pause()
        return False
    if block.kind != bt.SOFT:
        print_info(f"Bluetooth is not soft-blocked ({block.kind.lower()}). Nothing to unblock.")
        ui.pause()
        return False
    argv = ["rfkill", "unblock", "bluetooth"]
    reason = "Only this command changes radio state: it removes a software rfkill block."
    if not privilege.confirm_elevation(argv, reason):
        print_info("Cancelled; no radio state was changed.")
        ui.pause()
        return False
    result = privilege.run_privileged(argv, timeout=bt.DEFAULT_TIMEOUT)
    if not result.ok:
        print_error(f"Could not unblock Bluetooth: {result.output.strip() or result.error or 'unknown error'}")
        ui.pause()
        return False
    print_success("Bluetooth was unblocked. Rechecking readiness...")
    block_after = bt.blocker_state(runner, which=which)
    ui.say(f"rfkill: {block_after.kind} - {block_after.details}", style="note")
    _show_checks(bt.diagnostics(runner=runner, which=which, sysfs_root=sysfs_root), "Bluetooth Readiness After Unblock")
    ui.pause()
    return not block_after.blocked


def service_view(runner=None, which=None, sysfs_root: str = "/sys"):
    state = bt.service_status(runner=runner, which=which)
    ui.say(f"Service manager: {state['manager']} | status: {state['status']} | enabled at boot: {state['enabled']}",
           style="note")
    ui.say(state["detail"], style="note")
    if not bt.adapters(sysfs_root):
        ui.say("No Bluetooth adapter is present; service actions are not available (UNAVAILABLE).", style="note")
        ui.pause()
        return
    options = {"1": "Start Bluetooth Service", "2": "Enable Bluetooth at Boot", "0": "Back"}
    draw_menu("BLUETOOTH SERVICE", options, {k: "»" for k in options} | {"0": "◀"})
    choice = ui.ask("➤ Choose: ").strip()
    if choice in ("1", "2"):
        action = "start" if choice == "1" else "enable"
        result = bt.service_action(action, runner=runner, which=which, sysfs_root=sysfs_root)
        (print_success if result["ok"] else print_warning)(result["message"])
    elif choice != "0":
        print_error("Invalid choice.")
    ui.pause()


def diagnostics_view(runner=None, which=None, sysfs_root: str = "/sys"):
    print_info("Running Bluetooth diagnostics (read-only)...")
    _dependency_notice("rfkill")
    checks = bt.diagnostics(runner=runner, which=which, sysfs_root=sysfs_root)
    lines = _show_checks(checks, "Bluetooth Diagnostics")
    summary = bt.verdict(checks)
    ui.say("\n" + summary, style="heading")
    report = save_report("Bluetooth_Diagnostics", "bluetooth diagnostics", chr(10).join(lines + ["", summary]),
                         data={"checks": [vars(c) for c in checks]})
    print_success(f"Report saved: {report}")
    ui.pause()


def bluetooth_menu(runner: Optional[Callable] = None, which: Optional[Callable] = None):
    """Linux-only entry point; called from the Wireless menu."""
    ui.notice_once("bluetooth-boundary", i18n.t(BOUNDARY_NOTICE))
    while True:
        clear()
        options = {
            "1": "Adapter Information",
            "2": "Scan Nearby Devices (explicit)",
            "3": "Paired & Trusted Devices",
            "4": "Bluetooth Diagnostics",
            "5": "Unblock Bluetooth (soft block only)",
            "6": "Bluetooth Service (start / enable)",
            "0": "Back",
        }
        draw_menu("BLUETOOTH", options, {k: "»" for k in options} | {"0": "◀"})
        choice = ui.ask("➤ Choose: ").strip()
        if choice == "1":
            adapter_view(runner, which)
        elif choice == "2":
            scan_view(runner, which)
        elif choice == "3":
            paired_view(runner, which)
        elif choice == "4":
            diagnostics_view(runner, which)
        elif choice == "5":
            unblock_view(runner, which)
        elif choice == "6":
            service_view(runner, which)
        elif choice == "0":
            return
        else:
            print_error("Invalid choice.")
            ui.pause("Press Enter...")
