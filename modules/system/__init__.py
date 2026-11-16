"""System Inspection (Linux only): listening sockets, processes, services, quick hardening check. Read-only, no root needed."""
import ipaddress
import os

from rich.table import Table
from rich.text import Text

from core import tools, ui
from core.logger import save_report
from core.platform_manager import get_platform
from core.runner import run_and_report
from core.ui import clear, draw_menu, module_loading, print_error, print_info, print_warning
from modules.system import hostinfo

SEVERITY_STYLE = {"high": "error", "medium": "warning", "low": "info", "info": "note"}


def _loopback(address):
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def _cell(value):
    return Text(ui.sanitize(str(value)))


def show_sockets():
    sockets, unreadable = hostinfo.list_sockets()
    table = Table(title="Listening sockets")
    for column in ("Proto", "Address", "Port", "Process", "Exposure"):
        table.add_column(column)
    lines = []
    for s in sockets:
        owner = f"{s.process} ({s.pid})" if s.pid else "unknown (needs root)"
        exposure = "all interfaces" if s.exposed else "local only" if _loopback(s.local) else "specific address"
        table.add_row(*(_cell(v) for v in (s.proto, s.local, s.port, owner, exposure)))
        lines.append(f"{s.proto:<5} {s.local:<20} {s.port:<6} {owner:<30} {exposure}")
    ui.console.print(table)
    notes = []
    if unreadable:
        notes.append(f"{unreadable} process(es) belong to other users and cannot be inspected without root; their sockets show 'unknown'.")
    exposed = [s for s in sockets if s.exposed]
    notes.append(f"{len(exposed)} socket(s) listen on all interfaces.")
    for note in notes:
        (print_warning if "cannot be inspected" in note else print_info)(note)
    print_info(f"Report saved: {save_report('System_Sockets', 'read /proc/net/*', chr(10).join(lines + notes), data={'sockets': [vars(s) for s in sockets]})}")


def show_processes():
    procs = hostinfo.list_processes()
    table = Table(title="Top processes by memory")
    for column in ("PID", "User", "Name", "RSS (MB)", "Command"):
        table.add_column(column)
    lines = []
    for p in procs:
        table.add_row(*(_cell(v) for v in (p.pid, p.user, p.name, f"{p.rss_kb / 1024:.1f}", p.cmdline)))
        lines.append(f"{p.pid:<7} {p.user:<12} {p.name:<18} {p.rss_kb / 1024:8.1f}  {p.cmdline}")
    ui.console.print(table)
    print_info(f"Report saved: {save_report('System_Processes', 'read /proc/<pid>', chr(10).join(lines))}")


def show_services():
    if not tools.is_available("systemctl") or not os.path.isdir("/run/systemd/system"):
        print_error("systemd is not running here (no systemctl, or this is a container/non-systemd system).")
        return
    run_and_report("System", ["systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--plain", "--no-legend"],
                   pause=False, report_name="System_Services_Running")
    run_and_report("System", ["systemctl", "--failed", "--no-pager", "--plain", "--no-legend"], pause=False, report_name="System_Services_Failed")


def show_hardening():
    findings = hostinfo.hardening_findings()
    lines = []
    for f in findings:
        ui.say(f"[{f.severity.upper()}] {f.title}", style=SEVERITY_STYLE[f.severity])
        ui.say(f"    {f.detail}")
        if f.advice:
            ui.say(f"    Advice: {f.advice}", style="note")
        lines.append(f"[{f.severity.upper()}] {f.title} - {f.detail} {f.advice}".strip())
    print_info(f"Report saved: {save_report('System_Hardening', 'read /proc/sys, /etc/passwd, /etc/ssh/sshd_config', chr(10).join(lines), data={'findings': [vars(f) for f in findings]})}")


def system_menu():
    module_loading("System Inspection")
    ui.say("Read-only inspection of this host; no root required (some details need it and are marked).", style="note")
    while True:
        clear()
        options = {"1": "Listening Sockets & Owning Processes", "2": "Top Processes (memory)", "3": "systemd Services" + ui.tool_tag("systemctl"),
                   "4": "Quick Hardening Check", "0": "Back to Main Menu"}
        draw_menu("SYSTEM INSPECTION", options, {k: "»" for k in options} | {"0": "◀"})
        choice = input("➤ Choose: ")
        if choice == "1":
            show_sockets()
        elif choice == "2":
            show_processes()
        elif choice == "3":
            show_services()
        elif choice == "4":
            show_hardening()
        elif choice == "0":
            break
        else:
            input("Wrong choice. Press Enter...")
            continue
        ui.pause()
