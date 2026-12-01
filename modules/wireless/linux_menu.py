"""Wireless tools for desktop Linux.

Scope: observation, configuration auditing and *defensive* rogue-AP / evil-twin detection.
This module never deauthenticates clients, captures handshakes or credentials, runs captive
portals, creates access points, or changes interface modes or radio state.
"""
from __future__ import annotations

import time

from rich.table import Table
from rich.text import Text

from core import ui, validators
from core.logger import get_logger, save_report
from core.platform_manager import get_platform
from core.runner import run_and_report
from core.ui import clear, draw_menu, module_loading, print_error, print_info, print_success, print_warning
from modules.wireless import detect, history, kismet, render, trust, watch
from platforms.base import NetworkInfoUnavailable
from platforms.wifi import AccessPoint, WifiUnavailable, parse_security

BOUNDARY_NOTICE = (
    "Wireless tools here only observe and audit. They never deauthenticate clients, capture handshakes or "
    "credentials, host fake access points, or interfere with networks. Assess only networks you own or are authorised to test."
)


def cap_tag(cap) -> str:
    if not cap.available:
        return f" [warning](unavailable: {ui.safe(cap.reason)})[/warning]"
    return f" [note](note: {ui.safe(cap.reason)})[/note]" if cap.reason else ""


def _finish(message: str = "\nPress Enter to continue...") -> None:
    ui.pause(message)


def _fail(exc) -> None:
    print_error(str(exc))
    _finish()


def scan_networks(backend, interface=None):
    print_info("Scanning nearby Wi-Fi networks...")
    try:
        result = backend.scan(interface, rescan=True)
    except WifiUnavailable as exc:
        _fail(exc)
        return None
    for warning in result.warnings:
        print_warning(warning)
    if not result.aps:
        print_error("No networks found.")
        _finish()
        return result
    aps = render.by_signal(result.aps)
    ui.console.print(render.ap_table(aps, f"Found {len(aps)} networks"))
    text = f"Found {len(aps)} networks:\n\n{render.ap_text(aps)}\n"
    data = {"source": result.source, "interface": result.interface, "cached": result.stale,
            "access_points": [a.to_dict() for a in aps]}
    print_info(f"Report saved: {save_report('Wireless_Scan', f'{result.source} wifi scan', text, data=data)}")
    _finish()
    return result


def connection_info(backend):
    print_info("Fetching current Wi-Fi connection info...")
    try:
        connection = backend.current_connection()
    except WifiUnavailable as exc:
        _fail(exc)
        return
    output = "\n".join(render.connection_lines(connection))
    ui.say("\n" + output, style="info")
    data = connection.to_dict() if connection is not None else {}
    print_info(f"Report saved: {save_report('Wireless_Connection', 'nmcli/iw connection info', output, data=data)}")
    _finish()


def scan_local_network():
    print_info("Scanning connected local network...")
    try:
        info = get_platform().network_info()
    except NetworkInfoUnavailable as exc:
        print_error(str(exc) if str(exc).startswith(("Error", "Not connected")) else f"Error: {exc}")
        _finish("Press Enter...")
        return
    subnet = info.scan_target()
    if not subnet:
        print_error("Could not determine your subnet.")
        _finish("Press Enter...")
        return
    print_info(f"Your subnet is {subnet}. Scanning with nmap...")
    if validators.subnet_size(subnet) > 65536 and not ui.confirm(f"{subnet} is very large. Scan it anyway?"):
        return
    run_and_report("Wireless", ["nmap", "-sn", subnet])


def interfaces_view(backend):
    interfaces = backend.interfaces()
    caps = backend.capabilities()
    lines = []
    if interfaces:
        table = Table(title="Wireless interfaces")
        for column in ("Interface", "PHY", "Mode", "Driver", "MAC", "Bands", "Monitor", "AP mode", "Radio"):
            table.add_column(column)
        for i in interfaces:
            radio = "hard-blocked" if i.hard_blocked else ("soft-blocked" if i.soft_blocked else ("ok" if i.soft_blocked is False else "?"))
            monitor = {True: "yes", False: "no", None: "unknown"}[i.supports_monitor]
            ap_mode = {True: "yes", False: "no", None: "unknown"}[i.supports_ap]
            row = (i.name, i.phy or "?", i.mode or "?", i.driver or "?", i.mac or "?", ", ".join(i.bands) or "?", monitor, ap_mode, radio)
            table.add_row(*(Text(ui.sanitize(c)) for c in row))
            lines.append("  ".join(row))
        ui.console.print(table)
    else:
        print_error(caps.interfaces.reason or "No wireless interface found.")
        lines.append(caps.interfaces.reason or "No wireless interface found.")
    ui.say("")
    for tool, path in caps.tools.items():
        line = f"{tool}: {path or 'not installed'}"
        ui.say(line)
        lines.append(line)
    ui.say("")
    for note in (
        "'Monitor yes' only means the driver reports support; whether it works on your adapter must be verified on the hardware.",
        "Sword never switches an interface into monitor/AP mode or changes radio state.",
        "Scanning needs no root when NetworkManager (nmcli) is used; with iw only, cached results are shown.",
    ):
        ui.say(note, style="note")
        lines.append(note)
    print_info(f"Report saved: {save_report('Wireless_Interfaces', 'iw / nmcli / sysfs', chr(10).join(lines), data={'interfaces': [i.to_dict() for i in interfaces]})}")
    _finish()


def assessment_flow(backend):
    print_info("Scanning and analysing...")
    try:
        scan = backend.scan(None, rescan=True)
        connection = backend.current_connection(scan.interface or None)
    except WifiUnavailable as exc:
        _fail(exc)
        return
    networks, problems = trust.load()
    for problem in problems:
        print_warning(problem)
    trusted = trust.as_map(networks)
    previous = history.load()
    assessment = detect.analyze(scan.aps, connection, trusted, previous)
    ui.say("")
    render.print_assessment(assessment, connection, scan, len(trusted))
    text = render.assessment_text(assessment, connection, scan, len(trusted))
    data = {**assessment.to_dict(), "connection": connection.to_dict() if connection else None, "scan_source": scan.source}
    print_info(f"Report saved: {save_report('Wireless_Assessment', f'{scan.source} wifi scan + defensive analysis', text, data=data)}")
    try:
        history.record(connection, scan.aps, trusted)
    except OSError as exc:
        print_warning(f"Could not update the observation history: {exc}")
    _finish()


def _confirm_trust(ap) -> bool:
    ui.say("")
    ui.say(f"SSID:     {ap.ssid}")
    ui.say(f"BSSID:    {ap.bssid}")
    ui.say(f"Channel:  {ap.channel or '?'} ({ap.band or '?'})")
    ui.say(f"Security: {ap.security.label}")
    if ap.security.is_open:
        print_warning("This network is OPEN. Trusting it only lets Sword detect impostors; it does not make the network safe.")
    ui.say("Only approve an access point that you know belongs to the network you intend to protect.", style="note")
    return ui.confirm("Add this access point to your trusted list?")


def _ap_from_connection(backend, connection) -> AccessPoint:
    try:
        scan = backend.scan(None, rescan=False)
        for ap in scan.aps:
            if ap.bssid == connection.bssid:
                return ap
    except WifiUnavailable as exc:  # fall back to what the connection itself reports, but leave a trace
        get_logger().info("scan unavailable while looking up the connected AP: %s", exc)
    return AccessPoint(connection.ssid, connection.bssid, connection.channel, connection.frequency_mhz, connection.signal_dbm,
                       connection.security or parse_security("unknown"), True, connection.interface, source="connection")


def list_trusted():
    networks, problems = trust.load()
    for problem in problems:
        print_warning(problem)
    if not networks:
        ui.say("No trusted networks yet. Add the networks you own so Sword can detect impostors.")
        return
    table = Table(title="Trusted networks")
    for column in ("SSID", "BSSID", "Security", "Channel", "Added"):
        table.add_column(column)
    for network in networks:
        for index, a in enumerate(network.aps):
            table.add_row(*(Text(ui.sanitize(c)) for c in (network.ssid if index == 0 else "", a.bssid, a.security, str(a.channel or "?"), network.added if index == 0 else "")))
    ui.console.print(table)


def trusted_menu(backend):
    while True:
        clear()
        options = {
            "1": "List trusted networks",
            "2": "Trust the network I am connected to",
            "3": "Trust an access point from a scan",
            "4": "Remove a network / access point",
            "5": "Clear observation history",
            "0": "Back",
        }
        draw_menu("TRUSTED NETWORKS", options, {k: "»" for k in options} | {"0": "◀"})
        choice = ui.ask("➤ Choose: ").strip()
        try:
            if choice == "1":
                list_trusted()
                _finish()
            elif choice == "2":
                connection = backend.current_connection()
                if connection is None or not connection.connected or not connection.ssid:
                    print_error("You are not connected to a Wi-Fi network (or the SSID is hidden).")
                else:
                    ap = _ap_from_connection(backend, connection)
                    if _confirm_trust(ap):
                        net = trust.trust_ap(ap)
                        print_success(f"'{ui.safe(net.ssid)}' now has {len(net.aps)} approved access point(s).")
                _finish()
            elif choice == "3":
                scan = backend.scan(None, rescan=True)
                aps = [a for a in render.by_signal(scan.aps) if a.ssid]
                if not aps:
                    print_error("No named networks found.")
                else:
                    ui.console.print(render.ap_table(aps, "Choose an access point", numbered=True))
                    index = validators.validate_int_range(ui.ask("Number to trust (0 = cancel): "), 0, len(aps))
                    if index and _confirm_trust(aps[index - 1]):
                        net = trust.trust_ap(aps[index - 1])
                        print_success(f"'{ui.safe(net.ssid)}' now has {len(net.aps)} approved access point(s).")
                _finish()
            elif choice == "4":
                ssid = ui.ask("SSID to remove (exact): ")
                bssid = ui.ask("BSSID to remove (Enter = the whole network): ").strip() or None
                if trust.untrust(ssid, bssid):
                    print_success("Removed.")
                else:
                    print_error("Nothing matched.")
                _finish()
            elif choice == "5":
                if ui.confirm("Forget the remembered connection and BSSID observations?"):
                    if history.clear():
                        print_success("History cleared.")
                    else:
                        print_info("There was no history.")
                _finish()
            elif choice == "0":
                return
            else:
                ui.ask("Wrong choice. Press Enter...")
        except WifiUnavailable as exc:
            _fail(exc)
        except ValueError as exc:
            print_error(f"Invalid input: {exc}")
            ui.ask("Press Enter...")


def watch_flow(backend):
    ui.say("Watch mode repeats the normal Wi-Fi scan and reports changes (new/missing BSSIDs, security or channel changes, "
           "new indicators). It does not capture frames; for passive monitor-mode capture use Kismet.", style="note")
    try:
        interval = validators.validate_int_range(ui.ask(f"Seconds between scans [30] ({watch.MIN_INTERVAL}-3600): ").strip() or "30", watch.MIN_INTERVAL, 3600)
        count = validators.validate_int_range(ui.ask(f"Number of scans [10] (1-{watch.MAX_ITERATIONS}): ").strip() or "10", 1, watch.MAX_ITERATIONS)
    except ValueError as exc:
        print_error(f"Invalid input: {exc}")
        _finish("Press Enter...")
        return
    networks, problems = trust.load()
    for problem in problems:
        print_warning(problem)
    trusted = trust.as_map(networks)
    if not trusted:
        print_warning("No trusted networks: only your current connection's network is watched, with generic checks.")
    print_info("Watching... press Ctrl+C to stop.")
    styles = {"ERROR": "error", "ASSESSMENT": "warning", "NEW_BSSID": "warning", "SECURITY_CHANGED": "error"}
    result = watch.watch(backend, trusted, count, interval, history_state=history.load(), sleep=time.sleep,
                         emit=lambda event: ui.say(event.text(), style=styles.get(event.kind, "info")))
    summary = f"{result.scans} scan(s), {len(result.events)} event(s)" + (" - stopped by user" if result.interrupted else "")
    print_info(summary)
    text = summary + "\n\n" + "\n".join(e.text() for e in result.events)
    print_info(f"Report saved: {save_report('Wireless_Watch', f'watch {count}x{interval}s', text, data={'events': [e.to_dict() for e in result.events]})}")
    _finish()


def kismet_menu():
    while True:
        clear()
        path = kismet.kismet_path()
        options = {"1": "How to set up passive monitoring with Kismet", "2": "Import a Kismet log (.kismet) and analyse it (experimental)", "0": "Back"}
        draw_menu("KISMET (optional)", options, {k: "»" for k in options} | {"0": "◀"})
        if path:
            ui.say(f"Kismet found: {path} {kismet.version()}".strip(), style="success")
        else:
            ui.say(f"Kismet is not installed. {get_platform().install_hint('kismet')}", style="warning")
        choice = ui.ask("➤ Choose: ").strip()
        try:
            if choice == "1":
                ui.say("\n" + kismet.GUIDANCE)
                _finish()
            elif choice == "2":
                aps = kismet.read_kismet_log(ui.ask("Path to the .kismet file: ").strip())
                if not aps:
                    print_error("The log contains no Wi-Fi access points.")
                else:
                    networks, _ = trust.load()
                    trusted = trust.as_map(networks)
                    assessment = detect.analyze(aps, None, trusted, history.load())
                    render.print_assessment(assessment, None, None, len(trusted))
                    text = render.assessment_text(assessment, None, None, len(trusted))
                    print_info(f"Report saved: {save_report('Wireless_Kismet_Import', 'kismet log analysis', text, data=assessment.to_dict())}")
                _finish()
            elif choice == "0":
                return
            else:
                ui.ask("Wrong choice. Press Enter...")
        except ValueError as exc:
            print_error(f"Invalid input: {exc}")
            ui.ask("Press Enter...")


def wireless_menu(backend=None):
    module_loading("Wireless Tools")
    ui.notice_once("wireless-boundary", BOUNDARY_NOTICE)
    backend = backend or get_platform().wifi_backend()
    while True:
        clear()
        caps = backend.capabilities()
        options = {
            "1": "Scan Nearby Wi-Fi Networks" + cap_tag(caps.scan),
            "2": "Current Connection Info" + cap_tag(caps.connection),
            "3": "Scan Local Network Devices (nmap)" + ui.tool_tag("nmap"),
            "4": "Interfaces & Hardware Capabilities" + cap_tag(caps.interfaces),
            "5": "Security Assessment (rogue AP / evil twin indicators)" + cap_tag(caps.scan),
            "6": "Trusted Networks (your approved baseline)",
            "7": "Watch Mode (repeated observation)" + cap_tag(caps.scan),
            "8": "Kismet (optional passive monitoring)" + ui.tool_tag("kismet"),
            "9": "Bluetooth (adapter, devices, diagnostics)",
            "0": "Back to Main Menu",
        }
        icons = {k: "»" for k in options}
        icons["0"] = "◀"
        draw_menu("WIRELESS TOOLS", options, icons)
        choice = ui.ask("➤ Choose: ").strip()

        needs_scan = {"1": caps.scan, "2": caps.connection, "5": caps.scan, "7": caps.scan}
        if choice in needs_scan and not needs_scan[choice].available:
            print_error(f"Not available: {needs_scan[choice].reason}")
            ui.ask("Press Enter...")
            continue
        if choice == "1":
            scan_networks(backend)
        elif choice == "2":
            connection_info(backend)
        elif choice == "3":
            scan_local_network()
        elif choice == "4":
            interfaces_view(backend)
        elif choice == "5":
            assessment_flow(backend)
        elif choice == "6":
            trusted_menu(backend)
        elif choice == "7":
            watch_flow(backend)
        elif choice == "8":
            kismet_menu()
        elif choice == "9":
            from modules.wireless.bluetooth_menu import bluetooth_menu

            bluetooth_menu()
        elif choice == "0":
            break
        else:
            ui.ask("Wrong choice. Press Enter...")
