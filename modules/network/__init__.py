from rich.table import Table
from rich.text import Text

from core import tools, ui, validators
from core.logger import save_report
from core.platform_manager import get_platform
from core.runner import run_and_report
from core.ui import clear, draw_menu, module_loading, print_error, print_info, print_success, print_warning
from core.validators import validate_port, validate_subnet, validate_target
from platforms.base import NetworkInfoUnavailable

from modules.network import diagnostics, profiles as scan_profiles

LARGE_RANGE = 65536  # addresses; ask before scanning anything bigger than a /16


def run(cmd_list, module_name="Network"):
    run_and_report(module_name, cmd_list)


def run_with_warning(cmd_list, warning_msg, unprivileged_fallback=None):
    """Run a command that needs root: sudo for this one command on Linux, original warning on Termux."""
    run_and_report("Network", cmd_list, privileged=True, reason=warning_msg, unprivileged_fallback=unprivileged_fallback)


def confirm_target(target):
    """Remind the user about authorization; ask for confirmation unless the target is private."""
    if validators.is_private_target(target):
        return True
    ui.print_warning(f"'{target}' may be a public system. {ui.AUTHORIZATION_NOTICE}")
    return ui.confirm("Continue?")


def confirm_range(subnet):
    size = validators.subnet_size(subnet)
    if size > LARGE_RANGE:
        ui.print_warning(f"{subnet} contains {size:,} addresses.")
        return ui.confirm("Scan that many addresses?")
    return True


def traceroute_command(target):
    """traceroute, or tracepath when only that is installed."""
    command = tools.resolve_command("traceroute")
    return [*(command or ["traceroute"]), target]


def my_ip():
    platform = get_platform()
    print_info("Fetching your IP address...")
    try:
        info = platform.network_info()
    except NetworkInfoUnavailable as exc:
        message = str(exc)
        print_error(message if message.startswith(("Error", "Not connected")) else f"Error: {message}")
        ui.pause()
        return
    if platform.name == "termux":
        output = f"SSID: {info.ssid or 'Unknown'}\nIP: {info.ipv4 or 'Unknown'}"
        source = "termux-wifi-connectioninfo"
    else:
        output = "\n".join(
            [f"Interface: {info.interface or 'unknown'}", f"IP: {info.ipv4}", f"Subnet: {info.network or 'unknown'}",
             f"Gateway: {info.gateway or 'unknown'}"]
        )
        source = "ip route get 1.1.1.1" if info.source == "ip route" else "local socket route lookup"
    print_success(output)
    print_success(f"Report saved: {save_report('Network_MyIP', source, output)}")
    ui.pause()


def interfaces_view():
    platform = get_platform()
    interfaces = platform.network_interfaces()
    if not interfaces:
        print_error("No network interface information available (is 'ip' from iproute2 installed?)")
        ui.pause()
        return
    table = Table(title="Network interfaces")
    for column in ("Interface", "State", "MAC", "MTU", "Addresses", "Wi-Fi"):
        table.add_column(column)
    lines = []
    for item in interfaces:
        addresses = ", ".join(item.addresses) or "-"
        table.add_row(*(Text(ui.sanitize(v)) for v in (item.name, item.state or "-", item.mac or "-",
                                                      str(item.mtu or "-"), addresses, "yes" if item.wireless else "")))
        lines.append(f"{item.name}: state={item.state or '-'} mac={item.mac or '-'} mtu={item.mtu or '-'} addr={addresses}")
    ui.console.print(table)
    try:
        info = platform.network_info()
        route = f"Default route: via {info.gateway or 'unknown'} dev {info.interface or 'unknown'} src {info.ipv4} ({info.network or 'subnet unknown'})"
    except NetworkInfoUnavailable as exc:
        route = f"Default route: not available ({exc})"
    ui.say(route)
    lines.append(route)
    print_success(f"Report saved: {save_report('Network_Interfaces', 'ip -o addr show; ip route get', chr(10).join(lines))}")
    ui.pause()


def aggressive_scan(ip):
    """nmap -A. Its OS detection needs root; on Linux offer sudo or a version/script scan without it."""
    platform = get_platform()
    if platform.name != "linux" or platform.is_root():
        run(["nmap", "-A", ip])
        return
    run_with_warning(["nmap", "-A", ip], "Aggressive scan includes OS detection (-O), which needs raw sockets (root).",
                     unprivileged_fallback=["nmap", "-sV", "-sC", ip])


def prompt_profile():
    """Interactive creation of a custom scan profile."""
    name = ui.ask("Profile name: ").strip()
    description = ui.ask("Description (optional): ").strip()
    scan_type = ui.ask(f"Scan type {scan_profiles.SCAN_TYPES} [connect]: ").strip() or "connect"
    ports = ui.ask("Ports (fast, top100, top1000, all, or e.g. 22,80,8000-8100) [top1000]: ").strip() or "top1000"
    timing = validators.validate_int_range(ui.ask("Timing 0-5 [3]: ").strip() or "3", 0, 5)

    def yes(question):
        return ui.ask(f"{question} (y/N): ").strip().lower() in ("y", "yes")

    profile = scan_profiles.ScanProfile(
        name=name, description=description, scan_type=scan_type, ports=ports, timing=timing,
        service_version=yes("Detect service versions (-sV)?"), default_scripts=yes("Run default scripts (-sC)?"),
        os_detection=yes("OS detection (-O, needs root)?"), skip_ping=yes("Skip host discovery (-Pn)?"),
        open_only=yes("Show open ports only?"),
    ).validate()
    scan_profiles.add_custom_profile(profile)
    print_success(f"Profile '{profile.name}' saved.")


def diagnostics_flow():
    host = validate_target(ui.ask("Host to test against [example.com]: ").strip() or "example.com")
    port = validate_port(ui.ask("TCP port [443]: ").strip() or "443")
    print_info(f"Sends one ping to your gateway, one DNS query and one TCP connection to {host}:{port}. Nothing is changed.")
    checks = diagnostics.run_diagnostics(get_platform(), host, int(port))
    styles = {diagnostics.PASS: "success", diagnostics.FAIL: "error", diagnostics.WARN: "warning",
              diagnostics.SKIP: "note", diagnostics.UNAVAILABLE: "note"}
    lines = []
    for note in diagnostics.environment_notes():
        ui.say(f"Note: {note}", style="warning")
        lines.append(f"Note: {note}")
    for check in checks:
        text = f"[{check.status}] {check.name}: {check.detail}"
        ui.say(text, style=styles[check.status])
        lines.append(text)
        for extra in check.lines:
            ui.say(f"       {extra}", style="note")
            lines.append(f"       {extra}")
        if check.advice:
            ui.say(f"       {check.advice}", style="note")
            lines.append(f"       {check.advice}")
    summary = diagnostics.verdict(checks)
    ui.say("\n" + summary, style="heading")
    lines += ["", summary]
    command = f"connectivity diagnostics ({host}:{port})"
    print_success(f"Report saved: {save_report('Network_Diagnostics', command, ui.sanitize(chr(10).join(lines)))}")
    ui.pause()


def profiles_menu():
    while True:
        clear()
        profiles, problems = scan_profiles.all_profiles()
        options, icons = {}, {}
        for index, profile in enumerate(profiles, 1):
            tag = "" if profile.builtin else " (custom)"
            root = " (Root Required) ⚠️" if profile.requires_root else ""
            options[str(index)] = f"{ui.safe(profile.name)}{tag} - {ui.safe(profile.description)}{root}"
            icons[str(index)] = "»"
        options["N"], options["D"], options["0"] = "New custom profile", "Delete custom profile", "Back"
        icons.update({"N": "+", "D": "x", "0": "◀"})
        draw_menu("SCAN PROFILES (nmap)", options, icons)
        for problem in problems:
            print_warning(problem)
        choice = ui.ask("➤ Choose: ").strip().upper()
        try:
            if choice == "0":
                return
            if choice == "N":
                prompt_profile()
                ui.pause("Press Enter...")
            elif choice == "D":
                name = ui.ask("Name of the custom profile to delete: ").strip()
                if scan_profiles.delete_custom_profile(name):
                    print_success("Deleted.")
                else:
                    print_error("No such custom profile.")
                ui.pause("Press Enter...")
            elif choice.isdigit() and 1 <= int(choice) <= len(profiles):
                profile = profiles[int(choice) - 1]
                if profile.scan_type == "ping":
                    target = validate_subnet(ui.ask("Network (e.g. 192.168.1.0/24): "))
                    if not confirm_range(target):
                        continue
                else:
                    target = validate_target(ui.ask("IP or hostname: "))
                if not confirm_target(target):
                    continue
                argv = scan_profiles.build_nmap_args(profile, target)
                if profile.requires_root:
                    run_with_warning(argv, f"Profile '{profile.name}' needs root (raw sockets).")
                else:
                    run(argv)
            else:
                ui.ask("Wrong choice. Press Enter...")
        except ValueError as e:
            print_error(f"Invalid input: {e}")
            ui.ask("Press Enter...")


def network_menu():
    module_loading("Network Tools")
    ui.notice_once("authorization", ui.AUTHORIZATION_NOTICE)
    platform = get_platform()
    while True:
        clear()
        nmap = ui.tool_tag("nmap")
        options = {
            "1": "Scan Network (nmap -sn)" + nmap,
            "2": "Scan Ports (nmap -sV)" + nmap,
            "3": "Aggressive Scan (nmap -A)" + nmap,
            "4": "Full Port Scan (nmap -p-) (Root Required) ⚠️" + nmap,
            "5": "OS Detection (nmap -O) (Root Required) ⚠️" + nmap,
            "6": "Ping Host" + ui.tool_tag("ping"),
            "7": "Traceroute" + ui.tool_tag("traceroute"),
            "8": "My IP",
            "9": "DNS Lookup (dig)" + ui.tool_tag("dig"),
            "10": "hping3 (Custom Packets) (Root Required) ⚠️" + ui.tool_tag("hping3"),
            "11": "RustScan (Fast Port Scan)" + ui.tool_tag("rustscan"),
        }
        extras = [
            ("udp", "UDP Port Scan (nmap -sU) (Root Required) ⚠️" + nmap),
            ("whois", "WHOIS Lookup" + ui.tool_tag("whois")),
            ("nslookup", "NSLookup" + ui.tool_tag("nslookup")),
        ]
        if platform.name == "linux":
            extras.append(("interfaces", "Network Interfaces & Routes" + ui.tool_tag("ip")))
            extras.append(("diagnostics", "Connectivity Diagnostics (route, gateway, DNS, TCP)"))
        extras.append(("profiles", "Scan Profiles (built-in & custom)" + nmap))
        extra_keys = {}
        for index, (key, label) in enumerate(extras, 12):
            options[str(index)] = label
            extra_keys[str(index)] = key
        options["0"] = "Back to Main Menu"
        icons = {k: "»" for k in options}
        icons["0"] = "◀"

        draw_menu("NETWORK TOOLS", options, icons)
        choice = ui.ask("➤ Choose: ")

        try:
            if choice == "1":
                net = validate_subnet(ui.ask("Network (e.g. 192.168.1.0/24): "))
                if confirm_range(net):
                    run(["nmap", "-sn", net])
            elif choice == "2":
                ip = validate_target(ui.ask("IP or hostname: "))
                if confirm_target(ip):
                    run(["nmap", "-sV", ip])
            elif choice == "3":
                ip = validate_target(ui.ask("IP or hostname: "))
                if confirm_target(ip):
                    aggressive_scan(ip)
            elif choice == "4":
                ip = validate_target(ui.ask("IP or hostname: "))
                if confirm_target(ip):
                    run_with_warning(["nmap", "-p-", ip], "Full port scan requires ROOT.", unprivileged_fallback=["nmap", "-p-", ip])
            elif choice == "5":
                ip = validate_target(ui.ask("IP or hostname: "))
                if confirm_target(ip):
                    run_with_warning(["nmap", "-O", ip], "OS Detection requires ROOT.")
            elif choice == "6":
                target = validate_target(ui.ask("IP or domain: "))
                run(["ping", "-c", "4", target])
            elif choice == "7":
                target = validate_target(ui.ask("IP or domain: "))
                run(traceroute_command(target))
            elif choice == "8":
                my_ip()
            elif choice == "9":
                domain = validate_target(ui.ask("Domain: "))
                run(["dig", domain, "+short"])
            elif choice == "10":
                ip = validate_target(ui.ask("Target IP: "))
                port = validate_port(ui.ask("Port: "))
                if confirm_target(ip):
                    run_with_warning(["hping3", "-S", "-p", port, "-c", "5", ip], "hping3 requires ROOT.")
            elif choice == "11":
                ip = validate_target(ui.ask("IP or hostname: "))
                if confirm_target(ip):
                    run(["rustscan", "-a", ip])
            elif extra_keys.get(choice) == "udp":
                ip = validate_target(ui.ask("IP or hostname: "))
                if confirm_target(ip):
                    run_with_warning(["nmap", "-sU", "--top-ports", "100", ip], "UDP scanning requires ROOT (raw sockets).")
            elif extra_keys.get(choice) == "whois":
                run(["whois", validate_target(ui.ask("Domain or IP: "))])
            elif extra_keys.get(choice) == "nslookup":
                run(["nslookup", validate_target(ui.ask("Domain or IP: "))])
            elif extra_keys.get(choice) == "interfaces":
                interfaces_view()
            elif extra_keys.get(choice) == "diagnostics":
                diagnostics_flow()
            elif extra_keys.get(choice) == "profiles":
                profiles_menu()
            elif choice == "0":
                break
            else:
                ui.ask("Wrong choice. Press Enter...")
        except ValueError as e:
            print_error(f"Invalid input: {e}")
            ui.ask("Press Enter...")
