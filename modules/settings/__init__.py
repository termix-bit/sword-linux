import socket

from core import executor, i18n, logger, paths, tools, ui, updater, validators
from core.logger import save_report
from core.platform_manager import get_platform
from core.settings_manager import (LANGUAGES as _LANGS, LOG_LEVELS, THEME_NAMES, apply_proxy_env, get_settings, normalize_proxy,
                                   reset_settings, save_settings)
from core.ui import clear, console, draw_menu, module_loading, print_error, print_info, print_success, print_warning
from platforms.base import NetworkInfoUnavailable

SWORD_DIR = paths.PROJECT_DIR
LANGUAGES = {"1": _LANGS[0], "2": _LANGS[1]}


def load_settings():
    return get_settings()


def get_lever(status):
    if status: return "[bold green]▐██████████▌ ON [/bold green]"
    else: return "[bold red]▐░░░░░░░░░░▌ OFF[/bold red]"


def update_sword():
    clear()
    print_info("Checking for updates...")
    status = updater.check(SWORD_DIR)
    if status.state == "behind":
        print_warning(status.message)
        if ui.confirm("Pull the update now (fast-forward only)?", default=True):
            ok, message = updater.apply(SWORD_DIR)
            (print_success if ok else print_error)(message)
            if ok and "dependencies changed" in message and ui.confirm("Install and verify the new toolbox dependencies now?"):
                from core import executor
                from pathlib import Path

                script = str(Path(SWORD_DIR) / "installers" / "install-linux.sh")
                result = executor.run(["bash", script, "--repair"], timeout=1800)
                ui.show_output(result.output)
                if result.ok:
                    print_success("Toolbox dependencies were repaired. Reports and settings were left untouched.")
                else:
                    print_error("Dependency repair failed; re-run installers/install-linux.sh --repair manually.")
    elif status.state == "up-to-date":
        print_success("Sword is up to date!")
    else:
        (print_error if status.state in ("error", "diverged", "dirty") else print_info)(status.message)
    ui.pause()


def run_cmd(cmd_list, timeout=None):
    """Run a command for a preset; returns its output (missing tools become a readable note)."""
    result = executor.run(cmd_list, timeout=timeout or get_settings()["command_timeout"])
    return f"({cmd_list[0]} is not available: {get_platform().install_hint(tools.key_for_binary(cmd_list[0]) or cmd_list[0])})" if result.error == "not-found" else result.output


def _argv(key, *args):
    return [*(tools.resolve_command(key) or [tools.get_spec(key).binaries[0]]), *args]


def _network_info_subnet():
    try:
        return get_platform().network_info().scan_target()
    except NetworkInfoUnavailable as exc:
        print_error(str(exc))
        return ""


def preset_website_audit():
    clear(); print_info("Full Website Audit")
    raw = ui.ask("Enter target URL: ").strip()
    if not raw: return
    try:
        url = validators.validate_url(raw)
    except ValueError as e:
        print_error(f"Invalid input: {e}"); ui.ask("Press Enter..."); return
    domain = url.split("://", 1)[1].split("/")[0].rsplit("@", 1)[-1]
    host = domain.rsplit(":", 1)[0] if not domain.startswith("[") and domain.count(":") == 1 else domain.strip("[]")
    print_info(f"Starting audit for {ui.safe(url)}...\n")
    full_report = f"--- WEBSITE AUDIT ---\nTarget: {url}\n\n"
    from modules.web import check_ssl, checks
    ui.say("[1/5] Headers...")
    headers = run_cmd(["curl", "-s", "-I", "--proto", "=http,https", "--connect-timeout", "10", "--max-time", "30", "--", url])
    full_report += f"--- HEADERS ---\n{headers}\n{checks.summarize_security_headers(headers)}\n\n"
    ui.say("[2/5] Tech..."); full_report += f"--- TECHNOLOGY ---\n{run_cmd(_argv('whatweb', url))}\n\n"
    ui.say("[3/5] SSL..."); full_report += f"--- SSL ---\n{check_ssl(host)}\n\n"
    ui.say("[4/5] DNS..."); full_report += f"--- DNS ---\n{run_cmd(['dig', host, 'ANY', '+noall', '+answer'])}\n\n"
    ui.say("[5/5] Subdomains...")
    found_subs = ""
    for sub in ["www", "mail", "admin", "dev", "api"]:
        try:
            found_subs += f"{sub}.{host} has address {socket.getaddrinfo(f'{sub}.{host}', None, socket.AF_INET)[0][4][0]}\n"
        except (socket.gaierror, UnicodeError, OSError):
            pass  # name does not resolve = subdomain not present; that is the expected, uninteresting answer
    full_report += f"--- SUBDOMAINS ---\n{found_subs}\n\n"
    filename = save_report("Preset_WebAudit", f"Audit for {url}", full_report)
    print_success(f"\nAudit finished! Report: {filename}"); ui.ask("Press Enter...")


SOCIAL_SITES = {"GitHub": "https://github.com/{}", "Twitter": "https://twitter.com/{}", "Instagram": "https://instagram.com/{}",
                "Reddit": "https://reddit.com/user/{}", "Telegram": "https://t.me/{}"}


def preset_osint():
    from core import httpclient
    from modules.osint import geo
    clear(); print_info("OSINT Profile")
    target = ui.ask("Enter IP or Username: ").strip()
    if not target: return
    try:
        try:
            ip = validators.validate_ip(target)
        except ValueError:
            ip = None
        username = None if ip else validators.validate_username(target)
    except ValueError as e:
        print_error(f"Invalid input: {e}"); ui.ask("Press Enter..."); return
    full_report = f"--- OSINT ---\nTarget: {target}\n\n"
    if ip:
        ui.say("[*] Fetching IP Geolocation...")
        if not geo.is_public(ip):
            print_error("Not a public address; nothing was sent to any service.")
        else:
            result, problems = geo.lookup(ip)
            if result: full_report += f"--- IP GEOLOCATION ---\n{result.text()}\n\n"; print_success("IP Info fetched.")
            else:
                for p in problems: print_error(p)
    else:
        ui.say("[*] Checking social media (redirects are not followed; results are unverified hints)...")
        found = ""
        for name, template in SOCIAL_SITES.items():
            site_url = template.format(username)
            try:
                status = httpclient.request(site_url, timeout=10).status
            except httpclient.HttpError:
                status = 0
            if status == 200: found += f"{name}: {site_url}\n"; print_success(f"Possible match on {name}")
            else: ui.say(f"[-] Not found on {name}")
        full_report += f"--- SOCIAL MEDIA ---\n{found}\n\n" if found else "--- SOCIAL MEDIA ---\nNone found.\n\n"
    filename = save_report("Preset_OSINT", f"OSINT for {target}", full_report)
    print_success(f"\nOSINT finished! Report: {filename}"); ui.ask("Press Enter...")


def preset_network_scan():
    clear(); print_info("Quick Local Network Scan")
    subnet = ui.ask("Enter subnet (e.g. 192.168.1.0/24) or press Enter for auto-detect: ").strip()
    try:
        if not subnet:
            subnet = _network_info_subnet()
            if not subnet:
                ui.ask("Press Enter..."); return
        subnet = validators.validate_subnet(subnet)
    except ValueError as e:
        print_error(f"Invalid input: {e}"); ui.ask("Press Enter..."); return
    if validators.subnet_size(subnet) > 65536 and not ui.confirm(f"{subnet} is very large. Continue?"):
        return
    print_info(f"Scanning {subnet}...\n")
    full_report = f"--- NETWORK SCAN ---\nSubnet: {subnet}\n\n"
    ui.say("[1/2] Finding live hosts...")
    full_report += f"--- LIVE HOSTS ---\n{run_cmd(['nmap', '-sn', subnet])}\n\n"
    ui.say("[2/2] Quick port scan on common ports...")
    full_report += f"--- COMMON PORTS ---\n{run_cmd(['nmap', '-F', subnet])}\n\n"
    filename = save_report("Preset_NetworkScan", f"Scan for {subnet}", full_report)
    print_success(f"\nScan finished! Report: {filename}"); ui.ask("Press Enter...")


def preset_wifi_specific_scan():
    from platforms.wifi import WifiUnavailable
    clear(); print_info("Specific Wi-Fi Scan (Find and Scan)")
    ui.say("[1/2] Scanning nearby networks...")
    try:
        networks = get_platform().wifi_backend().scan().aps
        if not networks:
            print_error("No networks found. Make sure Wi-Fi/GPS is ON."); ui.ask("Press Enter..."); return
        ui.say("\nAvailable Networks:")
        options = {}; icons = {}
        for i, net in enumerate(networks, 1):
            options[str(i)] = f"{ui.safe(net.ssid or 'Hidden')} ({net.bssid})"; icons[str(i)] = "»"
        options["0"] = "Cancel"; icons["0"] = "◀"
        draw_menu("SELECT TARGET WI-FI", options, icons)
        choice = ui.ask("➤ Choose: ")
        if choice == "0": return
        if not choice.isdigit() or int(choice) < 1 or int(choice) > len(networks):
            print_error("Invalid choice."); ui.ask("Press Enter..."); return
        net = networks[int(choice) - 1]
        ssid = net.ssid or "Hidden"
        print_success(f"Selected: {ui.safe(ssid)} ({net.bssid})")
        ui.say(f"\n[2/2] Scanning target {ssid}...")
        full_report = (f"--- SPECIFIC WI-FI SCAN ---\nSSID: {ssid}\nBSSID: {net.bssid}\nFrequency: {net.frequency_mhz or 'N/A'}\n"
                       f"Signal: {net.signal_dbm if net.signal_dbm is not None else 'N/A'}\nSecurity: {net.security.label}\n\n")
        filename = save_report("Preset_WiFi_Specific", f"Scan for {ssid}", full_report)
        print_success(f"\nScan finished! Report: {filename}")
    except WifiUnavailable as e:
        print_error(str(e))
    ui.ask("Press Enter...")


def preset_scan_all_nearby_devices():
    clear(); print_info("Deep Scan All Nearby Devices")
    ui.say("[*] Detecting your local subnet...")
    subnet = _network_info_subnet()
    if subnet:
        print_success(f"Your subnet: {subnet}")
    else:
        subnet = ui.ask("Enter subnet manually (e.g. 192.168.1.0/24): ").strip()
        if not subnet: return
    try:
        subnet = validators.validate_subnet(subnet)
    except ValueError as e:
        print_error(f"Invalid input: {e}"); ui.ask("Press Enter..."); return
    if not ui.confirm(f"Run a service scan (nmap -sV) on {subnet}? Only scan networks you are authorized to test."):
        return
    ui.say(f"\n[*] Starting Deep Scan on {subnet}...")
    nmap_output = run_cmd(["nmap", "-sV", "-T4", "--open", subnet])
    ui.say("\n--- Devices & Services Found ---")
    for line in nmap_output.split("\n"):
        if "Nmap scan report for" in line or "MAC Address" in line or "/tcp" in line or "/udp" in line:
            ui.say(line)
    full_report = f"--- DEEP NETWORK SCAN ---\nSubnet: {subnet}\n\n{nmap_output}\n"
    filename = save_report("Preset_DeepDevices", f"Deep Scan for {subnet}", full_report)
    print_success(f"\nDeep scan finished! Report: {filename}")
    ui.ask("Press Enter...")


def tool_status_view():
    platform = get_platform()
    clear(); ui.say("Platform & Tool Status\n", style="heading")
    for key, value in platform.describe().items():
        ui.say(f"{key:<16}: {value}")
    layout = paths.get_layout()
    for label, value in (("config", layout.settings_file), ("reports", layout.reports_dir), ("plugins", layout.plugins_dir), ("logs", paths.log_file())):
        ui.say(f"{label:<16}: {value}")
    ui.say("")
    for item in tools.all_status("pkg" if platform.name == "termux" else (platform.package_manager.name if platform.package_manager else "apt")):
        mark = "ok     " if item.available else ("MISSING" if item.group == "recommended" else "absent ")
        ui.say(f"[{mark}] {item.key:<10} {item.path or item.hint}")
    ui.pause()


def _choose(title, values, current):
    ui.say(title, style="heading")
    for i, v in enumerate(values, 1):
        ui.say(f"[{i}] {v}{'  (current)' if v == current else ''}")
    pick = ui.ask("\nChoose: ").strip()
    return values[int(pick) - 1] if pick.isdigit() and 1 <= int(pick) <= len(values) else None


def advanced_settings(settings):
    clear(); ui.say("Advanced (press Enter to keep the current value)\n", style="heading")
    for key, label, low, high in (("command_timeout", "Command timeout, seconds", 5, 86400),
                                  ("max_output_kb", "Max captured output per command, KB", 16, 65536),
                                  ("browser_wait", "Seconds to wait for the browser to load a report", 5, 600)):
        raw = ui.ask(f"{label} [{settings[key]}]: ").strip()
        if raw:
            try:
                settings[key] = validators.validate_int_range(raw, low, high)
            except ValueError as e:
                print_error(f"{label}: {e}"); continue
    save_settings(settings); print_success("Saved."); ui.ask("Press Enter...")


def settings_menu():
    module_loading("Settings")
    while True:
        clear()
        settings = load_settings()
        proxy_status = "[green]Set[/green]" if settings.get("proxy") else "[red]Not Set[/red]"
        options = {
            "1": i18n.t("Change Language ({language})", language=settings["language"]),
            "2": i18n.t("Animations        {lever}", lever=get_lever(settings["animations"])),
            "3": i18n.t("Set Proxy/VPN (Current: {status})", status=proxy_status),
            "4": "Update Sword (Check GitHub)",
            "5": "Reset to Defaults",
            "6": "--- PRESETS & PROFILES ---",
            "7": "Full Website Audit (5-step scan)",
            "8": "OSINT Profile (Username/IP)",
            "9": "Quick Network Scan",
            "10": "Specific Wi-Fi Scan",
            "11": "Scan All Nearby Devices",
            "12": "--- MORE PREFERENCES ---",
            "13": i18n.t("Color Theme ({theme})", theme=settings["theme"]),
            "14": i18n.t("Logging Level ({level}) / View / Clear", level=settings["log_level"]),
            "15": "Advanced (timeouts, output limit)",
            "16": "Platform & Tool Status",
            "0": "Back to Main Menu"
        }
        icons = {k: "»" for k in options}
        icons.update({"6": "▪", "12": "▪", "0": "◀"})
        draw_menu("SETTINGS & PRESETS", options, icons)
        choice = ui.ask("➤ Choose: ")
        if choice == "1":
            clear(); console.print(f"[heading]{i18n.t('Languages:')}[/heading]")
            for k, v in i18n.available_languages().items(): console.print(f"[menu_key][{k}][/menu_key] {v}")
            lang = ui.ask("\nChoose: ")
            if lang in i18n.LANGUAGES:
                selected = i18n.set_language(i18n.LANGUAGES[lang])
                settings = load_settings()
                print_success(i18n.t("Set to {language}", language=i18n.DISPLAY_NAMES[selected]))
            ui.ask("Press Enter...")
        elif choice == "2":
            settings["animations"] = not settings.get("animations", True)
            save_settings(settings)
        elif choice == "3":
            clear(); print_info("Set Proxy (e.g. http://127.0.0.1:8080 or socks5://127.0.0.1:1080)")
            ui.say("Leave empty to disable proxy.\n")
            current = settings.get("proxy", "")
            ui.say(f"Current: {validators.mask_proxy_url(current) if current else 'None'}")
            new_proxy = normalize_proxy(ui.ask("\nNew Proxy URL: ").strip())
            try:
                if new_proxy: validators.validate_proxy_url(new_proxy)
            except ValueError as e:
                print_error(f"Invalid proxy: {e}"); ui.ask("Press Enter..."); continue
            settings["proxy"] = new_proxy
            save_settings(settings)
            apply_proxy_env()
            if new_proxy:
                print_success(f"Proxy set to: {ui.safe(validators.mask_proxy_url(new_proxy))}")
                if new_proxy.lower().startswith("socks"):
                    print_warning("SOCKS proxies work with curl and many tools, but not with Sword's built-in HTTP features (geolocation, social checks): those will refuse to run rather than bypass the proxy.")
                print_warning("Direct TLS checks (Web > SSL/TLS Check) do not use the proxy.")
            else: print_info("Proxy disabled.")
            ui.ask("Press Enter...")
        elif choice == "4":
            update_sword()
        elif choice == "5":
            reset_settings()
            apply_proxy_env()
            ui.apply_theme("default")
            print_success("Settings reset to defaults.")
            ui.ask("Press Enter...")
        elif choice == "6" or choice == "12": pass
        elif choice == "7": preset_website_audit()
        elif choice == "8": preset_osint()
        elif choice == "9": preset_network_scan()
        elif choice == "10": preset_wifi_specific_scan()
        elif choice == "11": preset_scan_all_nearby_devices()
        elif choice == "13":
            clear(); picked = _choose("Color themes", THEME_NAMES, settings["theme"])
            if picked: settings["theme"] = picked; save_settings(settings); ui.apply_theme(picked)
        elif choice == "14":
            clear(); picked = _choose("Logging level (logs never contain credentials)", LOG_LEVELS, settings["log_level"])
            if picked: settings["log_level"] = picked; save_settings(settings); logger.configure_logging(picked)
            action = ui.ask("\n[V] view recent log   [C] clear logs   [Enter] back: ").strip().lower()
            if action == "v": ui.say(logger.read_log_tail() or "(log is empty)"); ui.ask("Press Enter...")
            elif action == "c": print_success(f"Removed {logger.clear_logs()} log file(s)."); ui.ask("Press Enter...")
        elif choice == "15": advanced_settings(settings)
        elif choice == "16": tool_status_view()
        elif choice == "0": break
