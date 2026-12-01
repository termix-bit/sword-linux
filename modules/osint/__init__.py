from urllib.parse import quote

from core import tools, ui
from core.logger import save_report
from core.platform_manager import get_platform
from core.runner import run_and_report
from core.ui import clear, draw_menu, module_loading, print_error, print_info, print_success, print_warning
from core.validators import validate_domain, validate_email, validate_ip, validate_username

from modules.osint import geo


def run(cmd_list):
    return run_and_report("OSINT", cmd_list)


def ip_geolocation(ip):
    if not geo.is_public(ip):
        print_warning(f"{ip} is not a public address, so it has no geolocation. Nothing was sent anywhere.")
        return
    print_info(f"Sending {ip} to a public geolocation service over HTTPS...")
    result, problems = geo.lookup(ip)
    if result is None:
        for problem in problems:
            print_error(problem)
        return
    for problem in problems:
        print_warning(f"Fallback used: {problem}")
    output = result.text()
    ui.say("\n" + output, style="info")
    print_info(f"Report saved: {save_report('OSINT_IP', f'IP Geolocation for {ip}', output)}")


def email_breach_check(email):
    url = "https://haveibeenpwned.com/account/" + quote(email, safe="")
    print_info("Your browser will open haveibeenpwned.com; the address is part of that URL.")
    result = get_platform().open_url(url)
    if result.ok:
        print_success("Opened in your browser.")
    else:
        print_error(f"Could not open a browser: {result.message}")
        print_info("Open this link manually:")
        ui.say(url)


def osint_menu():
    module_loading("OSINT Tools")
    ui.notice_once("authorization", ui.AUTHORIZATION_NOTICE)
    while True:
        clear()
        options = {
            "1": "WHOIS Lookup" + ui.tool_tag("whois"),
            "2": "DNS Lookup" + ui.tool_tag("nslookup"),
            "3": "IP Geolocation",
            "4": "Email Breach Check",
            "5": "Username Search (Maigret)" + ui.tool_tag("maigret"),
            "0": "Back to Main Menu"
        }
        icons = {k: "»" for k in options}
        icons["0"] = "◀"

        draw_menu("OSINT TOOLS", options, icons)
        choice = ui.ask("➤ Choose: ")

        try:
            if choice == "1":
                domain = validate_domain(ui.ask("Domain (e.g. example.com): "))
                run(["whois", domain])
            elif choice == "2":
                domain = validate_domain(ui.ask("Domain: "))
                run(["nslookup", domain])
            elif choice == "3":
                ip_geolocation(validate_ip(ui.ask("IP address: ")))
                ui.ask("\nPress Enter...")
            elif choice == "4":
                email = ui.ask("Email: ").strip()
                if email:
                    email_breach_check(validate_email(email))
                ui.ask("\nPress Enter...")
            elif choice == "5":
                username = validate_username(ui.ask("Username: "))
                run([*(tools.resolve_command("maigret") or ["maigret"]), username, "--top-sites", "100", "--dns-resolver", "threaded"])
            elif choice == "0":
                break
            else:
                ui.ask("Wrong choice. Press Enter...")
        except ValueError as e:
            print_error(f"Invalid input: {e}")
            ui.ask("Press Enter...")
