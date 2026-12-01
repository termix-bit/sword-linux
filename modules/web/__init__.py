import os
from urllib.parse import urlsplit

from core import executor, tools, ui, validators
from core.logger import save_report
from core.runner import run_and_report
from core.ui import clear, draw_menu, module_loading, print_error, print_info, print_success, print_warning
from core.validators import validate_target, validate_url

from modules.web import checks
from modules.web.checks import check_ssl  # noqa: F401  (re-exported: used by the Settings presets)


def run(cmd_list):
    return run_and_report("Web", cmd_list)


def confirm_url(url, intrusive=False):
    """Authorization reminder; private targets pass silently unless the test is intrusive."""
    host = urlsplit(url).hostname or ""
    if intrusive:
        ui.print_warning("This test sends attack-style traffic. Only run it against sites you own or have written permission to test.")
        return ui.confirm("I am authorized to test this target. Continue?")
    if validators.is_private_target(host):
        return True
    ui.print_warning(f"'{host}' is not a private address. {ui.AUTHORIZATION_NOTICE}")
    return ui.confirm("Continue?")


def tool_argv(key, *args):
    """Full argv for a tool: its resolved location, or its plain name so a missing tool gets the install hint."""
    return [*(tools.resolve_command(key) or [tools.get_spec(key).binaries[0]]), *args]


def header_scan(url):
    result = run_and_report(
        "Web", ["curl", "-I", "--proto", "=http,https", "--connect-timeout", "10", "--max-time", "30", "--", url],
        pause=False,
    )
    if result is not None and result.ok:
        ui.say("\n" + checks.summarize_security_headers(result.output))
        target = checks.extract_redirect(result.output)
        if target:
            print_info(f"The server redirects to: {ui.sanitize(target)}")
            print_info("Redirects are never followed automatically; run the scan again on that URL if you trust it.")
    ui.pause()


def dns_records(domain):
    """A / AAAA / MX / NS / TXT in one report."""
    if not tools.is_available("dig"):
        return run_and_report("Web", ["dig", domain])  # prints the install hint
    sections, command = [], f"dig +short {{A,AAAA,MX,NS,TXT}} {domain}"
    print_info(f"Running: {command}")
    for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
        result = executor.run(["dig", "+short", rtype, domain], timeout=20)
        sections.append(f"[{rtype}]\n{result.output.strip() or '(none)'}")
    text = "\n\n".join(sections)
    ui.show_output(text)
    print_success(f"Report saved: {save_report('Web_DNS', command, text)}")
    ui.pause()


def ssl_check():
    raw = ui.ask("Domain or URL: ").strip()
    if raw:
        parsed = urlsplit(validate_url(raw))
        hostname, port = parsed.hostname, parsed.port or 443
        print_info(f"Checking SSL for {ui.safe(hostname)}...")
        if any(k in os.environ for k in ("HTTPS_PROXY", "ALL_PROXY", "https_proxy", "all_proxy")):
            print_warning("The SSL check connects directly; the configured proxy is not used for it.")
        ssl_result = check_ssl(hostname, port)
        ui.say("\n" + ssl_result, style="info")
        filename = save_report("Web_SSL", f"SSL Check for {hostname}", ssl_result)
        print_info(f"Report saved: {filename}")
    ui.ask("\nPress Enter...")


def web_menu():
    module_loading("Web Tools")
    ui.notice_once("authorization", ui.AUTHORIZATION_NOTICE)
    while True:
        clear()
        options = {
            "1": "SQL Injection Scan (sqlmap)" + ui.tool_tag("sqlmap"),
            "2": "Directory Bruteforce (ffuf)" + ui.tool_tag("ffuf"),
            "3": "Technology Detection (whatweb)" + ui.tool_tag("whatweb"),
            "4": "Subdomain Finder (nslookup NS)" + ui.tool_tag("nslookup"),
            "5": "Header Scanner (curl -I)" + ui.tool_tag("curl"),
            "6": "SSL/TLS Check",
            "7": "DNS Records (A, AAAA, MX, NS, TXT)" + ui.tool_tag("dig"),
            "0": "Back to Main Menu"
        }
        icons = {k: "»" for k in options}
        icons["0"] = "◀"

        draw_menu("WEB TOOLS", options, icons)
        choice = ui.ask("➤ Choose: ")

        try:
            if choice == "1":
                url = validate_url(ui.ask("Target URL: "))
                if confirm_url(url, intrusive=True):
                    run(tool_argv("sqlmap", "-u", url, "--batch", "--dbs"))
            elif choice == "2":
                url = validate_url(ui.ask("Target URL: "))
                default = checks.default_wordlist()
                wordlist = ui.ask(f"Wordlist path{f' [{default}]' if default else ''}: ").strip() or (default or "")
                wordlist = checks.validate_wordlist(wordlist)
                if confirm_url(url, intrusive=True):
                    run(tool_argv("ffuf", "-u", f"{url.rstrip('/')}/FUZZ", "-w", wordlist))
            elif choice == "3":
                url = validate_url(ui.ask("Target URL: "))
                if confirm_url(url):
                    run(tool_argv("whatweb", url))
            elif choice == "4":
                domain = validate_target(ui.ask("Domain: "))
                run(["nslookup", "-type=ns", domain])
            elif choice == "5":
                url = validate_url(ui.ask("Target URL: "))
                if confirm_url(url):
                    header_scan(url)
            elif choice == "6":
                ssl_check()
            elif choice == "7":
                dns_records(validate_target(ui.ask("Domain: ")))
            elif choice == "0":
                break
            else:
                ui.ask("Wrong choice. Press Enter...")
        except ValueError as e:
            print_error(f"Invalid input: {e}")
            ui.ask("Press Enter...")
