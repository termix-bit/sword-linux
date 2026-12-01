from core import i18n
from core.ui import show_logo, draw_menu, console
from rich.markup import escape
from rich.panel import Panel


def _platform_footer():
    """One status line on Linux: distro, package manager, missing recommended tools."""
    try:
        from core import tools
        from core.platform_manager import get_platform

        platform = get_platform()
        if platform.name != "linux":
            return ""
        manager = platform.package_manager.name if platform.package_manager else "none"
        missing = [s.key for s in tools.all_status(manager) if s.group == "recommended" and not s.available]
        text = f"{platform.display_name} | pkg: {manager} | {'root' if platform.is_root() else 'user'}"
        if missing:
            text += " | " + i18n.t("{count} recommended tool(s) missing - see Settings > Platform & Tool Status", count=len(missing))
        return f"[note]{escape(text)}[/note]"
    except (ImportError, RuntimeError, OSError):
        return ""


def show_main_menu():
    show_logo()

    options = {
        "1": "Network Tools",
        "2": "Web Tools",
        "3": "OSINT Tools",
        "4": "Wireless Tools",
        "5": "Crypto Tools",
        "6": "Forensics Tools",
        "7": "Custom Tools",
        "8": "Reports",
        "9": "Settings",
        "0": "Exit"
    }

    try:
        from core.platform_manager import get_platform
        if get_platform().name == "linux":
            options = {**{k: v for k, v in options.items() if k != "0"}, "10": "System Inspection", "0": "Exit"}
    except (ImportError, RuntimeError):
        pass
    console.print(Panel(f"[heading]{i18n.t('MAIN MENU')}[/heading]", border_style="cyan", expand=False))

    icons = {"0": "◀"}
    draw_menu("SELECT AN OPTION", options, icons)
    footer = _platform_footer()
    if footer:
        console.print(footer)

    return console.input("\n[prompt]" + i18n.t("➤ Choose: ") + "[/prompt]")
