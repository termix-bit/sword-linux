import sys
import time

from core import i18n
from rich.box import ROUNDED
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.text import Text
from rich.theme import Theme

THEMES = {
    "default": {
        "info": "cyan", "warning": "yellow", "error": "bold red", "success": "bold green",
        "menu_title": "bold magenta", "menu_item": "bright_white", "menu_key": "bold yellow",
        "menu_border": "magenta", "menu_rule": "dim cyan", "logo": "bold cyan",
        "tagline": "italic bright_black", "prompt": "bold green", "heading": "bold cyan", "note": "dim",
    },
    "light": {
        "info": "blue", "warning": "dark_orange", "error": "bold red3", "success": "bold green4",
        "menu_title": "bold purple", "menu_item": "black", "menu_key": "bold blue",
        "menu_border": "purple", "menu_rule": "dim blue", "logo": "bold blue",
        "tagline": "italic grey37", "prompt": "bold green4", "heading": "bold blue", "note": "grey37",
    },
    "mono": {
        "info": "", "warning": "bold", "error": "bold reverse", "success": "bold",
        "menu_title": "bold", "menu_item": "", "menu_key": "bold",
        "menu_border": "", "menu_rule": "dim", "logo": "bold",
        "tagline": "italic", "prompt": "bold", "heading": "bold underline", "note": "dim",
    },
    "high-contrast": {
        "info": "bold bright_cyan", "warning": "bold bright_yellow", "error": "bold bright_white on red",
        "success": "bold black on bright_green", "menu_title": "bold bright_white",
        "menu_item": "bold bright_white", "menu_key": "bold bright_yellow", "menu_border": "bright_white",
        "menu_rule": "bright_white", "logo": "bold bright_white", "tagline": "bright_white",
        "prompt": "bold bright_green", "heading": "bold bright_cyan", "note": "bright_white",
    },
}

custom_theme = Theme(THEMES["default"])

console = Console(theme=custom_theme)

_theme_pushed = False
_notices_shown = set()


def apply_theme(name):
    """Switch the colour theme (falls back to 'default' for unknown names)."""
    global _theme_pushed
    styles = THEMES.get(name, THEMES["default"])
    if _theme_pushed:
        console.pop_theme()
    console.push_theme(Theme(styles))
    _theme_pushed = True


def sanitize(text):
    """Make untrusted text safe to show: no terminal escape sequences, no bidi spoofing.

    Newlines and tabs are kept; other control characters are shown as \\xNN / \\uNNNN.
    """
    out = []
    text = str(text).replace("\r\n", "\n").replace("\r", "\n")
    for ch in text:
        cp = ord(ch)
        if ch in "\n\t":
            out.append(ch)
        elif cp < 32 or cp == 127 or 0x80 <= cp <= 0x9F or 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
            out.append(f"\\x{cp:02x}" if cp < 256 else f"\\u{cp:04x}")
        else:
            out.append(ch)
    return "".join(out)


def safe(text):
    """Untrusted text -> markup-safe string (for use inside Rich markup / menu labels)."""
    return escape(sanitize(text))


def clear():
    console.clear()


def _subtitle():
    try:
        from core.platform_manager import get_platform

        return get_platform().subtitle
    except (ImportError, RuntimeError):
        return i18n.t("Security Framework")


def show_logo():
    clear()
    logo = """
   ███████╗██╗    ██╗ ██████╗ ██████╗ ██████╗ 
   ██╔════╝██║    ██║██╔═══██╗██╔══██╗██╔══██╗
   ███████╗██║ █╗ ██║██║   ██║██████╔╝██║  ██║
   ╚════██║██║███╗██║██║   ██║██╔══██╗██║  ██║
   ███████║╚███╔███╔╝╚██████╔╝██║  ██║██████╔╝
   ╚══════╝ ╚══╝╚══╝  ╚═════╝ ╚═╝  ╚═╝╚═════╝ 
    """
    console.print(logo, style="logo", justify="center")
    console.print(f"[tagline]{escape(i18n.t(_subtitle()))}[/tagline]", justify="center")
    console.print()


def loading_animation(text="Loading", duration=1.5):
    if not sys.stdout.isatty():
        return
    text = i18n.t(text)
    chars = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    end_time = time.time() + duration
    i = 0
    while time.time() < end_time:
        print(f"\r\033[K \033[96m{chars[i % len(chars)]} {text}...\033[0m", end="", flush=True)
        time.sleep(0.1)
        i += 1
    print("\r\033[K", end="", flush=True)


def module_loading(module_name):
    from core.settings_manager import animations_enabled
    if animations_enabled():
        loading_animation(i18n.t("Loading {module}", module=module_name), 0.6)


def set_proxy_env():
    """Apply the proxy from settings to the process environment (True if a proxy is active)."""
    from core.settings_manager import apply_proxy_env
    return apply_proxy_env()


def print_success(msg, markup=False):
    console.print(f"[success]✔ {i18n.t(msg) if markup else safe(i18n.t(msg))}[/success]")


def print_error(msg, markup=False):
    console.print(f"[error]✘ {i18n.t(msg) if markup else safe(i18n.t(msg))}[/error]")


def print_warning(msg, markup=False):
    console.print(f"[warning]⚠ {i18n.t(msg) if markup else safe(i18n.t(msg))}[/warning]")


def print_info(msg, markup=False):
    console.print(f"[info]ℹ {i18n.t(msg) if markup else safe(i18n.t(msg))}[/info]")


def ask(prompt):
    """Prompt the user with a localized question (uses builtins.input, so tests can script it)."""
    return input(i18n.t(prompt))


def say(text="", style=None):
    """Print untrusted/plain text exactly as given (no markup interpretation)."""
    console.print(Text(sanitize(i18n.t(text)), style=style or ""), soft_wrap=True, highlight=False)


def show_output(text):
    """Show command output safely (control sequences neutralised, no markup, no hard wrapping)."""
    clean = sanitize(text)
    if clean:
        console.print(Text(clean), soft_wrap=True, highlight=False)


def pause(message="\nPress Enter to continue..."):
    try:
        input(i18n.t(message))
    except EOFError:
        pass


def confirm(prompt, default=False):
    """Ask a yes/no question; only 'y'/'yes' (or Enter with default=True) mean yes."""
    answer = input(f"{i18n.t(prompt)} ({i18n.t('Y/n') if default else i18n.t('y/N')}): ").strip().lower()
    if not answer:
        return default
    return answer in ("y", "yes")


def tool_tag(*keys):
    """Menu-label suffix naming tools that are not installed ('' when all are available)."""
    from core import tools

    missing = [key for key in keys if not tools.is_available(key)]
    return f" [warning](missing: {', '.join(missing)})[/warning]" if missing else ""


def notice_once(key, message):
    """Show a warning the first time *key* is seen in this session."""
    if key not in _notices_shown:
        _notices_shown.add(key)
        print_warning(message)


AUTHORIZATION_NOTICE = "Use these tools only on systems and networks you own or are explicitly authorized to test."


def draw_menu(title, options, icons=None):
    console.print(Panel.fit(f"[menu_title]{i18n.t(title)}[/menu_title]", border_style="menu_border", box=ROUNDED))

    if icons is None:
        icons = {}

    for key, value in options.items():
        icon = icons.get(key, "•")
        label = i18n.t(value)
        if label.startswith("---"):
            console.print("[menu_rule]" + "-" * 40 + "[/menu_rule]")
        else:
            console.print(f"[menu_key] [{key}] [/menu_key] [menu_item]{icon} {label}[/menu_item]")

    console.print("[menu_border]" + "═" * 45 + "[/menu_border]")
