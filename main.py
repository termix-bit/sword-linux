import importlib
import os
import sys

from core.i18n import t

MIN_PYTHON = (3, 10)

MODULES = {
    "1": ("modules.network", "network_menu"),
    "2": ("modules.web", "web_menu"),
    "3": ("modules.osint", "osint_menu"),
    "4": ("modules.wireless", "wireless_menu"),
    "5": ("modules.crypto", "crypto_menu"),
    "6": ("modules.forensics", "forensics_menu"),
    "7": ("modules.custom", "custom_menu"),
    "8": ("modules.reports", "reports_menu"),
    "9": ("modules.settings", "settings_menu"),
}
LINUX_ONLY_MODULES = {"10": ("modules.system", "system_menu")}

ROOT_REFUSAL = (
    "Sword refuses to start as root on Linux. It only needs root for single commands (nmap -O, hping3, ...) and asks\n"
    "sudo for exactly those, so run it as your normal user.\n"
    "Override (not recommended): --allow-root or SWORD_ALLOW_ROOT=1. Then EVERY command runs as root and there are\n"
    "no per-command confirmations."
)

USAGE = """Usage: python main.py [--check | --allow-root | --help]

  (no option)  start the interactive Sword menu
  --check      print platform, paths and external-tool status, then exit (allowed as root: read-only)
  --allow-root start even when running as root on Linux (everything then runs as root)
  --help       show this message
"""


def check_environment():
    """Fail early, with a useful message, if Python or a dependency is missing."""
    if sys.version_info < MIN_PYTHON:
        sys.exit(t("Sword needs Python {need} or newer (found {found}).").format(
            need="%d.%d" % MIN_PYTHON, found=sys.version.split()[0]))
    try:
        import rich  # noqa: F401
    except ImportError:
        sys.exit(t(
            "Missing Python dependency 'rich'.\n"
            "  Linux : run installers/install-linux.sh, then ./run.sh\n"
            "  Termux: run bash install.sh  (or: pip install -r requirements.txt)"
        ))


def print_check():
    """Plain-text diagnostics (also useful for bug reports)."""
    from core import paths, tools
    from core.platform_manager import get_platform

    platform = get_platform()
    print(t("Sword environment check"))
    for key, value in platform.describe().items():
        print(f"  {key:<16}: {value}")
    layout = paths.get_layout()
    for label, value in (("config", layout.settings_file), ("reports", layout.reports_dir),
                         ("plugins", layout.plugins_dir), ("logs", paths.log_file())):
        print(f"  {label:<16}: {value}")
    print(f"  {'python':<16}: {sys.version.split()[0]} ({sys.executable})")
    print("\n" + t("External tools:"))
    manager = "pkg" if platform.name == "termux" else (platform.package_manager.name if platform.package_manager else "apt")
    tools._cli(["check", manager])
    return 0


def run_module(choice, modules=MODULES):
    """Run one module menu; Ctrl+C returns to the main menu, a module bug never ends the session."""
    from core.logger import get_logger
    from core.ui import pause, print_error, print_warning

    module_name, function_name = modules[choice]
    try:
        getattr(importlib.import_module(module_name), function_name)()
    except KeyboardInterrupt:
        print()
        print_warning(t("Interrupted - returning to the main menu."))
    except Exception as exc:  # deliberate last-resort guard; details go to the log
        get_logger().exception("Unhandled error in %s", module_name)
        print_error(t("Unexpected error in {module}: {error}", module=module_name, error=exc))
        pause()


def running_as_root():
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid and geteuid() == 0)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    allow_root = "--allow-root" in argv or os.environ.get("SWORD_ALLOW_ROOT") == "1"
    argv = [a for a in argv if a != "--allow-root"]
    if argv and argv[0] in ("-h", "--help"):
        print(t(USAGE))
        return 0
    check_environment()

    from core.platform_manager import PlatformError, get_platform
    try:
        platform = get_platform()
    except PlatformError as exc:
        sys.exit(t("Sword cannot run here: {error}", error=exc))

    if argv and argv[0] == "--check":
        return print_check()
    if platform.name == "linux" and running_as_root() and not allow_root:
        sys.exit(t(ROOT_REFUSAL))
    if argv:
        print(t(USAGE))
        return 2

    from core import logger, ui
    from core.menu import show_main_menu
    from core.settings_manager import get_settings, pop_load_warning

    settings = get_settings()
    ui.apply_theme(settings["theme"])
    logger.configure_logging(settings["log_level"])
    logger.get_logger().info("Sword started on %s", platform.display_name)
    if platform.name == "linux" and running_as_root():
        ui.print_warning(t("Running as root (--allow-root): every command runs as root; per-command sudo prompts are bypassed."))
    ui.set_proxy_env()

    if settings["animations"]:
        ui.loading_animation(t("Starting Sword"), 1.5)
    warning = pop_load_warning()
    if warning:
        ui.print_warning(t(warning))
        ui.pause()

    modules = dict(MODULES)
    if platform.name == "linux":
        modules.update(LINUX_ONLY_MODULES)

    while True:
        try:
            choice = show_main_menu().strip()
        except (KeyboardInterrupt, EOFError):
            print("\n" + t("Goodbye."))
            return 0

        if choice in modules:
            try:
                run_module(choice, modules)
            except EOFError:
                print("\n" + t("Input closed - exiting."))
                return 0
        elif choice == "0":
            return 0
        else:
            try:
                ui.ask("Wrong choice. Press Enter...")
            except (KeyboardInterrupt, EOFError):
                print()


if __name__ == "__main__":
    sys.exit(main())
