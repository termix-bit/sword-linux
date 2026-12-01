import sys

from core import executor, fsutil, paths, ui
from core.logger import save_report
from core.settings_manager import get_settings
from core.ui import clear, draw_menu, module_loading, print_error, print_info, print_warning

PLUGIN_WARNING = ("Plugins are ordinary Python programs. They run with YOUR user permissions and are NOT sandboxed: "
                  "a plugin can read, change or delete your files and use the network. Run only code you trust.")


def plugins_dir():
    return paths.plugins_dir()


def get_custom_scripts():
    directory = plugins_dir()
    fsutil.ensure_private_dir(directory)
    return sorted(f.name for f in directory.glob("*.py") if f.is_file() and not f.is_symlink())


def run_plugin(script_name):
    """Run one plugin; returns the ExecResult, or None if the path is not a valid plugin."""
    directory = plugins_dir().resolve()
    script_path = (directory / script_name).resolve()
    if script_path.suffix != ".py" or script_path.parent != directory or not script_path.is_file():
        return None
    settings = get_settings()
    return executor.run([sys.executable, str(script_path)], timeout=settings["command_timeout"],
                        max_output=settings["max_output_kb"] * 1024)


def custom_menu():
    module_loading("Custom Tools")
    while True:
        clear()
        scripts = get_custom_scripts()
        options = {}
        icons = {}
        if not scripts:
            options["1"] = "No scripts found in the plugins folder"
            icons["1"] = "X"
        else:
            for index, script in enumerate(scripts, 1):
                options[str(index)] = ui.safe(script)
                icons[str(index)] = "»"
        options["0"] = "Back to Main Menu"
        icons["0"] = "◀"

        draw_menu("CUSTOM TOOLS (Plugins)", options, icons)
        print_warning(PLUGIN_WARNING)

        if not scripts:
            ui.ask(f"Create a .py file inside {plugins_dir()} to see it here.\nPress Enter...")
            break

        choice = ui.ask("➤ Choose: ")

        if choice == "0":
            break
        elif choice.isdigit() and 1 <= int(choice) <= len(scripts):
            script_name = scripts[int(choice) - 1]
            if not ui.confirm(f"Run '{script_name}' with your user permissions?"):
                continue
            print_info(f"Executing {script_name}...")
            ui.say()
            result = run_plugin(script_name)
            if result is None:
                print_error("Invalid plugin path!")
                ui.ask("Press Enter...")
                continue
            ui.show_output(result.output)
            if result.timed_out:
                print_error(f"Script timed out ({int(get_settings()['command_timeout'])} seconds).")
            elif result.error:
                print_error(f"Error executing script: {result.output}")
            elif result.interrupted:
                print_warning("Script interrupted.")
            elif result.returncode != 0:
                print_error(f"Script exited with code {result.returncode}")
            print_info(f"Report saved: {save_report('Custom_Script', f'Script: {script_name}', result.output)}")
            ui.ask("\nPress Enter to continue...")
        else:
            ui.ask("Wrong choice. Press Enter...")
