import json
import os
from html import escape

from rich.text import Text

from core import fsutil, paths, ui
from core.report_server import open_html_report
from core.ui import clear, console, draw_menu, module_loading, print_error, print_info, print_success


def get_reports():
    directory = fsutil.ensure_private_dir(paths.reports_dir())
    return sorted((f for f in os.listdir(directory) if f.endswith(".json")), reverse=True)


def delete_all_reports():
    report_dir = fsutil.ensure_private_dir(paths.reports_dir()).resolve()
    candidates = [p for p in report_dir.iterdir() if p.suffix.lower() in (".json", ".html")]
    if not candidates:
        print_error("No reports to delete.")
        ui.ask("Press Enter...")
        return

    confirm = ui.ask("Are you sure you want to DELETE ALL reports (JSON & HTML)? (y/n): ")
    if confirm.lower() == "y":
        for path in candidates:
            resolved = path.resolve()
            if resolved.parent == report_dir and resolved.is_file() and not path.is_symlink():
                resolved.unlink()
        print_success("All reports (JSON & HTML) deleted.")
    else:
        print("Cancelled.")
    ui.ask("Press Enter...")


def delete_single_report(report_name):
    confirm = ui.ask(f"Delete '{ui.sanitize(report_name)}'? (y/n): ")
    if confirm.lower() == "y":
        try:
            filepath = fsutil.safe_child(paths.reports_dir(), report_name)
        except ValueError as exc:
            print_error(f"Refusing to delete: {exc}")
            ui.ask("Press Enter...")
            return
        html_path = filepath.with_suffix(".html")
        for target in (filepath, html_path):
            if target.exists() and target.parent == filepath.parent:
                target.unlink()

        print_success(f"Report '{ui.sanitize(report_name)}' deleted.")
    else:
        print("Cancelled.")
    ui.ask("Press Enter...")


def generate_html(report_name, report_data):
    safe_module = escape(str(report_data.get('module', '')))
    safe_date = escape(str(report_data.get('date', '')))
    safe_command = escape(str(report_data.get('command', '')))
    safe_output = escape(str(report_data.get('output', '')))
    safe_data_block = ""
    if report_data.get("data") is not None:
        details = escape(json.dumps(report_data["data"], indent=2, ensure_ascii=False)[:200000])
        safe_data_block = f'\n        <h3>Details (structured data):</h3>\n        <div class="output">{details}</div>'

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sword Security Report - {safe_module}</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #121212; color: #e0e0e0; padding: 30px; margin: 0; }}
        .container {{ max-width: 900px; margin: auto; background-color: #1e1e1e; padding: 30px; border-radius: 10px; box-shadow: 0 4px 15px rgba(0,0,0,0.5); }}
        h1 {{ color: #00e5ff; border-bottom: 2px solid #00e5ff; padding-bottom: 10px; text-align: center; }}
        .meta {{ display: flex; justify-content: space-between; background-color: #2d2d2d; padding: 15px; border-radius: 8px; margin-bottom: 20px; font-size: 0.9em; }}
        .meta span {{ color: #bb86fc; font-weight: bold; }}
        .output {{ background-color: #000000; padding: 20px; border-radius: 8px; white-space: pre-wrap; font-family: 'Courier New', Courier, monospace; color: #4caf50; border-left: 4px solid #4caf50; overflow-x: auto; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>⚔️ Sword Security Report</h1>
        <div class="meta">
            <div><span>Module:</span> {safe_module}</div>
            <div><span>Date:</span> {safe_date}</div>
        </div>
        <div style="margin-bottom: 10px;"><span style="color: #bb86fc; font-weight: bold;">Command:</span> {safe_command}</div>
        <h3>Output:</h3>
        <div class="output">{safe_output}</div>{safe_data_block}
    </div>
</body>
</html>
    """
    html_filename = fsutil.safe_child(paths.reports_dir(), report_name).with_suffix(".html")
    fsutil.atomic_write_text(html_filename, html_content)
    return str(html_filename)


def reports_menu():
    module_loading("Reports")
    while True:
        clear()
        reports = get_reports()

        options = {}
        icons = {}

        if not reports:
            options["1"] = "No reports found."
            icons["1"] = "X"
        else:
            for index, report in enumerate(reports, 1):
                options[str(index)] = ui.safe(report)
                icons[str(index)] = "»"

        options["D"] = "Delete ALL reports"
        icons["D"] = "X"

        options["0"] = "Back to Main Menu"
        icons["0"] = "◀"

        draw_menu("SAVED REPORTS", options, icons)

        if not reports:
            ui.ask("Run a scan from any module to generate a report.\nPress Enter...")
            break

        choice = ui.ask("➤ Choose: ").upper()

        if choice == "0":
            break
        elif choice == "D":
            delete_all_reports()
        elif choice.isdigit() and 1 <= int(choice) <= len(reports):
            report_name = reports[int(choice) - 1]

            clear()
            print_info(f"Viewing: {ui.safe(report_name)}\n")
            try:
                report_path = fsutil.safe_child(paths.reports_dir(), report_name)
                with open(report_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if not isinstance(data, dict):
                    raise ValueError("report is not a JSON object")

                console.print("[heading]Module:[/heading]")
                console.print(Text(ui.sanitize(data.get("module", ""))))
                console.print("[heading]Date:[/heading]")
                console.print(Text(ui.sanitize(data.get("date", ""))))
                console.print("[heading]Command:[/heading]")
                console.print(Text(ui.sanitize(data.get("command", ""))))
                console.print("\n[success]Output:[/success]")
                console.print(Text(ui.sanitize(data.get("output", ""))))

                ui.say("\n[1] Open as HTML in Browser")
                ui.say("[2] Delete this report")
                ui.say("[0] Back")
                action = ui.ask("➤ Choose: ")

                if action == "1":
                    print_info("Generating HTML and opening in browser...")
                    html_path = generate_html(report_name, data)
                    open_html_report(html_path)
                    print_success("HTML Report opened!")
                    ui.ask("Press Enter...")
                elif action == "2":
                    delete_single_report(report_name)

            except (OSError, ValueError, RuntimeError, TimeoutError) as e:
                print_error(f"Error reading report: {e}")
                ui.ask("\nPress Enter...")
        else:
            ui.ask("Wrong choice. Press Enter...")
