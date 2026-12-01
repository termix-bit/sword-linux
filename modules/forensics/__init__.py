import hashlib
import os
import re
import stat

from core import tools, ui
from core.logger import save_report
from core.runner import run_and_report
from core.ui import clear, draw_menu, module_loading, print_error, print_info, print_success
from core.validators import validate_file_path

HEX_BYTES = 320
MAX_STRINGS_BYTES = 256 * 1024 * 1024  # pure-Python strings fallback reads at most this much
MAX_STRINGS_LINES = 20000
MAX_RUN = 1024 * 1024
MAGIC = (  # small built-in signature table, used only when `file` is not installed
    (b"\x7fELF", "ELF executable/library"), (b"MZ", "DOS/Windows executable (PE)"), (b"%PDF-", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"), (b"\xff\xd8\xff", "JPEG image"), (b"GIF8", "GIF image"), (b"PK\x03\x04", "ZIP archive (or OOXML/JAR/APK)"),
    (b"\x1f\x8b", "gzip compressed data"), (b"BZh", "bzip2 compressed data"), (b"\xfd7zXZ\x00", "XZ compressed data"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"), (b"Rar!\x1a\x07", "RAR archive"), (b"SQLite format 3\x00", "SQLite 3 database"),
    (b"#!", "script (shebang)"), (b"<?xml", "XML text"), (b"{", "possibly JSON text"),
)


def run(cmd_list):
    return run_and_report("Forensics", cmd_list)


def hexdump(data, offset=0):
    """xxd-style dump."""
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        lines.append(f"{offset + i:08x}: {hexpart:<47}  {''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)}")
    return "\n".join(lines)


def extract_strings(path, min_len=6):
    """Printable ASCII runs, streaming with size and line limits. Returns (lines, truncated)."""
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    trailing = re.compile(rb"[\x20-\x7e]*\Z")
    found, read, tail = [], 0, b""
    with open(path, "rb") as handle:
        while read < MAX_STRINGS_BYTES:
            block = handle.read(1024 * 1024)
            if not block:
                break
            read += len(block)
            data = tail + block
            keep_from = trailing.search(data).start()  # a run may continue in the next block, even if still short
            found.extend(m.group().decode("ascii") for m in pattern.finditer(data[:keep_from]))
            tail = data[keep_from:]
            while len(tail) > MAX_RUN:  # one endless printable run: emit pieces instead of growing memory
                found.append(tail[:MAX_RUN].decode("ascii"))
                tail = tail[MAX_RUN:]
            if len(found) >= MAX_STRINGS_LINES:
                return found[:MAX_STRINGS_LINES], True
    if len(tail) >= min_len:
        found.append(tail.decode("ascii"))
    return found, read >= MAX_STRINGS_BYTES


def identify_builtin(path):
    with open(path, "rb") as handle:
        head = handle.read(64)
    for signature, name in MAGIC:
        if head.startswith(signature):
            return name
    if head and all(32 <= b < 127 or b in (9, 10, 13) for b in head):
        return "ASCII text"
    return "data (unknown format)"


def validate_info(path):
    """Size, type, permissions, SHA-256 (streamed)."""
    st = os.stat(path)
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return "\n".join([f"Path: {path}", f"Size: {st.st_size} bytes", f"Permissions: {stat.filemode(st.st_mode)}",
                      f"Type (built-in signatures): {identify_builtin(path)}", f"SHA-256: {digest.hexdigest()}"])


def _builtin_report(name, command, text):
    ui.show_output(text)
    print_success(f"Report saved: {save_report('Forensics', command, text)}")
    ui.pause()


def forensics_menu():
    module_loading("Forensics Tools")
    while True:
        clear()
        options = {
            "1": "Identify File Type (file)",
            "2": "Extract Strings (strings)",
            "3": "Extract Metadata (exiftool)" + ui.tool_tag("exiftool"),
            "4": "Hex Dump (xxd - first 320 bytes)",
            "5": "File Validation (size, type, SHA-256)",
            "0": "Back to Main Menu"
        }
        icons = {k: "»" for k in options}
        icons["0"] = "◀"

        draw_menu("FORENSICS TOOLS", options, icons)
        choice = ui.ask("➤ Choose: ")

        try:
            if choice == "1":
                filepath = validate_file_path(ui.ask("Enter full path to file: "))
                if tools.is_available("file"):
                    run(["file", "--", filepath])
                else:
                    print_info("'file' is not installed; using built-in signature check.")
                    _builtin_report("type", f"builtin identify {filepath}", f"{filepath}: {identify_builtin(filepath)}")
            elif choice == "2":
                filepath = validate_file_path(ui.ask("Enter full path to file: "))
                if tools.is_available("strings"):
                    run(["strings", "-n", "6", "--", filepath])
                else:
                    print_info("'strings' is not installed; using built-in extractor.")
                    lines, truncated = extract_strings(filepath)
                    _builtin_report("strings", f"builtin strings -n 6 {filepath}",
                                    "\n".join(lines) + ("\n[output truncated]" if truncated else ""))
            elif choice == "3":
                filepath = validate_file_path(ui.ask("Enter full path to file: "))
                run(["exiftool", "--", filepath])
            elif choice == "4":
                filepath = validate_file_path(ui.ask("Enter full path to file: "))
                if tools.is_available("xxd"):
                    run(["xxd", "-l", str(HEX_BYTES), filepath])
                else:
                    print_info("'xxd' is not installed; using built-in hex dump.")
                    with open(filepath, "rb") as handle:
                        data = handle.read(HEX_BYTES)
                    _builtin_report("hex", f"builtin hexdump -n {HEX_BYTES} {filepath}", hexdump(data))
            elif choice == "5":
                filepath = validate_file_path(ui.ask("Enter full path to file: "))
                _builtin_report("validate", f"validate {filepath}", validate_info(filepath))
            elif choice == "0":
                break
            else:
                ui.ask("Wrong choice. Press Enter...")
        except (ValueError, OSError) as e:
            print_error(f"Invalid file: {e}")
            ui.ask("Press Enter...")
