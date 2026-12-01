import base64
import hashlib

from core import ui
from core.logger import save_report
from core.ui import clear, draw_menu, module_loading, print_error, print_info
from core.validators import validate_int_range

NOTICE = ("Educational tools: MD5 and SHA-1 are broken for security use; Base64, ROT13 and XOR are encodings/toy ciphers, "
          "not encryption. Use modern, reviewed cryptography for real protection.")
NOT_STORED = "(content not stored in reports: it may be sensitive)"


def hash_text(text):
    data = text.encode()
    return (f"MD5:    {hashlib.md5(data, usedforsecurity=False).hexdigest()}\n"  # nosec B324 - shown as a legacy demo
            f"SHA1:   {hashlib.sha1(data, usedforsecurity=False).hexdigest()}\n"  # nosec B324
            f"SHA256: {hashlib.sha256(data).hexdigest()}")


def rot13(text):
    result = ""
    for char in text:
        if char.isalpha() and char.isascii():
            base = ord('a') if char.islower() else ord('A')
            result += chr((ord(char) - base + 13) % 26 + base)
        else:
            result += char
    return result


def xor_hex(text, key):
    """XOR the UTF-8 bytes of *text* with a single-byte key (0-255); hex output."""
    return bytes(b ^ key for b in text.encode()).hex()


def decode_base64(text):
    """Strict Base64 decode; returns (text, is_binary_hex)."""
    raw = base64.b64decode(text.strip().encode(), validate=True)
    try:
        return raw.decode(), False
    except UnicodeDecodeError:
        return raw.hex(), True


def _save(name, command, output):
    print_info(f"Report saved: {save_report(name, command, output)}")


def crypto_menu():
    module_loading("Crypto Tools")
    ui.notice_once("crypto", NOTICE)
    while True:
        clear()
        options = {
            "1": "Hash Generator (MD5, SHA1, SHA256)",
            "2": "Base64 Encode",
            "3": "Base64 Decode",
            "4": "ROT13 Cipher",
            "5": "XOR Cipher",
            "0": "Back to Main Menu"
        }
        icons = {k: "»" for k in options}
        icons["0"] = "◀"

        draw_menu("CRYPTO TOOLS", options, icons)
        choice = ui.ask("➤ Choose: ")

        if choice == "1":
            text = ui.ask("Enter text: ")
            output = hash_text(text)
            ui.say("\n" + output, style="info")
            _save("Crypto_Hash", f"Hash of {len(text)} characters (input not stored)", output)
            ui.ask("\nPress Enter...")
        elif choice == "2":
            text = ui.ask("Enter text: ")
            output = base64.b64encode(text.encode()).decode()
            ui.say(f"\nBase64: {output}", style="info")
            _save("Crypto_Base64_Encode", f"Encode {len(text)} characters", NOT_STORED)
            ui.ask("\nPress Enter...")
        elif choice == "3":
            text = ui.ask("Enter Base64: ")
            try:
                output, binary = decode_base64(text)
                ui.say(f"\nDecoded{' (binary, shown as hex)' if binary else ''}: {output}", style="info")
                _save("Crypto_Base64_Decode", f"Decode {len(text)} characters", NOT_STORED)
            except ValueError:
                print_error("Invalid Base64 string!")
            ui.ask("\nPress Enter...")
        elif choice == "4":
            text = ui.ask("Enter text: ")
            ui.say(f"\nROT13: {rot13(text)}", style="info")
            _save("Crypto_ROT13", f"ROT13 of {len(text)} characters", NOT_STORED)
            ui.ask("\nPress Enter...")
        elif choice == "5":
            text = ui.ask("Enter text: ")
            try:
                key = validate_int_range(ui.ask("Enter key (integer 0-255): "), 0, 255)
            except ValueError:
                print_error("Key must be an integer between 0 and 255!")
            else:
                ui.say(f"\nXOR Hex: {xor_hex(text, key)}", style="info")
                _save("Crypto_XOR", f"XOR of {len(text)} characters with a single-byte key", NOT_STORED)
            ui.ask("\nPress Enter...")
        elif choice == "0":
            break
        else:
            ui.ask("Wrong choice. Press Enter...")
