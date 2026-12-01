"""Wireless menu of the Termux edition (behaviour and wording kept from the original).

Menu entries 4 and 5 are inherited prerequisite notices only; they perform no operation.
"""
from core import ui
from core.logger import get_logger, save_report
from core.platform_manager import get_platform
from core.runner import run_and_report
from core.ui import clear, draw_menu, module_loading, print_error, print_info, print_warning
from platforms.base import NetworkInfoUnavailable
from platforms.termux_wifi import TermuxApiError, TermuxWifiBackend


def run(cmd_list):
    return run_and_report("Wireless", cmd_list)


def scan_networks():
    print_info("Scanning nearby Wi-Fi networks...")
    try:
        data = TermuxWifiBackend().scan_raw()

        if isinstance(data, dict) and "error" in data:
            print_error(f"API Error: {data['error']}")
            print_warning("Make sure GPS/Location is ON.")

            ui.ask("\nPress Enter...")
            return

        if not isinstance(data, list):
            print_error("Unexpected output from Termux API.")

            ui.ask("\nPress Enter...")
            return

        if len(data) == 0:
            print_error("No networks found.")
            print_warning("Make sure GPS/Location is ON and try again.")
        else:
            ui.say(f"\nFound {len(data)} networks:\n", style="info")
            output = f"Found {len(data)} networks:\n\n"
            for net in data:
                if isinstance(net, dict):

                    ssid = net.get("SSID") or net.get("ssid") or "Hidden"
                    bssid = net.get("BSSID") or net.get("bssid") or "Unknown"
                    freq = net.get("frequency") or net.get("freq") or net.get("frequency_mhz") or 0
                    level = net.get("level") or net.get("rssi") or 0

                    ui.say(f"📶 SSID: {ssid}")
                    ui.say(f"   BSSID: {bssid}")
                    ui.say(f"   Frequency: {freq} MHz | Signal: {level} dBm\n")

                    output += f"SSID: {ssid}\nBSSID: {bssid}\nFrequency: {freq} MHz | Signal: {level} dBm\n\n"

            filename = save_report("Wireless_Scan", "termux-wifi-scaninfo", output)

            print_info(f"Report saved: {filename}")

    except TermuxApiError as e:
        print_error(e.message)

    except Exception as e:  # kept from the original: any API problem is reported, never fatal
        get_logger().exception("termux scan failed")
        print_error(f"Error: {e}")
    ui.ask("\nPress Enter to continue...")


def connection_info():
    print_info("Fetching current Wi-Fi connection info...")
    try:
        info = TermuxWifiBackend().connection_raw()

        if isinstance(info, dict) and "error" in info:
            print_error(f"Error: {info['error']}")
            ui.ask("\nPress Enter...")
            return

        ssid = info.get('SSID') or info.get('ssid') or 'Unknown'
        bssid = info.get('BSSID') or info.get('bssid') or 'Unknown'

        ip = info.get('ip') or info.get('IP') or 'Unknown'

        output = f"SSID: {ssid}\nBSSID: {bssid}\nIP Address: {ip}"

        ui.say("\n" + output, style="info")

        filename = save_report("Wireless_Connection", "termux-wifi-connectioninfo", output)

        print_info(f"Report saved: {filename}")
    except TermuxApiError as e:
        print_error(e.message)

    except Exception as e:  # kept from the original
        get_logger().exception("termux connection info failed")
        print_error(f"Error: {e}")
    ui.ask("\nPress Enter to continue...")


def scan_local_network():
    print_info("Scanning connected local network...")
    try:
        info = get_platform().network_info()
    except NetworkInfoUnavailable as e:
        message = str(e)
        print_error(message if message.startswith(("Error", "Not connected")) else f"Error: {message}")
        ui.ask("Press Enter...")
        return
    subnet = info.scan_target()
    print_info(f"Your subnet is {subnet}. Scanning with nmap...")
    run(["nmap", "-sn", subnet])


def wireless_menu():
    module_loading("Wireless Tools")
    clear()
    print_warning("IMPORTANT: Android Privacy Restrictions")
    ui.say("Android requires the following for Wi-Fi scanning to work:")
    ui.say("  1. GPS / Location must be TURNED ON.")
    ui.say("  2. 'Termux:API' app must have LOCATION permission.")
    ui.say("  3. The 'Termux:API' app must be installed from F-Droid.\n")
    print_info("If you see 'Hidden' or 'Unknown', check the above settings.")
    ui.ask("Press Enter to continue to the menu...")

    while True:
        clear()
        options = {
            "1": "Scan Nearby Wi-Fi Networks",
            "2": "Current Connection Info",
            "3": "Scan Local Network Devices (nmap)",
            "4": "Monitor Mode (Root Required) ⚠️",
            "5": "Deauth Attack (Root Required) ⚠️",

            "0": "Back to Main Menu"
        }
        icons = {k: "»" for k in options}
        icons["0"] = "◀"

        draw_menu("WIRELESS TOOLS", options, icons)

        choice = ui.ask("➤ Choose: ")

        if choice == "1":
            scan_networks()
        elif choice == "2":
            connection_info()
        elif choice == "3":
            scan_local_network()
        elif choice == "4":
            print_warning("Monitor Mode requires ROOT.")

            ui.ask("\nPress Enter...")
        elif choice == "5":
            print_warning("Deauth Attack requires Monitor Mode and ROOT.")

            ui.ask("\nPress Enter...")
        elif choice == "0":
            break
        else:
            ui.ask("Wrong choice. Press Enter...")
