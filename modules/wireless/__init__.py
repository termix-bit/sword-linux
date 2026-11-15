"""Wireless Tools: dispatches to the Termux (Termux:API) or Linux (nmcli/iw) implementation."""
from core.platform_manager import get_platform


def wireless_menu():
    if get_platform().name == "termux":
        from modules.wireless.termux_menu import wireless_menu as menu
    else:
        from modules.wireless.linux_menu import wireless_menu as menu
    menu()
