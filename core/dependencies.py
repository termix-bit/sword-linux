"""Centralized dependency map and status reporting for the Linux edition.

Standard library only: the installer calls this module with the system Python before
Sword's virtualenv (and its pip dependencies) exist. ``core.tools`` remains the single
source of truth for external tools; this module adds the module mapping, Python package
mapping and the user-facing status vocabulary used by the UI.

CLI (used by installers/install-linux.sh and by hand):
    python3 -m core.dependencies detect [manager]
    python3 -m core.dependencies check [manager] [--json]
    python3 -m core.dependencies packages [manager] [bootstrap|recommended|optional|bluetooth]
"""
from __future__ import annotations

import json
import sys
from typing import Sequence

from core import tools
from core.platform_manager import detect_distro, detect_package_manager

READY = "READY"
MISSING = "MISSING DEPENDENCY"
UNAVAILABLE = "UNAVAILABLE"
PRIVILEGE = "REQUIRES PRIVILEGE"
STATUSES = (READY, MISSING, UNAVAILABLE, PRIVILEGE)

# Python packages: installed into the project virtualenv only (never sudo pip).
PYTHON_DEPENDENCIES = {
    "core.ui (all menus and reports)": ("rich",),
    "tools/username_scanner.py (optional helper)": ("aiohttp",),
}

# External tools used by each module. Optional entries degrade gracefully.
SYSTEM_DEPENDENCIES = {
    "core / network": ("ping", "dig", "nslookup", "traceroute", "ip"),
    "network (scans)": ("nmap", "hping3", "rustscan"),
    "web": ("curl", "dig", "nslookup", "sqlmap", "ffuf", "whatweb"),
    "osint": ("whois", "dig", "nslookup", "maigret"),
    "forensics": ("file", "strings", "xxd", "exiftool"),
    "reports": ("xdg-open",),
    "wireless (Wi-Fi)": ("ip", "iw", "nmcli", "nmap", "kismet"),
    "wireless (Bluetooth)": ("bluetoothctl", "rfkill"),
    "system inspection": ("systemctl", "sudo"),
    "settings (updates)": ("git",),
}

# Packages needed before Sword can be installed and used at all.
BOOTSTRAP_PACKAGES = {
    "apt": ("python3", "python3-venv", "python3-pip", "git"),
    "dnf": ("python3", "python3-pip", "git"),
    "pacman": ("python", "git"),
}
# Focused Bluetooth install (never enables services or changes radio state).
BLUETOOTH_PACKAGES = {
    "apt": ("bluez", "util-linux"),
    "dnf": ("bluez", "util-linux"),
    "pacman": ("bluez", "bluez-utils", "util-linux"),
}

MANUAL_INSTALL = {
    "python": {
        "apt": "sudo apt install python3 python3-venv python3-pip git",
        "dnf": "sudo dnf install python3 python3-pip git",
        "pacman": "sudo pacman -S python git",
    },
    "bluetooth": {
        "apt": "sudo apt install bluez util-linux",
        "dnf": "sudo dnf install bluez util-linux",
        "pacman": "sudo pacman -S bluez bluez-utils util-linux",
    },
}


def detect(manager: str | None = None, which=None) -> dict:
    """Detected distribution/family and package manager (never executes shell text)."""
    distro = detect_distro()
    found = detect_package_manager(distro, which) if manager is None else None
    pm = manager or (found.name if found else None)
    return {"id": distro.id, "name": distro.name, "family": distro.family, "manager": pm or ""}


def status(key: str, manager: str = "apt") -> dict:
    """One tool's readiness: READY, MISSING DEPENDENCY, or REQUIRES PRIVILEGE."""
    spec = tools.get_spec(key)
    if tools.is_available(key):
        state = READY
    elif spec.root_note and spec.group == "recommended":
        state = PRIVILEGE
    else:
        state = MISSING
    return {"key": key, "status": state, "group": spec.group,
            "detail": spec.description, "hint": tools.install_hint_for(spec, manager)}


def report(manager: str = "apt") -> dict:
    """Structured dependency report for the installer and ``--check`` diagnostics."""
    env = detect(manager)
    effective = env["manager"] or manager
    entries = [status(spec.key, effective) for spec in tools.TOOLS]
    missing = [entry["key"] for entry in entries
               if entry["status"] != READY and entry["group"] == "recommended"]
    return {
        "distribution": env,
        "python": {name: list(packages) for name, packages in PYTHON_DEPENDENCIES.items()},
        "tools": entries,
        "missing_recommended": missing,
    }


def packages(manager: str, group: str) -> list:
    if group == "bootstrap":
        return list(BOOTSTRAP_PACKAGES.get(manager, ()))
    if group == "bluetooth":
        return list(BLUETOOTH_PACKAGES.get(manager, ()))
    if group in ("recommended", "optional"):
        return tools.packages_for(manager, group)
    raise ValueError(f"Unknown dependency group: {group}")


def _cli(argv: Sequence[str]) -> int:
    command = argv[0] if argv else ""
    if command == "detect":
        print(json.dumps(detect(argv[1] if len(argv) > 1 else None), ensure_ascii=False))
        return 0
    if command == "check":
        data = report(argv[1] if len(argv) > 1 and not argv[1].startswith("-") else "apt")
        if "--json" in argv:
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            print(f"Distribution: {data['distribution']['name']} ({data['distribution']['family']})")
            print(f"Package manager: {data['distribution']['manager'] or 'none detected'}")
            for item in data["tools"]:
                print(f"  [{item['status']}] {item['key']} ({item['group']}): {item['detail']}")
                if item["status"] != READY:
                    print(f"      install: {item['hint']}")
        return 0
    if command == "packages":
        if len(argv) < 3:
            print("usage: python3 -m core.dependencies packages <manager> <bootstrap|recommended|optional|bluetooth>",
                  file=sys.stderr)
            return 2
        try:
            print("\n".join(packages(argv[1], argv[2])))
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        return 0
    print("usage: python3 -m core.dependencies detect|check|packages ...", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
