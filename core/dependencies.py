"""Centralized dependency inventory, status and install planning (stdlib only).

``core.tools`` is the source of truth for executable names and package mappings;
this module adds the module mapping, installation source, architecture limits,
permission requirements and the status vocabulary used by the UI and installer.

CLI:
    python3 -m core.dependencies detect [manager]
    python3 -m core.dependencies check [manager] [--json]
    python3 -m core.dependencies plan <manager> <group> [--json]
    python3 -m core.dependencies packages <manager> <bootstrap|recommended|optional|bluetooth>
"""
from __future__ import annotations

import json
import platform
import sys
from typing import Sequence

from core import tools
from core.platform_manager import detect_distro, detect_package_manager

READY = "READY"
NOT_CONFIGURED = "INSTALLED BUT NOT CONFIGURED"
MISSING = "MISSING AND INSTALLABLE"
UNSUPPORTED = "UNSUPPORTED ON THIS OS/ARCHITECTURE"
NO_HARDWARE = "UNAVAILABLE (NO HARDWARE)"
PRIVILEGE = "UNAVAILABLE (REQUIRES PRIVILEGE)"
STATUSES = (READY, NOT_CONFIGURED, MISSING, UNSUPPORTED, NO_HARDWARE, PRIVILEGE)

PYTHON_DEPENDENCIES = {
    "core.ui (all menus and reports)": ("rich",),
    "tools/username_scanner.py (optional helper)": ("aiohttp",),
}

SYSTEM_DEPENDENCIES = {
    "core / network": ("ping", "dig", "nslookup", "traceroute", "ip"),
    "network (scans)": ("nmap", "hping3", "rustscan"),
    "web": ("curl", "dig", "nslookup", "sqlmap", "ffuf", "whatweb", "go", "ruby"),
    "osint": ("whois", "dig", "nslookup", "maigret"),
    "forensics": ("file", "strings", "xxd", "exiftool"),
    "reports": ("xdg-open",),
    "wireless (Wi-Fi)": ("ip", "iw", "nmcli", "nmap", "kismet"),
    "wireless (Bluetooth)": ("bluetoothctl", "rfkill", "service", "sv", "rc-service"),
    "system inspection": ("systemctl", "service", "sv", "rc-service", "sudo"),
    "settings (updates)": ("git",),
}

BOOTSTRAP_PACKAGES = {
    "apt": ("python3", "python3-venv", "python3-pip", "git"),
    "dnf": ("python3", "python3-pip", "git"),
    "pacman": ("python", "git"),
}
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


def machine_arch() -> str:
    """Normalized architecture used for release-asset selection."""
    value = platform.machine().strip().lower()
    return {"amd64": "x86_64", "arm64": "aarch64", "i386": "i686", "i686": "i686"}.get(value, value)


def adapters(sysfs_root: str = "/sys") -> list:
    """Names of Bluetooth adapters exposed by the kernel (empty = none/unavailable)."""
    import os

    try:
        return sorted(name for name in os.listdir(f"{sysfs_root}/class/bluetooth") if name.startswith("hci"))
    except OSError:
        return []


def detect(manager: str | None = None, which=None) -> dict:
    distro = detect_distro()
    found = detect_package_manager(distro, which) if manager is None else None
    pm = manager or (found.name if found else None)
    return {"id": distro.id, "name": distro.name, "family": distro.family,
            "manager": pm or "", "arch": machine_arch()}


def status(key: str, manager: str = "apt", *, hardware: bool = False, sysfs_root: str = "/sys") -> dict:
    """Classify one tool into one of ``STATUSES`` with an actionable hint."""
    spec = tools.get_spec(key)
    base = {
        "key": key, "group": spec.group, "module": ", ".join(spec.modules),
        "binaries": list(spec.binaries), "source": spec.source,
        "permissions": spec.permissions, "config": spec.config,
        "hint": tools.install_hint_for(spec, manager),
    }
    arch_ok = not spec.arch or machine_arch() in spec.arch
    if tools.is_available(key):
        if key == "kismet":
            state = NOT_CONFIGURED
            reason = "Installed; capture needs a monitor-mode adapter and CAP_NET_ADMIN/CAP_NET_RAW."
        elif hardware and key == "bluetoothctl" and not adapters(sysfs_root):
            state = NO_HARDWARE
            reason = "BlueZ is installed but no Bluetooth adapter is present."
        else:
            state = READY
            reason = "Executable is on PATH and usable."
    elif not arch_ok:
        state, reason = UNSUPPORTED, f"No {spec.source} build for architecture {machine_arch()}."
    elif spec.source in ("git", "official-release", "venv"):
        state = MISSING
        reason = f"Installed from {spec.source} source into Sword's virtualenv/tools directory."
    elif spec.source == "system" and not spec.packages.get(manager):
        state, reason = UNSUPPORTED, "Service manager is not part of this distribution's supported packages."
    elif spec.root_note and spec.group == "recommended":
        state, reason = PRIVILEGE, spec.root_note
    else:
        state, reason = MISSING, "Not installed; available from the distribution repository."
    return {**base, "status": state, "reason": reason}


def install_plan(manager: str, group: str) -> list:
    """Steps needed to satisfy a dependency group, in safe order.

    ``full`` is the normal installation: every toolbox utility of every advertised
    module, regardless of how hard it is to install. Support-only tools (init
    daemons, sudo) are detected but never installed by Sword.
    """
    if group not in ("full", "recommended", "optional"):
        raise ValueError(f"Unknown dependency group: {group}")
    plan = []
    for spec in tools.TOOLS:
        selected = spec.auto_install and spec.source != "system" if group == "full" else spec.group == group
        if not selected or tools.is_available(spec.key):
            continue
        state = status(spec.key, manager)
        if state["status"] in (UNSUPPORTED, NO_HARDWARE, NOT_CONFIGURED):
            continue
        if spec.source == "repository" and spec.packages.get(manager):
            method, packages = "repository", [spec.packages[manager]]
        elif spec.source == "venv":
            method, packages = "venv", [spec.key]
        elif spec.source == "git":
            method, packages = "git", [spec.key]
        elif spec.source == "official-release":
            method, packages = "official-release", [spec.key]
        else:
            method, packages = "manual", [spec.manual or spec.key]
        plan.append({"key": spec.key, "method": method, "packages": packages,
                     "arch_ok": not spec.arch or machine_arch() in spec.arch,
                     "hint": state["hint"]})
    return plan


def report(manager: str = "apt") -> dict:
    env = detect(manager)
    effective = env["manager"] or manager
    entries = [status(spec.key, effective, hardware=True) for spec in tools.TOOLS]
    missing = [entry["key"] for entry in entries if entry["status"] in (MISSING, PRIVILEGE)]
    return {
        "distribution": env,
        "python": {name: list(packages) for name, packages in PYTHON_DEPENDENCIES.items()},
        "modules": SYSTEM_DEPENDENCIES,
        "tools": entries,
        "missing": missing,
        "installable": install_plan(effective, "recommended") if group_report(effective) else [],
    }


def group_report(manager: str) -> bool:
    """True when at least one recommended dependency is missing (keeps report cheap)."""
    return any(not tools.is_available(spec.key) for spec in tools.TOOLS if spec.group == "recommended")


def packages(manager: str, group: str) -> list:
    if group == "bootstrap":
        return list(BOOTSTRAP_PACKAGES.get(manager, ()))
    if group == "bluetooth":
        return list(BLUETOOTH_PACKAGES.get(manager, ()))
    if group == "full":
        seen = []
        for step in install_plan(manager, "full"):
            for package in step["packages"]:
                if step["method"] == "repository" and package not in seen:
                    seen.append(package)
        return seen
    if group in ("recommended", "optional"):
        return tools.packages_for(manager, group)
    raise ValueError(f"Unknown dependency group: {group}")


def _cli(argv: Sequence[str]) -> int:
    command = argv[0] if argv else ""
    if command == "detect":
        print(json.dumps(detect(argv[1] if len(argv) > 1 else None), ensure_ascii=False))
        return 0
    if command == "check":
        manager = argv[1] if len(argv) > 1 and not argv[1].startswith("-") else "apt"
        data = report(manager)
        if "--json" in argv:
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            print(f"Distribution: {data['distribution']['name']} ({data['distribution']['family']})")
            print(f"Package manager: {data['distribution']['manager'] or 'none detected'}")
            for item in data["tools"]:
                print(f"  [{item['status']}] {item['key']} ({item['group']}) - {item['reason']}")
                if item["status"] != READY:
                    print(f"      install: {item['hint']}")
        return 0
    if command == "plan":
        if len(argv) < 3:
            print("usage: python3 -m core.dependencies plan <manager> <group> [--json]", file=sys.stderr)
            return 2
        try:
            plan = install_plan(argv[1], argv[2])
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print(json.dumps(plan, ensure_ascii=False, indent=2) if "--json" in argv else
              "\n".join(f"{item['method']}|{item['key']}|{','.join(item['packages'])}" for item in plan))
        return 0
    if command == "packages":
        if len(argv) < 3:
            print("usage: python3 -m core.dependencies packages <manager> <group>", file=sys.stderr)
            return 2
        try:
            print("\n".join(packages(argv[1], argv[2])))
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        return 0
    print("usage: python3 -m core.dependencies detect|check|plan|packages ...", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
