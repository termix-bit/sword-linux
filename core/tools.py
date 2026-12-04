"""Registry of the external programs Sword can drive, with per-package-manager install hints.

Standard library only (the installer runs ``python3 -m core.tools`` before any
dependency is installed).  Package names are best-effort per distribution; a wrong
name only means an *optional* tool is reported as not installed.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from typing import Mapping, Optional, Sequence

from core import executor

MANAGERS = ("apt", "dnf", "pacman", "pkg")


@dataclass(frozen=True, eq=False)
class ToolSpec:
    key: str
    binaries: tuple
    description: str
    modules: tuple
    group: str = "optional"  # "recommended" (installed by default) or "optional"
    packages: Mapping = field(default_factory=dict)  # package manager -> package name(s)
    auto_install: bool = True  # False: never installed automatically (side effects / not packaged)
    root_note: str = ""
    manual: str = ""
    extra_paths: tuple = ()  # ((path, interpreter), ...); interpreter "python" = sys.executable
    # Installation metadata used by the dependency checker and installer.
    source: str = "repository"       # repository | official-release | git | venv | system
    arch: tuple = ()                 # supported machine architectures; empty = all
    permissions: str = ""            # extra privilege/capability needed for advanced use
    config: str = ""                 # post-install configuration that may be required


def _pk(apt="", dnf="", pacman="", pkg=""):
    return {k: v for k, v in (("apt", apt), ("dnf", dnf), ("pacman", pacman), ("pkg", pkg)) if v}


TOOLS: tuple = (
    ToolSpec("nmap", ("nmap",), "Port scanner / host discovery", ("network",), "recommended",
             _pk("nmap", "nmap", "nmap", "nmap"), root_note="SYN/UDP scans and OS detection need root"),
    ToolSpec("ping", ("ping",), "ICMP echo", ("network",), "recommended",
             _pk("iputils-ping", "iputils", "iputils", "inetutils")),
    ToolSpec("traceroute", ("traceroute", "tracepath"), "Route tracing", ("network",), "recommended",
             _pk("traceroute", "traceroute", "traceroute", "traceroute")),
    ToolSpec("dig", ("dig",), "DNS lookups", ("network", "osint", "web"), "recommended",
             _pk("dnsutils", "bind-utils", "bind", "dnsutils")),
    ToolSpec("nslookup", ("nslookup",), "DNS lookups", ("network", "osint", "web"), "recommended",
             _pk("dnsutils", "bind-utils", "bind", "dnsutils")),
    ToolSpec("whois", ("whois",), "WHOIS lookups", ("network", "osint"), "recommended",
             _pk("whois", "whois", "whois", "whois")),
    ToolSpec("curl", ("curl",), "HTTP requests / header inspection", ("web", "osint"), "recommended",
             _pk("curl", "curl", "curl", "curl")),
    ToolSpec("ip", ("ip",), "Interface / route information", ("network", "wireless"), "recommended",
             _pk("iproute2", "iproute", "iproute2")),
    ToolSpec("file", ("file",), "File type identification", ("forensics",), "recommended",
             _pk("file", "file", "file", "file")),
    ToolSpec("strings", ("strings",), "Printable string extraction (built-in fallback exists)", ("forensics",),
             "recommended", _pk("binutils", "binutils", "binutils", "binutils")),
    ToolSpec("xxd", ("xxd",), "Hex dump (built-in fallback exists)", ("forensics",), "recommended",
             _pk("xxd", "vim-common", "", "xxd")),
    ToolSpec("xdg-open", ("xdg-open",), "Open reports in the browser", ("reports",), "recommended",
             _pk("xdg-utils", "xdg-utils", "xdg-utils")),
    ToolSpec("iw", ("iw",), "Wi-Fi hardware / scan details", ("wireless",), "recommended",
             _pk("iw", "iw", "iw")),
    ToolSpec("hping3", ("hping3",), "Packet crafting / SYN probes", ("network",), "optional",
             _pk("hping3", "hping3", "hping"), root_note="Needs root (raw sockets)",
             permissions="CAP_NET_RAW / root for raw packets"),
    ToolSpec("rustscan", ("rustscan",), "Fast port scanner", ("network",), "optional", {},
             source="official-release", arch=("x86_64", "aarch64"),
             manual="cargo install rustscan  (or a release from https://github.com/RustScan/RustScan/releases)",
             config="Installed binary is placed in the Sword virtualenv/bin directory"),
    ToolSpec("sqlmap", ("sqlmap",), "SQL injection testing", ("web",), "optional",
             _pk("sqlmap", "sqlmap", "sqlmap"), extra_paths=(("~/sqlmap/sqlmap.py", "python"),),
             source="git", manual="git clone --depth 1 https://github.com/sqlmapproject/sqlmap ~/sqlmap",
             config="Cloned into ~/sqlmap; run with the Sword virtualenv interpreter"),
    ToolSpec("ffuf", ("ffuf",), "Content discovery", ("web",), "optional",
             _pk("ffuf", "", "ffuf"), source="official-release", arch=("x86_64", "aarch64"),
             manual="go install github.com/ffuf/ffuf/v2@latest"),
    ToolSpec("whatweb", ("whatweb",), "Web technology fingerprinting", ("web",), "optional",
             _pk("whatweb"), extra_paths=(("~/WhatWeb/whatweb", "ruby"),), source="git",
             manual="git clone https://github.com/urbanadventurer/WhatWeb ~/WhatWeb  (needs ruby)",
             config="Ruby interpreter required for the cloned source"),
    ToolSpec("exiftool", ("exiftool",), "Metadata extraction", ("forensics",), "optional",
             _pk("libimage-exiftool-perl", "perl-Image-ExifTool", "perl-image-exiftool", "exiftool"),
             source="repository"),
    ToolSpec("maigret", ("maigret",), "Username search", ("osint",), "optional", {},
             source="venv",
             manual="pip install maigret  (inside Sword's virtual environment)",
             config="Installed only into Sword's virtualenv; never with sudo pip"),
    ToolSpec("git", ("git",), "Update check / update", ("settings",), "optional",
             _pk("git", "git", "git", "git")),
    ToolSpec("nmcli", ("nmcli",), "NetworkManager Wi-Fi control (scan, connection info)", ("wireless",),
             "optional", _pk("network-manager", "NetworkManager", "networkmanager"),
             manual="Install NetworkManager only if your system uses it; Sword never installs it automatically",
             config="Requires a running NetworkManager service (not started by Sword)"),
    ToolSpec("kismet", ("kismet",), "Passive Wi-Fi monitoring (optional)", ("wireless",), "optional",
             _pk("kismet", "kismet", "kismet"),
             permissions="CAP_NET_ADMIN / CAP_NET_RAW or root for capture; monitor-mode capable adapter",
             manual="See https://www.kismetwireless.net/docs/readme/installing/",
             config="Capture requires a monitor-mode capable adapter; Sword never changes interface modes"),
    ToolSpec("bluetoothctl", ("bluetoothctl",), "BlueZ Bluetooth inspection (read-only)", ("wireless",), "optional",
             _pk("bluez", "bluez", "bluez-utils", "bluez"),
             manual="Install bluez (bluez-utils on Arch/Fedora); no service changes are made by Sword",
             config="Requires a Bluetooth adapter and a running bluetoothd service"),
    ToolSpec("rfkill", ("rfkill",), "Read radio block state (Bluetooth / Wi-Fi; no root to read)", ("wireless",),
             "recommended", _pk("util-linux", "util-linux", "util-linux", "util-linux"),
             manual="Usually part of util-linux; unblocking (never automatic) needs root"),
    ToolSpec("systemctl", ("systemctl",), "systemd service inspection", ("system",), "optional", {}, auto_install=False,
             manual="Part of systemd; not available on non-systemd systems"),
    ToolSpec("service", ("service",), "SysVinit service inspection/start", ("wireless", "system"), "optional",
             _pk("sysvinit-utils", "", ""), source="system", auto_install=False,
             manual="Part of SysVinit; unavailable on systemd-only systems"),
    ToolSpec("sv", ("sv",), "runit service inspection/start (antiX)", ("wireless", "system"), "optional",
             _pk("runit", "runit", "runit"), source="system", auto_install=False,
             manual="Install runit; Bluetooth service must exist in /etc/sv/bluetooth"),
    ToolSpec("rc-service", ("rc-service",), "OpenRC service inspection/start", ("wireless", "system"), "optional",
             _pk("", "", "openrc"), source="system", auto_install=False, manual="Part of OpenRC"),
    ToolSpec("go", ("go",), "Go toolchain (ffuf fallback installer)", ("web",), "optional",
             _pk("golang-go", "golang", "go"), source="repository", manual="Install Go from your distribution"),
    ToolSpec("cargo", ("cargo",), "Rust toolchain (rustscan fallback installer)", ("network",), "optional",
             _pk("cargo", "cargo", "cargo"), source="repository", manual="Install Rust via rustup or your distribution"),
    ToolSpec("ruby", ("ruby",), "Ruby interpreter (WhatWeb source install)", ("web",), "optional",
             _pk("ruby", "ruby", "ruby"), source="repository", manual="Install Ruby from your distribution"),
    ToolSpec("sudo", ("sudo",), "Per-command privilege elevation", ("network", "wireless"), "optional", {},
             auto_install=False, manual="Install sudo with your distribution's package manager"),
)

_BY_KEY = {spec.key: spec for spec in TOOLS}


def get_spec(key: str) -> ToolSpec:
    try:
        return _BY_KEY[key]
    except KeyError:
        raise ValueError(f"Unknown tool: {key}") from None


def key_for_binary(name: str) -> Optional[str]:
    base = os.path.basename(name or "")
    for spec in TOOLS:
        if base in spec.binaries:
            return spec.key
    return None


def resolve_command(key: str) -> Optional[list]:
    """argv prefix that runs the tool (e.g. ['/usr/bin/nmap'] or [python, '~/sqlmap/sqlmap.py']), or None."""
    spec = get_spec(key)
    for binary in spec.binaries:
        path = executor.find_executable(binary)
        if path:
            return [path]
    for raw_path, interpreter in spec.extra_paths:
        path = os.path.expanduser(raw_path)
        if os.path.isfile(path):
            if interpreter == "python":
                return [sys.executable, path]
            runner = executor.find_executable(interpreter)
            if runner:
                return [runner, path]
    return None


def find_tool(key: str) -> Optional[str]:
    """Path of the tool's main executable/script, or None when unavailable."""
    command = resolve_command(key)
    return command[-1] if command else None


def is_available(key: str) -> bool:
    return resolve_command(key) is not None


def install_hint_for(spec: ToolSpec, manager: str) -> str:
    package = spec.packages.get(manager, "")
    if package:
        if manager == "pkg":
            return f"pkg install {package}"
        verb = {"apt": "apt install", "dnf": "dnf install", "pacman": "pacman -S"}.get(manager, "install")
        return f"sudo {verb} {package}"
    return spec.manual or "Install it with your distribution's package manager"


def packages_for(manager: str, group: str, auto_only: bool = True) -> list:
    """Unique package names for *group* under *manager* (order preserved)."""
    seen: list = []
    for spec in TOOLS:
        if spec.group != group or (auto_only and not spec.auto_install):
            continue
        package = spec.packages.get(manager, "")
        if package and package not in seen:
            seen.append(package)
    return seen


@dataclass(frozen=True)
class ToolStatus:
    key: str
    available: bool
    path: str
    group: str
    description: str
    hint: str


def status(key: str, manager: str = "apt") -> ToolStatus:
    spec = get_spec(key)
    path = find_tool(key) or ""
    return ToolStatus(key, bool(path), path, spec.group, spec.description, "" if path else install_hint_for(spec, manager))


def all_status(manager: str = "apt") -> list:
    return [status(spec.key, manager) for spec in TOOLS]


def _cli(argv: Sequence[str]) -> int:
    """Used by installers/install-linux.sh:  python3 -m core.tools packages <apt|dnf|pacman> <group> | check [manager]"""
    if len(argv) >= 3 and argv[0] == "packages":
        manager, group = argv[1], argv[2]
        if manager not in MANAGERS or group not in ("recommended", "optional"):
            print("usage: python3 -m core.tools packages <apt|dnf|pacman|pkg> <recommended|optional>", file=sys.stderr)
            return 2
        print("\n".join(packages_for(manager, group)))
        return 0
    if argv and argv[0] == "check":
        manager = argv[1] if len(argv) > 1 else "apt"
        width = max(len(spec.key) for spec in TOOLS)
        for item in all_status(manager):
            if item.available:
                mark = "READY"
            elif item.group == "recommended" and get_spec(item.key).root_note:
                mark = "REQUIRES PRIVILEGE"
            elif item.group == "recommended":
                mark = "MISSING DEPENDENCY"
            else:
                mark = "UNAVAILABLE"
            where = item.path or item.hint
            print(f"  [{mark:<18}] {item.key:<{width}}  ({item.group:<11}) {where}")
        return 0
    print("usage: python3 -m core.tools packages <manager> <group> | check [manager]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
