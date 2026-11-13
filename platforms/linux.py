"""Desktop Linux platform: XDG paths, xdg-open, iproute2-based network information."""
from __future__ import annotations

import ipaddress
import re
import socket
from pathlib import Path
from typing import Callable, Mapping, Optional, Sequence

from core import executor
from core.platform_manager import DistroInfo, PackageManager
from platforms.base import NetworkInfo, NetworkInfoUnavailable, NetworkInterface, PathLayout, Platform

_IFACE_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,14}$")


def _xdg(env: Mapping[str, str], variable: str, default: Path) -> Path:
    value = env.get(variable, "").strip()
    path = Path(value) if value else None
    # The XDG spec says relative paths are invalid and must be ignored.
    return path if path is not None and path.is_absolute() else default


def parse_ip_link(text: str) -> dict:
    """``ip -o link show`` -> {name: (state, mac, mtu)}"""
    links = {}
    for line in text.splitlines():
        head = re.match(r"^\d+:\s+([^:@\s]+)(?:@\S+)?:\s+<[^>]*>\s+mtu\s+(\d+).*?\bstate\s+(\S+)", line)
        if not head:
            continue
        mac = re.search(r"link/\S+\s+([0-9a-fA-F:]{17})", line)
        links[head.group(1)] = (head.group(3), mac.group(1).lower() if mac else "", int(head.group(2)))
    return links


def parse_ip_addr(text: str) -> dict:
    """``ip -o addr show`` -> {name: [cidr, ...]}"""
    addrs: dict = {}
    for line in text.splitlines():
        match = re.match(r"^\d+:\s+(\S+)\s+inet6?\s+(\S+)", line)
        if match:
            addrs.setdefault(match.group(1), []).append(match.group(2))
    return addrs


class LinuxPlatform(Platform):
    name = "linux"
    subtitle = "Linux Security Framework"

    def __init__(
        self,
        distro: Optional[DistroInfo] = None,
        package_manager: Optional[PackageManager] = None,
        runner: Optional[Callable] = None,
        which: Optional[Callable] = None,
        sysfs_root: str = "/sys",
    ):
        self.distro = distro or DistroInfo()
        self.package_manager = package_manager
        self._run = runner or executor.run
        self._which = which or executor.find_executable
        self._sys = Path(sysfs_root)
        self.display_name = f"Linux ({self.distro.label})"

    # -- filesystem (XDG Base Directory specification)
    def path_layout(self, env: Mapping[str, str], home: Path, project_dir: Path) -> PathLayout:
        config = _xdg(env, "XDG_CONFIG_HOME", home / ".config") / "sword"
        data = _xdg(env, "XDG_DATA_HOME", home / ".local" / "share") / "sword"
        cache = _xdg(env, "XDG_CACHE_HOME", home / ".cache") / "sword"
        state = _xdg(env, "XDG_STATE_HOME", home / ".local" / "state") / "sword"
        return PathLayout(
            config_dir=config, data_dir=data, cache_dir=cache, state_dir=state,
            settings_file=config / "settings.json", reports_dir=data / "reports",
            plugins_dir=data / "custom_scripts", wireless_dir=data / "wireless",
        )

    # -- browser
    def url_open_commands(self) -> Sequence[Sequence[str]]:
        return (("xdg-open",), ("gio", "open"), ("sensible-browser",), ("x-www-browser",))

    def graphical_session(self, env: Optional[Mapping[str, str]] = None) -> bool:
        import os

        env = os.environ if env is None else env
        return bool(env.get("DISPLAY") or env.get("WAYLAND_DISPLAY") or env.get("BROWSER"))

    # -- packages
    def install_hint(self, tool_key: str) -> str:
        from core import tools

        manager = self.package_manager.name if self.package_manager else ""
        try:
            spec = tools.get_spec(tool_key)
        except ValueError:
            return "Install it with your distribution's package manager"
        if manager in tools.MANAGERS:
            return tools.install_hint_for(spec, manager)
        return spec.manual or f"Install '{spec.binaries[0]}' with your distribution's package manager"

    def package_manager_label(self) -> str:
        if not self.package_manager:
            return "none detected"
        return self.package_manager.name + ("" if self.package_manager.supported else " (not supported by the installer)")

    # -- network
    def _exec(self, argv, timeout: float = 5):
        return self._run(argv, timeout=timeout, env=executor.PARSE_ENV)

    def _from_ip_route(self) -> Optional[NetworkInfo]:
        ip = self._which("ip")
        if not ip:
            return None
        route = self._exec([ip, "-4", "route", "get", "1.1.1.1"])
        if not route.ok:
            return None
        tokens = route.output.split()

        def after(key: str) -> str:
            return tokens[tokens.index(key) + 1] if key in tokens and tokens.index(key) + 1 < len(tokens) else ""

        iface, src, via = after("dev"), after("src"), after("via")
        try:
            ipaddress.IPv4Address(src)
        except ValueError:
            return None
        prefix = None
        if iface and _IFACE_OK.match(iface):
            addr = self._exec([ip, "-4", "-o", "addr", "show", "dev", iface])
            for match in re.finditer(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", addr.output if addr.ok else ""):
                if match.group(1) == src:
                    prefix = int(match.group(2))
        try:
            via = str(ipaddress.IPv4Address(via)) if via else ""
        except ValueError:
            via = ""
        return NetworkInfo(interface=iface, ipv4=src, prefix=prefix, gateway=via, source="ip route")

    @staticmethod
    def _from_socket() -> Optional[NetworkInfo]:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(("192.0.2.1", 9))  # UDP connect sends nothing; it only selects a route
                address = sock.getsockname()[0]
        except OSError:
            return None
        return NetworkInfo(ipv4=address, source="socket") if address and not address.startswith("0.") else None

    def network_info(self) -> NetworkInfo:
        info = self._from_ip_route() or self._from_socket()
        if info is None:
            raise NetworkInfoUnavailable("No active IPv4 connection detected.")
        return info

    def network_interfaces(self) -> list:
        ip = self._which("ip")
        links: dict = {}
        addrs: dict = {}
        if ip:
            link_result = self._exec([ip, "-o", "link", "show"])
            addr_result = self._exec([ip, "-o", "addr", "show"])
            links = parse_ip_link(link_result.output) if link_result.ok else {}
            addrs = parse_ip_addr(addr_result.output) if addr_result.ok else {}
        if not links:  # no iproute2: fall back to sysfs
            net = self._sys / "class" / "net"
            try:
                names = sorted(p.name for p in net.iterdir())
            except OSError:
                names = []
            for name in names:
                def read(file: str, _n=name) -> str:
                    try:
                        return (net / _n / file).read_text(encoding="utf-8", errors="replace").strip()
                    except OSError:
                        return ""

                mtu = read("mtu")
                links[name] = (read("operstate").upper(), read("address"), int(mtu) if mtu.isdigit() else None)
        result = []
        for name in sorted(links):
            state, mac, mtu = links[name]
            wireless = (self._sys / "class" / "net" / name / "wireless").is_dir()
            result.append(NetworkInterface(name, state, mac, mtu, tuple(addrs.get(name, ())), wireless))
        return result

    # -- wireless
    def wifi_backend(self):
        from platforms.linux_wifi import LinuxWifiBackend

        return LinuxWifiBackend(runner=self._run, which=self._which, sysfs_root=str(self._sys))
