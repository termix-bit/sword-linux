"""Platform abstraction base classes and small shared data types."""
from __future__ import annotations

import ipaddress
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional, Sequence


@dataclass(frozen=True)
class PathLayout:
    """Where Sword keeps its files on a given platform."""

    config_dir: Path
    data_dir: Path
    cache_dir: Path
    state_dir: Path
    settings_file: Path
    reports_dir: Path
    plugins_dir: Path
    wireless_dir: Path
    legacy: bool = False  # True for the original project-relative Termux layout


@dataclass(frozen=True)
class OpenResult:
    """Outcome of trying to open a URL in the user's browser."""

    ok: bool
    method: str = ""
    message: str = ""


class NetworkInfoUnavailable(Exception):
    """The primary network attachment could not be determined (message is user-facing)."""


@dataclass(frozen=True)
class NetworkInfo:
    """The machine's primary IPv4 attachment, as far as it can be determined."""

    interface: str = ""
    ipv4: str = ""
    prefix: Optional[int] = None
    gateway: str = ""
    ssid: str = ""
    source: str = ""

    @property
    def network(self) -> str:
        """CIDR of the attached network ('' if unknown)."""
        if not self.ipv4 or self.prefix is None:
            return ""
        try:
            return str(ipaddress.ip_network(f"{self.ipv4}/{self.prefix}", strict=False))
        except ValueError:
            return ""

    def scan_target(self, default_prefix: int = 24) -> str:
        """Subnet to scan: the real one when known, else '<ip>/24' like the original code."""
        if not self.ipv4:
            return ""
        if self.prefix is not None:
            return self.network
        try:
            return str(ipaddress.ip_network(f"{self.ipv4}/{default_prefix}", strict=False))
        except ValueError:
            return ""


@dataclass(frozen=True)
class NetworkInterface:
    name: str
    state: str = ""
    mac: str = ""
    mtu: Optional[int] = None
    addresses: tuple = ()
    wireless: bool = False


class Platform(ABC):
    """One supported runtime environment (Termux, desktop Linux)."""

    name: str = "base"
    display_name: str = "Unknown"
    subtitle: str = "Security Framework"

    # ---- filesystem ------------------------------------------------------
    @abstractmethod
    def path_layout(self, env: Mapping[str, str], home: Path, project_dir: Path) -> PathLayout:
        """Default file locations (before SWORD_*_DIR overrides)."""

    # ---- opening URLs ----------------------------------------------------
    @abstractmethod
    def url_open_commands(self) -> Sequence[Sequence[str]]:
        """Candidate launcher commands, best first, e.g. (('xdg-open',), ('gio', 'open'))."""

    def graphical_session(self, env: Optional[Mapping[str, str]] = None) -> bool:
        """Whether launching a browser can plausibly work. Termux/Android always can."""
        return True

    def open_url(self, url: str, env: Optional[Mapping[str, str]] = None) -> OpenResult:
        """Open an http(s) URL in the user's browser; never raises."""
        import shutil

        from core import executor

        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            return OpenResult(False, "", "Only http(s) URLs can be opened.")
        if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in url):
            return OpenResult(False, "", "URL contains whitespace or control characters.")
        if not self.graphical_session(env):
            return OpenResult(
                False, "", "No graphical session detected (DISPLAY / WAYLAND_DISPLAY / BROWSER unset)."
            )
        attempts = []
        for command in self.url_open_commands():
            exe = shutil.which(command[0])
            if not exe:
                continue
            argv = [exe, *command[1:], url]
            result = executor.launch(argv, timeout=15)
            if result.ok:
                return OpenResult(True, " ".join(command))
            detail = (result.output or "").strip().splitlines()
            attempts.append(f"{command[0]}: {detail[-1] if detail else result.error or 'failed'}")
        if not attempts:
            names = ", ".join(c[0] for c in self.url_open_commands())
            return OpenResult(False, "", f"No browser launcher found (looked for: {names}).")
        return OpenResult(False, "", "; ".join(attempts))

    # ---- packages / tools -----------------------------------------------
    @abstractmethod
    def install_hint(self, tool_key: str) -> str:
        """A human-readable way to install the tool on this platform."""

    @abstractmethod
    def package_manager_label(self) -> str:
        """Short label such as 'apt' or 'pkg' ('none detected' when unknown)."""

    # ---- privileges ------------------------------------------------------
    def is_root(self) -> bool:
        geteuid = getattr(os, "geteuid", None)
        return bool(geteuid and geteuid() == 0)

    # ---- network ---------------------------------------------------------
    @abstractmethod
    def network_info(self) -> NetworkInfo:
        """Primary IPv4 attachment; raises NetworkInfoUnavailable with a user-facing message."""

    def network_interfaces(self) -> list:
        """All network interfaces (empty list when unsupported)."""
        return []

    # ---- wireless --------------------------------------------------------
    @abstractmethod
    def wifi_backend(self):
        """A ``platforms.wifi.WifiBackend`` for this platform, or None."""

    # ---- diagnostics -----------------------------------------------------
    def describe(self) -> dict:
        return {
            "platform": self.display_name,
            "package manager": self.package_manager_label(),
            "running as root": "yes" if self.is_root() else "no",
        }
