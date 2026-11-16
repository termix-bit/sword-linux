"""Detect the platform (Termux or desktop Linux), the distribution and its package manager.

Pure functions plus one cached accessor, ``get_platform()``.  ``SWORD_PLATFORM=linux|termux``
overrides detection (useful for testing and for proot environments inside Termux).
"""
from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping, Optional, Sequence

OS_RELEASE_PATHS = (Path("/etc/os-release"), Path("/usr/lib/os-release"))


class PlatformError(RuntimeError):
    """Sword cannot run on this operating system."""


@dataclass(frozen=True)
class DistroInfo:
    id: str = "unknown"
    id_like: tuple = ()
    name: str = "Unknown Linux"
    version_id: str = ""
    family: str = "unknown"

    @property
    def label(self) -> str:
        if self.version_id and self.version_id not in self.name:
            return f"{self.name} {self.version_id}"
        return self.name


@dataclass(frozen=True)
class PackageManager:
    name: str  # apt | dnf | pacman | zypper | apk | ...
    binary: str
    supported: bool = True  # Sword's installer/hints know how to drive it

    def install_argv(self, packages: Sequence[str], assume_yes: bool = True) -> list:
        if self.name == "apt":
            return ["apt-get", "install", *(["-y"] if assume_yes else []), "--no-install-recommends", *packages]
        if self.name == "dnf":
            return ["dnf", "install", *(["-y"] if assume_yes else []), *packages]
        if self.name == "pacman":
            return ["pacman", "-S", "--needed", *(["--noconfirm"] if assume_yes else []), *packages]
        raise PlatformError(f"Package manager '{self.name}' is not supported by Sword's installer.")

    def install_hint(self, packages: Sequence[str]) -> str:
        pkgs = " ".join(packages)
        verbs = {"apt": "apt install", "dnf": "dnf install", "pacman": "pacman -S"}
        return f"sudo {verbs.get(self.name, self.name + ' install')} {pkgs}"


_FAMILIES = {
    "debian": {"debian", "ubuntu", "linuxmint", "mint", "pop", "kali", "raspbian", "elementary", "zorin",
               "parrot", "neon", "devuan", "deepin"},
    "fedora": {"fedora", "rhel", "centos", "rocky", "almalinux", "ol", "amzn", "nobara", "scientific"},
    "arch": {"arch", "archarm", "manjaro", "endeavouros", "garuda", "artix", "cachyos", "arcolinux"},
    "suse": {"opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles", "sled", "suse"},
    "alpine": {"alpine", "postmarketos"},
    "void": {"void"},
    "gentoo": {"gentoo", "funtoo"},
    "nixos": {"nixos"},
}
_FAMILY_MANAGER = {
    "debian": PackageManager("apt", "apt-get"),
    "fedora": PackageManager("dnf", "dnf"),
    "arch": PackageManager("pacman", "pacman"),
    "suse": PackageManager("zypper", "zypper", supported=False),
    "alpine": PackageManager("apk", "apk", supported=False),
    "void": PackageManager("xbps", "xbps-install", supported=False),
    "gentoo": PackageManager("portage", "emerge", supported=False),
    "nixos": PackageManager("nix", "nix-env", supported=False),
}
_PROBE_ORDER = ("debian", "fedora", "arch", "suse", "alpine", "void", "gentoo", "nixos")


def parse_os_release(text: str) -> dict:
    data = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        value = value.replace('\\"', '"').replace("\\\\", "\\").replace("\\$", "$").replace("\\`", "`")
        data[key.strip()] = value
    return data


def _family_of(distro_id: str, id_like: Sequence[str]) -> str:
    for token in (distro_id, *id_like):
        for family, ids in _FAMILIES.items():
            if token.lower() in ids:
                return family
    return "unknown"


def detect_distro(paths: Sequence[Path] = OS_RELEASE_PATHS) -> DistroInfo:
    for path in paths:
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError:  # try the next candidate; no file at all simply means 'unknown distribution'
            continue
        data = parse_os_release(text)
        distro_id = data.get("ID", "unknown").lower() or "unknown"
        id_like = tuple(data.get("ID_LIKE", "").lower().split())
        return DistroInfo(
            id=distro_id,
            id_like=id_like,
            name=data.get("PRETTY_NAME") or data.get("NAME") or "Unknown Linux",
            version_id=data.get("VERSION_ID", ""),
            family=_family_of(distro_id, id_like),
        )
    return DistroInfo()


def detect_package_manager(
    distro: DistroInfo, which: Callable[[str], Optional[str]] = shutil.which
) -> Optional[PackageManager]:
    expected = _FAMILY_MANAGER.get(distro.family)
    if expected and which(expected.binary):
        return expected
    for family in _PROBE_ORDER:  # unknown family, or expected binary missing: probe
        candidate = _FAMILY_MANAGER[family]
        if which(candidate.binary):
            return candidate
    return None


def detect_platform_name(env: Optional[Mapping[str, str]] = None, sys_platform: Optional[str] = None) -> str:
    env = os.environ if env is None else env
    override = env.get("SWORD_PLATFORM", "").strip().lower()
    if override:
        if override in ("termux", "linux"):
            return override
        raise PlatformError(f"Invalid SWORD_PLATFORM value {override!r} (use 'termux' or 'linux').")
    if env.get("TERMUX_VERSION") or env.get("PREFIX", "").startswith("/data/data/com.termux"):
        return "termux"
    plat = sys.platform if sys_platform is None else sys_platform
    if plat.startswith("linux"):
        return "linux"
    raise PlatformError(
        f"Unsupported operating system '{plat}'. Sword supports Linux and Android/Termux "
        "(set SWORD_PLATFORM=linux to override at your own risk)."
    )


def detect_platform(
    env: Optional[Mapping[str, str]] = None,
    sys_platform: Optional[str] = None,
    os_release_paths: Sequence[Path] = OS_RELEASE_PATHS,
    which: Callable[[str], Optional[str]] = shutil.which,
):
    name = detect_platform_name(env, sys_platform)
    if name == "termux":
        from platforms.termux import TermuxPlatform

        return TermuxPlatform()
    from platforms.linux import LinuxPlatform

    distro = detect_distro(os_release_paths)
    return LinuxPlatform(distro=distro, package_manager=detect_package_manager(distro, which))


_cached = None


def get_platform():
    global _cached
    if _cached is None:
        _cached = detect_platform()
    return _cached


def set_platform(platform) -> None:
    """Install *platform* as the active one (tests, or an explicit override)."""
    global _cached
    _cached = platform


def reset_platform_cache() -> None:
    set_platform(None)
