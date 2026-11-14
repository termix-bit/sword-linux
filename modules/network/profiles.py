"""Nmap scan profiles: built-in presets plus user-defined ones.

A profile is *structured data*, never free-form arguments, so a custom profile can only
ever produce a fixed set of well-known nmap options (no scripts beyond the default set,
no output files, no arbitrary flags).
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Optional

from core import fsutil, paths
from core.validators import validate_port_spec

SCAN_TYPES = ("ping", "connect", "syn", "udp")
PORT_KEYWORDS = ("fast", "top100", "top1000", "all")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,39}$")


@dataclass(frozen=True)
class ScanProfile:
    name: str
    description: str = ""
    scan_type: str = "connect"  # ping | connect | syn | udp
    ports: str = "top1000"  # fast | top100 | top1000 | all | "22,80,8000-8100"
    timing: int = 3  # nmap -T0 .. -T5
    service_version: bool = False
    default_scripts: bool = False
    os_detection: bool = False
    skip_ping: bool = False
    open_only: bool = False
    builtin: bool = False

    @property
    def requires_root(self) -> bool:
        return self.scan_type in ("syn", "udp") or self.os_detection

    def validate(self) -> "ScanProfile":
        if not _NAME_RE.match(self.name):
            raise ValueError("Profile name: 1-40 letters, digits, space, '.', '_' or '-'")
        if len(self.description) > 120 or any(ord(c) < 32 for c in self.description):
            raise ValueError("Description: at most 120 printable characters")
        if self.scan_type not in SCAN_TYPES:
            raise ValueError(f"Scan type must be one of: {', '.join(SCAN_TYPES)}")
        if self.ports not in PORT_KEYWORDS:
            validate_port_spec(self.ports)
        if not isinstance(self.timing, int) or isinstance(self.timing, bool) or not 0 <= self.timing <= 5:
            raise ValueError("Timing must be 0-5")
        for flag in ("service_version", "default_scripts", "os_detection", "skip_ping", "open_only"):
            if not isinstance(getattr(self, flag), bool):
                raise ValueError(f"{flag} must be true or false")
        return self

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("builtin")
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "ScanProfile":
        if not isinstance(data, dict):
            raise ValueError("Profile must be an object")
        allowed = {"name", "description", "scan_type", "ports", "timing", "service_version",
                   "default_scripts", "os_detection", "skip_ping", "open_only"}
        return cls(**{k: v for k, v in data.items() if k in allowed}).validate()


BUILTIN_PROFILES = (
    ScanProfile("Ping sweep", "Host discovery only (nmap -sn)", scan_type="ping", builtin=True),
    ScanProfile("Quick", "Top 100 ports, open only", ports="fast", timing=4, open_only=True, builtin=True),
    ScanProfile("Default", "Top 1000 ports with service versions", service_version=True, builtin=True),
    ScanProfile("Thorough", "All ports, versions and default scripts (slow)", ports="all",
                service_version=True, default_scripts=True, builtin=True),
    ScanProfile("SYN stealth", "SYN scan of top 1000 ports (needs root)", scan_type="syn", timing=2, builtin=True),
    ScanProfile("UDP top 100", "UDP scan of the 100 most common ports (needs root)", scan_type="udp",
                ports="top100", builtin=True),
)


def build_nmap_args(profile: ScanProfile, target: str) -> list:
    """argv for *profile* against an already validated *target*."""
    profile.validate()
    args = ["nmap", {"ping": "-sn", "connect": "-sT", "syn": "-sS", "udp": "-sU"}[profile.scan_type]]
    if profile.scan_type != "ping":
        if profile.ports == "fast":
            args.append("-F")
        elif profile.ports == "top100":
            args += ["--top-ports", "100"]
        elif profile.ports == "all":
            args.append("-p-")
        elif profile.ports != "top1000":
            args += ["-p", profile.ports]
        if profile.service_version:
            args.append("-sV")
        if profile.default_scripts:
            args.append("-sC")
        if profile.os_detection:
            args.append("-O")
    if profile.skip_ping:
        args.append("-Pn")
    if profile.open_only:
        args.append("--open")
    args += [f"-T{profile.timing}", target]
    return args


def profiles_file():
    return paths.config_dir() / "scan_profiles.json"


def load_custom_profiles() -> tuple:
    """(profiles, problems): invalid entries are skipped and reported, never silently trusted."""
    path = profiles_file()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return [], []
    except (OSError, ValueError) as exc:
        return [], [f"{path.name} is unreadable ({exc.__class__.__name__}); custom profiles ignored"]
    profiles, problems = [], []
    entries = data.get("profiles") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        return [], [f"{path.name} has an unexpected format; custom profiles ignored"]
    reserved = {p.name.lower() for p in BUILTIN_PROFILES}
    for index, entry in enumerate(entries, 1):
        try:
            profile = ScanProfile.from_dict(entry)
            if profile.name.lower() in reserved:
                raise ValueError("name is reserved for a built-in profile")
            profiles.append(profile)
        except (ValueError, TypeError) as exc:
            problems.append(f"custom profile #{index} skipped: {exc}")
    return profiles, problems


def save_custom_profiles(profiles) -> None:
    fsutil.ensure_private_dir(paths.config_dir())
    payload = {"schema": 1, "profiles": [p.to_dict() for p in profiles]}
    fsutil.atomic_write_text(profiles_file(), json.dumps(payload, indent=2))


def add_custom_profile(profile: ScanProfile) -> None:
    profile.validate()
    if profile.name.lower() in {p.name.lower() for p in BUILTIN_PROFILES}:
        raise ValueError("That name is reserved for a built-in profile")
    existing, _ = load_custom_profiles()
    existing = [p for p in existing if p.name.lower() != profile.name.lower()]
    save_custom_profiles(existing + [profile])


def delete_custom_profile(name: str) -> bool:
    existing, _ = load_custom_profiles()
    kept = [p for p in existing if p.name.lower() != name.lower()]
    if len(kept) == len(existing):
        return False
    save_custom_profiles(kept)
    return True


def all_profiles() -> tuple:
    custom, problems = load_custom_profiles()
    return list(BUILTIN_PROFILES) + custom, problems
