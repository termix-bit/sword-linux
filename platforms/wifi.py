"""Wi-Fi data model and back-end interface shared by every platform."""
from __future__ import annotations

import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional, Tuple

_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def normalize_bssid(value: str) -> str:
    """Lower-case, colon-separated MAC address; ValueError when malformed."""
    text = str(value).strip().lower().replace("-", ":")
    if not _MAC_RE.match(text):
        raise ValueError(f"Invalid BSSID/MAC address: {value!r}")
    return text


def is_locally_administered(bssid: str) -> bool:
    """True when the 'locally administered' bit is set (virtual / randomised / mesh interfaces)."""
    return bool(int(bssid.split(":")[0], 16) & 0x02)


def freq_to_channel(freq: Optional[int]) -> Optional[int]:
    if not freq:
        return None
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if freq == 2484:
        return 14
    if 5160 <= freq <= 5885:
        return (freq - 5000) // 5
    if 5955 <= freq <= 7115:
        return (freq - 5950) // 5
    return None


def band_of(freq: Optional[int]) -> str:
    if not freq:
        return ""
    if 2400 <= freq < 2500:
        return "2.4 GHz"
    if 5100 <= freq < 5900:
        return "5 GHz"
    if 5925 <= freq <= 7125:
        return "6 GHz"
    return ""


def percent_to_dbm(percent: int) -> int:
    """NetworkManager's signal percentage -> approximate dBm (inverse of its own mapping)."""
    percent = max(0, min(100, int(percent)))
    return int(round(percent / 2 - 100))


@dataclass(frozen=True)
class Security:
    label: str  # OPEN, OWE, WEP, WPA, WPA/WPA2, WPA2, WPA2/WPA3, WPA3 (+ "-Enterprise")
    rank: int  # 0 open ... 6 WPA3; -1 unknown
    enterprise: bool = False
    tkip: bool = False  # TKIP is the only pairwise cipher (weak)
    raw: str = ""

    def __str__(self) -> str:
        return self.label

    @property
    def is_open(self) -> bool:
        return self.rank == 0

    @property
    def known(self) -> bool:
        return self.rank >= 0


OPEN = Security("OPEN", 0)


def parse_security(raw: str, tkip: bool = False) -> Security:
    """Normalise NetworkManager ('WPA2 WPA3', '--', '802.1X') or Android ('[RSN-PSK-CCMP]') descriptors."""
    text = (raw or "").strip()
    upper = text.upper()
    if upper in ("", "--", "NONE", "OPEN", "(NONE)"):
        return Security("OPEN", 0, raw=text)
    enterprise = "802.1X" in upper or "EAP" in upper
    wep = "WEP" in upper
    wpa1 = bool(re.search(r"\bWPA1?\b", upper))
    sae = "SAE" in upper or "WPA3" in upper
    wpa2 = "WPA2" in upper or ("RSN" in upper and not ("SAE" in upper and "PSK" not in upper))
    owe = "OWE" in upper
    tkip = tkip or ("TKIP" in upper and "CCMP" not in upper)
    present = (wpa1, wpa2, sae)
    if wep and not any(present):
        base, rank = "WEP", 1
    elif owe and not any(present):
        base, rank = "OWE", 1
    elif present == (True, False, False):
        base, rank = "WPA", 2
    elif present == (True, True, False):
        base, rank = "WPA/WPA2", 3
    elif present == (False, True, False):
        base, rank = "WPA2", 4
    elif present == (False, True, True):
        base, rank = "WPA2/WPA3", 5
    elif present == (False, False, True):
        base, rank = "WPA3", 6
    elif wpa1 and sae:
        base, rank = "WPA/WPA3", 2
    elif enterprise:
        base, rank = "802.1X", 4
    else:
        return Security(text[:24] or "UNKNOWN", -1, raw=text)
    if enterprise and base != "802.1X":
        base += "-Enterprise"
    return Security(base, rank, enterprise, tkip, text)


@dataclass(frozen=True)
class AccessPoint:
    ssid: str  # "" when hidden
    bssid: str
    channel: Optional[int] = None
    frequency_mhz: Optional[int] = None
    signal_dbm: Optional[int] = None
    security: Security = OPEN
    in_use: bool = False
    interface: str = ""
    mode: str = ""
    source: str = ""

    @property
    def hidden(self) -> bool:
        return not self.ssid

    @property
    def band(self) -> str:
        return band_of(self.frequency_mhz)

    def to_dict(self) -> dict:
        return {
            "ssid": self.ssid,
            "bssid": self.bssid,
            "channel": self.channel,
            "frequency_mhz": self.frequency_mhz,
            "band": self.band,
            "signal_dbm": self.signal_dbm,
            "security": self.security.label,
            "in_use": self.in_use,
            "interface": self.interface,
        }


@dataclass(frozen=True)
class WifiConnection:
    interface: str = ""
    ssid: str = ""
    bssid: str = ""
    frequency_mhz: Optional[int] = None
    channel: Optional[int] = None
    signal_dbm: Optional[int] = None
    security: Optional[Security] = None
    ip: str = ""
    bitrate: str = ""
    source: str = ""

    @property
    def connected(self) -> bool:
        return bool(self.ssid or self.bssid)

    def to_dict(self) -> dict:
        return {
            "interface": self.interface,
            "ssid": self.ssid,
            "bssid": self.bssid,
            "frequency_mhz": self.frequency_mhz,
            "band": band_of(self.frequency_mhz),
            "channel": self.channel,
            "signal_dbm": self.signal_dbm,
            "security": self.security.label if self.security else "",
            "ip": self.ip,
            "bitrate": self.bitrate,
        }


@dataclass(frozen=True)
class WifiInterface:
    name: str
    phy: str = ""
    mode: str = ""
    mac: str = ""
    ssid: str = ""
    driver: str = ""
    supported_modes: Tuple[str, ...] = ()
    bands: Tuple[str, ...] = ()
    soft_blocked: Optional[bool] = None
    hard_blocked: Optional[bool] = None

    @property
    def supports_monitor(self) -> Optional[bool]:
        """None when the driver capabilities could not be read."""
        if not self.supported_modes:
            return None
        return "monitor" in self.supported_modes

    @property
    def supports_ap(self) -> Optional[bool]:
        if not self.supported_modes:
            return None
        return "AP" in self.supported_modes

    @property
    def blocked(self) -> bool:
        return bool(self.soft_blocked or self.hard_blocked)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "phy": self.phy,
            "mode": self.mode,
            "mac": self.mac,
            "driver": self.driver,
            "supported_modes": list(self.supported_modes),
            "bands": list(self.bands),
            "soft_blocked": self.soft_blocked,
            "hard_blocked": self.hard_blocked,
        }


@dataclass(frozen=True)
class Capability:
    available: bool
    reason: str = ""  # why it is unavailable, or a caveat


@dataclass(frozen=True)
class WifiCapabilities:
    tools: dict = field(default_factory=dict)  # tool name -> path or ""
    interfaces: Capability = Capability(False, "not checked")
    scan: Capability = Capability(False, "not checked")
    connection: Capability = Capability(False, "not checked")


@dataclass(frozen=True)
class ScanResult:
    aps: Tuple[AccessPoint, ...] = ()
    interface: str = ""
    source: str = ""
    warnings: Tuple[str, ...] = ()
    stale: bool = False  # cached results, not a fresh scan
    timestamp: float = field(default_factory=time.time)


class WifiUnavailable(Exception):
    """A Wi-Fi operation cannot be performed; the message is user-facing (reason + what to do)."""


class WifiRadioDisabled(WifiUnavailable):
    """The Wi-Fi radio is switched off; falling back to another scan method would only hide that."""


class WifiBackend(ABC):
    name = "base"

    @abstractmethod
    def capabilities(self) -> WifiCapabilities: ...

    @abstractmethod
    def interfaces(self) -> list: ...

    @abstractmethod
    def scan(self, interface: Optional[str] = None, rescan: bool = True) -> ScanResult: ...

    @abstractmethod
    def current_connection(self, interface: Optional[str] = None) -> Optional[WifiConnection]: ...
