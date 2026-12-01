"""Wi-Fi back-end for Termux: wraps the Termux:API ``termux-wifi-*`` commands."""
from __future__ import annotations

import json
from typing import Optional

from core import executor
from platforms.wifi import (
    AccessPoint,
    Capability,
    ScanResult,
    WifiBackend,
    WifiCapabilities,
    WifiConnection,
    WifiUnavailable,
    freq_to_channel,
    normalize_bssid,
    parse_security,
)


class TermuxApiError(Exception):
    """Termux:API failed; ``hint`` carries an optional follow-up tip for the user."""

    def __init__(self, message: str, hint: str = ""):
        super().__init__(message)
        self.message = message
        self.hint = hint


def call_api(command: str, timeout: float = 10, runner=executor.run):
    """Run a termux-* command and return its parsed JSON; raises TermuxApiError."""
    result = runner([command], timeout=timeout)
    if result.timed_out:
        raise TermuxApiError("Termux API timed out.")
    if result.error == "not-found":
        raise TermuxApiError(f"{command} not found. Install the Termux:API app and run: pkg install termux-api")
    try:
        return json.loads(result.output)
    except ValueError:
        text = result.output.strip().splitlines()
        raise TermuxApiError(f"Error: {text[0] if text else 'no output from ' + command}") from None


def _first(info):
    if isinstance(info, list) and info:
        return info[0]
    return info


def _to_int(value) -> Optional[int]:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def parse_scaninfo(data) -> list:
    """Raw ``termux-wifi-scaninfo`` JSON list -> AccessPoints (tolerates the key variants seen in the wild)."""
    aps = []
    for net in data if isinstance(data, list) else []:
        if not isinstance(net, dict):
            continue
        raw_bssid = net.get("BSSID") or net.get("bssid") or ""
        try:
            bssid = normalize_bssid(raw_bssid)
        except ValueError:
            bssid = str(raw_bssid)
        freq = _to_int(net.get("frequency") or net.get("freq") or net.get("frequency_mhz"))
        level = _to_int(net.get("level") or net.get("rssi"))
        aps.append(
            AccessPoint(
                ssid=str(net.get("SSID") or net.get("ssid") or ""),
                bssid=bssid,
                channel=freq_to_channel(freq),
                frequency_mhz=freq,
                signal_dbm=level,
                security=parse_security(str(net.get("capabilities") or "")) if net.get("capabilities") else parse_security("--"),
                source="termux-wifi-scaninfo",
            )
        )
    return aps


class TermuxWifiBackend(WifiBackend):
    name = "termux-api"

    def __init__(self, runner=executor.run):
        self._runner = runner

    def capabilities(self) -> WifiCapabilities:
        path = executor.find_executable("termux-wifi-scaninfo") or ""
        cap = Capability(bool(path), "" if path else "Termux:API not installed (pkg install termux-api)")
        return WifiCapabilities(tools={"termux-wifi-scaninfo": path}, interfaces=Capability(False, "Not exposed by Termux:API"),
                                scan=cap, connection=cap)

    def interfaces(self) -> list:
        return []

    def scan_raw(self):
        return call_api("termux-wifi-scaninfo", runner=self._runner)

    def connection_raw(self):
        return _first(call_api("termux-wifi-connectioninfo", runner=self._runner))

    def scan(self, interface=None, rescan: bool = True) -> ScanResult:
        try:
            data = self.scan_raw()
        except TermuxApiError as exc:
            raise WifiUnavailable(exc.message) from exc
        if isinstance(data, dict) and "error" in data:
            raise WifiUnavailable(f"API Error: {data['error']} (make sure GPS/Location is ON)")
        return ScanResult(tuple(parse_scaninfo(data)), source=self.name)

    def current_connection(self, interface=None) -> Optional[WifiConnection]:
        try:
            info = self.connection_raw()
        except TermuxApiError as exc:
            raise WifiUnavailable(exc.message) from exc
        if not isinstance(info, dict) or "error" in info:
            return None
        ip = str(info.get("ip") or info.get("IP") or "")
        ssid = str(info.get("SSID") or info.get("ssid") or "")
        bssid = str(info.get("BSSID") or info.get("bssid") or "")
        # B104 false positive: comparing the reported IP, never binding a socket.
        if ip in ("0.0.0.0", "Unknown"):  # nosec B104
            ip = ""
        return WifiConnection(ssid=ssid, bssid=bssid, ip=ip, source=self.name)
