"""Optional Kismet integration (passive monitoring is done by Kismet itself).

Sword never starts a capture, changes an interface mode or runs Kismet with privileges.
It can detect the installation, explain the setup, and read access points from a finished
Kismet log (``.kismet``, a SQLite file) so the same defensive analysis can be applied.

EXPERIMENTAL: the log reader follows the documented Kismet log layout but has only been
tested against hand-made fixtures, not logs produced by a real Kismet installation.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Optional

from core import executor
from core.validators import validate_file_path
from platforms.wifi import AccessPoint, freq_to_channel, normalize_bssid, parse_security

MAX_ROWS = 5000
MAX_BLOB = 1024 * 1024


def kismet_path() -> Optional[str]:
    return executor.find_executable("kismet")


def version() -> str:
    path = kismet_path()
    if not path:
        return ""
    result = executor.run([path, "--version"], timeout=10)
    lines = result.output.strip().splitlines()
    return lines[0].strip() if result.ok and lines else ""


GUIDANCE = """Kismet performs real passive monitoring (it listens in monitor mode and never transmits).

Sword does not start Kismet, switch your adapter into monitor mode or request root for it, because
that disconnects the adapter and needs special privileges. Do it yourself, on hardware you are
allowed to monitor:

  1. Check that your adapter/driver supports monitor mode (Sword > Wireless > Interfaces & hardware).
  2. Install Kismet from your distribution and follow its guide for capture-helper permissions:
     https://www.kismetwireless.net/docs/readme/installing/
  3. Start it as described there (typically: kismet -c <interface>), let it collect, then stop it.
  4. Back here, use 'Import a Kismet log' to run Sword's defensive analysis on the .kismet file.

Only monitor networks you own or are authorised to assess."""


def _get(data, *keys):
    for key in keys:
        if isinstance(data, dict) and key in data:
            data = data[key]
        else:
            return None
    return data


def _ap_from_row(devmac: str, blob) -> Optional[AccessPoint]:
    if isinstance(blob, bytes):
        if len(blob) > MAX_BLOB:
            return None
        blob = blob.decode("utf-8", errors="replace")
    if not isinstance(blob, str) or len(blob) > MAX_BLOB:
        return None
    try:
        data = json.loads(blob)
        bssid = normalize_bssid(devmac or data.get("kismet.device.base.macaddr", ""))
    except (ValueError, AttributeError):
        return None
    if not isinstance(data, dict):
        return None
    record = _get(data, "dot11.device", "dot11.device.last_beaconed_ssid_record") or {}
    ssid = record.get("dot11.advertisedssid.ssid") if isinstance(record, dict) else None
    if ssid is None:
        ssid = data.get("kismet.device.base.name") or ""
    crypt = (record.get("dot11.advertisedssid.crypt_string") if isinstance(record, dict) else None) or data.get("kismet.device.base.crypt") or ""
    freq_khz = data.get("kismet.device.base.frequency")
    freq = int(freq_khz // 1000) if isinstance(freq_khz, (int, float)) and freq_khz > 100000 else (int(freq_khz) if isinstance(freq_khz, (int, float)) else None)
    channel = data.get("kismet.device.base.channel")
    channel = int(channel) if isinstance(channel, str) and channel.isdigit() else (freq_to_channel(freq) if freq else None)
    signal = _get(data, "kismet.device.base.signal", "kismet.common.signal.last_signal")
    return AccessPoint(
        ssid=str(ssid)[:64] if ssid != bssid else "", bssid=bssid, channel=channel, frequency_mhz=freq,
        signal_dbm=int(signal) if isinstance(signal, (int, float)) else None, security=parse_security(str(crypt)),
        source="kismet-log",
    )


def read_kismet_log(path: str, limit: int = MAX_ROWS) -> list:
    """Access points recorded in a .kismet log. Raises ValueError with a user-facing message."""
    resolved = Path(validate_file_path(path))
    try:
        conn = sqlite3.connect(f"{resolved.as_uri()}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error as exc:
        raise ValueError(f"Cannot open the log: {exc}") from None
    try:
        rows = conn.execute("SELECT devmac, device FROM devices WHERE type = 'Wi-Fi AP' LIMIT ?", (int(limit),)).fetchall()
    except sqlite3.Error:
        raise ValueError("This does not look like a Kismet log (no usable 'devices' table).") from None
    finally:
        conn.close()
    aps = [ap for ap in (_ap_from_row(mac, blob) for mac, blob in rows) if ap is not None]
    return aps
