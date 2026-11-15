"""Minimal observation history used to spot *changes* (new BSSID, BSSID change after reconnect).

Privacy by design: only the last connection and access points advertising a *trusted* SSID are
remembered - never a list of every neighbouring network.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Optional

from core import fsutil, paths

MAX_SSIDS = 100
MAX_BSSIDS = 32
STAMP = "%Y-%m-%d %H:%M:%S"


def state_file():
    return paths.wireless_dir() / "state.json"


def load() -> dict:
    """Previous state; an unreadable file simply means 'no history' (it is rewritten on the next record)."""
    try:
        data = json.loads(state_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"last_connection": None, "trusted_seen": {}}
    if not isinstance(data, dict):
        return {"last_connection": None, "trusted_seen": {}}
    seen = data.get("trusted_seen") if isinstance(data.get("trusted_seen"), dict) else {}
    last = data.get("last_connection") if isinstance(data.get("last_connection"), dict) else None
    return {"last_connection": last, "trusted_seen": seen}


def record(connection, aps, trusted: dict, now: Optional[datetime] = None) -> None:
    state = load()
    stamp = (now or datetime.now()).strftime(STAMP)
    if connection is not None and getattr(connection, "connected", False):
        state["last_connection"] = {
            "ssid": connection.ssid, "bssid": connection.bssid, "time": stamp,
            "security": connection.security.label if connection.security else "",
            "channel": connection.channel,
        }
    seen = state["trusted_seen"]
    for ap in aps:
        if ap.ssid in trusted and ap.ssid:
            entry = seen.setdefault(ap.ssid, {}).get(ap.bssid, {})
            seen[ap.ssid][ap.bssid] = {
                "first_seen": entry.get("first_seen", stamp), "last_seen": stamp, "channel": ap.channel,
                "security": ap.security.label, "signal": ap.signal_dbm,
            }
    for ssid in list(seen):
        if len(seen[ssid]) > MAX_BSSIDS:
            newest = sorted(seen[ssid].items(), key=lambda kv: kv[1].get("last_seen", ""), reverse=True)[:MAX_BSSIDS]
            seen[ssid] = dict(newest)
    if len(seen) > MAX_SSIDS:
        for ssid in sorted(seen, key=lambda s: max((v.get("last_seen", "") for v in seen[s].values()), default=""))[: len(seen) - MAX_SSIDS]:
            del seen[ssid]
    fsutil.ensure_private_dir(paths.wireless_dir())
    fsutil.atomic_write_text(state_file(), json.dumps(state, indent=2, ensure_ascii=False))


def clear() -> bool:
    try:
        state_file().unlink()
        return True
    except FileNotFoundError:
        return False
