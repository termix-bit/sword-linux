"""User-approved ("trusted") access points: the baseline for rogue-AP detection.

Nothing is ever trusted automatically; entries are only added after the user confirms.
Stored as owner-only JSON in the wireless data directory.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from core import fsutil, paths
from platforms.wifi import AccessPoint, normalize_bssid

SCHEMA = 1
MAX_NETWORKS = 500
MAX_APS_PER_NETWORK = 64


@dataclass(frozen=True)
class TrustedAP:
    bssid: str
    security: str
    rank: int
    channel: Optional[int] = None
    band: str = ""

    def to_dict(self) -> dict:
        return {"bssid": self.bssid, "security": self.security, "rank": self.rank, "channel": self.channel, "band": self.band}


@dataclass(frozen=True)
class TrustedNetwork:
    ssid: str
    aps: Tuple[TrustedAP, ...]
    added: str = ""
    note: str = ""

    @property
    def bssids(self) -> frozenset:
        return frozenset(a.bssid for a in self.aps)

    @property
    def min_rank(self) -> int:
        ranks = [a.rank for a in self.aps if a.rank >= 0]
        return min(ranks) if ranks else -1

    def ap(self, bssid: str) -> Optional[TrustedAP]:
        return next((a for a in self.aps if a.bssid == bssid), None)

    def to_dict(self) -> dict:
        return {"ssid": self.ssid, "aps": [a.to_dict() for a in self.aps], "added": self.added, "note": self.note}


def trusted_file():
    return paths.wireless_dir() / "trusted_aps.json"


def _validate_ssid(ssid: str) -> str:
    if not isinstance(ssid, str) or not ssid:
        raise ValueError("Hidden networks cannot be trusted (there is no name to compare)")
    if "\0" in ssid or len(ssid.encode("utf-8")) > 32:
        raise ValueError("Invalid SSID (at most 32 bytes)")
    return ssid


def _parse_network(entry) -> TrustedNetwork:
    if not isinstance(entry, dict):
        raise ValueError("entry is not an object")
    ssid = _validate_ssid(entry.get("ssid"))
    raw_aps = entry.get("aps")
    if not isinstance(raw_aps, list) or not raw_aps or len(raw_aps) > MAX_APS_PER_NETWORK:
        raise ValueError("no valid access points")
    aps = []
    for raw in raw_aps:
        if not isinstance(raw, dict):
            raise ValueError("bad access point")
        rank = raw.get("rank", -1)
        channel = raw.get("channel")
        if not isinstance(rank, int) or isinstance(rank, bool) or not -1 <= rank <= 6:
            raise ValueError("bad security rank")
        if channel is not None and (not isinstance(channel, int) or isinstance(channel, bool) or not 0 < channel < 300):
            raise ValueError("bad channel")
        aps.append(TrustedAP(normalize_bssid(raw.get("bssid", "")), str(raw.get("security", ""))[:30], rank, channel, str(raw.get("band", ""))[:10]))
    note = str(entry.get("note", ""))[:120]
    return TrustedNetwork(ssid, tuple(aps), str(entry.get("added", ""))[:20], note)


def load() -> Tuple[List[TrustedNetwork], List[str]]:
    """(networks, problems). Bad entries are skipped and reported, never half-trusted."""
    path = trusted_file()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return [], []
    except (OSError, ValueError) as exc:
        return [], [f"{path.name} is unreadable ({exc.__class__.__name__}); no trusted networks loaded"]
    entries = data.get("networks") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        return [], [f"{path.name} has an unexpected format; no trusted networks loaded"]
    networks, problems, seen = [], [], set()
    for index, entry in enumerate(entries[:MAX_NETWORKS], 1):
        try:
            network = _parse_network(entry)
            if network.ssid in seen:
                raise ValueError("duplicate SSID")
            seen.add(network.ssid)
            networks.append(network)
        except (ValueError, TypeError) as exc:
            problems.append(f"trusted entry #{index} skipped: {exc}")
    return networks, problems


def save(networks) -> None:
    fsutil.ensure_private_dir(paths.wireless_dir())
    payload = {"schema": SCHEMA, "networks": [n.to_dict() for n in networks]}
    fsutil.atomic_write_text(trusted_file(), json.dumps(payload, indent=2, ensure_ascii=False))


def as_map(networks) -> Dict[str, TrustedNetwork]:
    return {n.ssid: n for n in networks}


def trust_ap(ap: AccessPoint, note: str = "", now: Optional[datetime] = None) -> TrustedNetwork:
    """Add *ap* to the trusted list (merging into an existing network of the same SSID)."""
    _validate_ssid(ap.ssid)
    entry = TrustedAP(ap.bssid, ap.security.label, ap.security.rank, ap.channel, ap.band)
    networks, _ = load()
    stamp = (now or datetime.now()).strftime("%Y-%m-%d %H:%M")
    updated, result = [], None
    for network in networks:
        if network.ssid == ap.ssid:
            aps = [a for a in network.aps if a.bssid != entry.bssid] + [entry]
            if len(aps) > MAX_APS_PER_NETWORK:
                raise ValueError("Too many access points for this network")
            result = TrustedNetwork(network.ssid, tuple(aps), network.added, (note or network.note)[:120])
            updated.append(result)
        else:
            updated.append(network)
    if result is None:
        if len(networks) >= MAX_NETWORKS:
            raise ValueError("Too many trusted networks")
        result = TrustedNetwork(ap.ssid, (entry,), stamp, note[:120])
        updated.append(result)
    save(updated)
    return result


def untrust(ssid: str, bssid: Optional[str] = None) -> bool:
    """Remove a whole network, or a single BSSID of it. True if something was removed."""
    networks, _ = load()
    wanted = normalize_bssid(bssid) if bssid else None
    changed, kept = False, []
    for network in networks:
        if network.ssid != ssid:
            kept.append(network)
        elif wanted is None:
            changed = True
        else:
            remaining = tuple(a for a in network.aps if a.bssid != wanted)
            if len(remaining) != len(network.aps):
                changed = True
            if remaining:
                kept.append(TrustedNetwork(network.ssid, remaining, network.added, network.note))
    if changed:
        save(kept)
    return changed
