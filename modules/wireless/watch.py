"""Watch mode: periodic *observation* of nearby access points, reporting only what changes.

Uses the same scans as the normal scan command (the adapter's normal active scan through
NetworkManager/iw); nothing is injected, spoofed or captured. For true passive monitor-mode
capture use Kismet.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional

from modules.wireless import detect
from modules.wireless.detect import CONFIDENCE_ORDER
from platforms.wifi import WifiUnavailable

MIN_INTERVAL = 10
MAX_ITERATIONS = 360


@dataclass(frozen=True)
class WatchEvent:
    time: str
    kind: str  # NEW_BSSID | GONE_BSSID | SECURITY_CHANGED | CHANNEL_CHANGED | ASSESSMENT | ERROR
    ssid: str
    bssid: str
    detail: str

    def text(self) -> str:
        who = f"{self.ssid} {self.bssid}".strip()
        return f"{self.time}  {self.kind:<17} {who}  {self.detail}".rstrip()

    def to_dict(self) -> dict:
        return {"time": self.time, "kind": self.kind, "ssid": self.ssid, "bssid": self.bssid, "detail": self.detail}


@dataclass
class WatchResult:
    events: List[WatchEvent] = field(default_factory=list)
    scans: int = 0
    interrupted: bool = False


def diff_scans(previous: Dict[str, object], current, watched: set, stamp: str) -> List[WatchEvent]:
    """Changes between two scans, limited to the watched SSIDs."""
    events = []
    now_map = {ap.bssid: ap for ap in current if ap.ssid in watched}
    for bssid, ap in now_map.items():
        old = previous.get(bssid)
        if old is None:
            events.append(WatchEvent(stamp, "NEW_BSSID", ap.ssid, bssid, f"appeared on channel {ap.channel or '?'} with {ap.security.label}"))
            continue
        if ap.security.known and old.security.known and ap.security.label != old.security.label:
            events.append(WatchEvent(stamp, "SECURITY_CHANGED", ap.ssid, bssid, f"{old.security.label} -> {ap.security.label}"))
        if ap.channel and old.channel and ap.channel != old.channel:
            events.append(WatchEvent(stamp, "CHANNEL_CHANGED", ap.ssid, bssid, f"channel {old.channel} -> {ap.channel}"))
    for bssid, old in previous.items():
        if bssid not in now_map:
            events.append(WatchEvent(stamp, "GONE_BSSID", old.ssid, bssid, "no longer visible"))
    return events


def watch(backend, trusted: dict, iterations: int, interval: float, *, interface: Optional[str] = None,
          history_state: Optional[dict] = None, sleep: Callable[[float], None] = time.sleep,
          clock: Callable[[], datetime] = datetime.now, emit: Callable[[WatchEvent], None] = lambda event: None) -> WatchResult:
    """Scan *iterations* times, *interval* seconds apart; emit/collect change events. Ctrl+C stops cleanly."""
    if not MIN_INTERVAL <= interval <= 3600 or not 1 <= iterations <= MAX_ITERATIONS:
        raise ValueError(f"interval must be {MIN_INTERVAL}-3600 s and iterations 1-{MAX_ITERATIONS}")
    result = WatchResult()
    previous: Optional[Dict[str, object]] = None
    levels: Dict[str, int] = {}

    def add(event: WatchEvent) -> None:
        result.events.append(event)
        emit(event)

    try:
        for index in range(iterations):
            stamp = clock().strftime("%H:%M:%S")
            try:
                scan = backend.scan(interface, rescan=True)
                connection = backend.current_connection(interface)
            except WifiUnavailable as exc:
                add(WatchEvent(stamp, "ERROR", "", "", str(exc)))
                break
            result.scans += 1
            connected_ssid = connection.ssid if connection is not None and connection.connected else ""
            watched = set(trusted) | ({connected_ssid} if connected_ssid else set())
            if previous is not None:
                for event in diff_scans(previous, scan.aps, watched, stamp):
                    add(event)
            previous = {ap.bssid: ap for ap in scan.aps if ap.ssid in watched}
            assessment = detect.analyze(scan.aps, connection, trusted, history_state, clock())
            for item in assessment.flagged("low"):
                level = CONFIDENCE_ORDER[item.confidence]
                if level > levels.get(item.ap.bssid, 0):
                    codes = ", ".join(sorted({i.code for i in item.indicators if i.points > 0}))
                    add(WatchEvent(stamp, "ASSESSMENT", item.ap.ssid, item.ap.bssid, f"{item.confidence} confidence: {codes}"))
                levels[item.ap.bssid] = max(level, levels.get(item.ap.bssid, 0))
            if index < iterations - 1:
                sleep(interval)
    except KeyboardInterrupt:
        result.interrupted = True
    return result
