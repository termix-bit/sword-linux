"""Defensive rogue-AP / evil-twin *indicator* analysis. Pure functions, no I/O.

Design rules (from the project requirements):
  * An AP is never called "malicious". The result is a confidence that it deserves scrutiny.
  * One indicator alone can never exceed "low": 'medium' needs two independent categories,
    'high' needs at least two categories including identity or security, and enough points.
  * Every indicator carries its evidence and a note about legitimate causes (false positives).
  * Mitigating evidence (same vendor as a trusted AP, long-standing neighbour) lowers the score.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

from platforms.wifi import AccessPoint, WifiConnection, is_locally_administered

CONFIDENCE_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}
PERSISTENT_AFTER = timedelta(days=3)
STRONGER_BY_DB = 10

FALSE_POSITIVES = {
    "UNTRUSTED_BSSID": "Mesh nodes, range extenders, a replaced or reset router, or an access point you simply have not approved yet look exactly like this.",
    "SECURITY_DOWNGRADE": "Routers in WPA2/WPA3 transition mode, or with different settings per band or guest network, can legitimately advertise weaker security.",
    "LOCALLY_ADMINISTERED_BSSID": "Virtual interfaces (guest networks, mesh backhaul, multi-SSID access points) normally use locally administered addresses.",
    "STRONGER_THAN_TRUSTED": "A neighbour's AP or an extender in the same room is naturally stronger than a distant trusted AP.",
    "NEW_BSSID": "New equipment (extender, replacement router) appears as a new BSSID the first time it is seen.",
    "LOOKALIKE_SSID": "Neighbours frequently choose similar network names (ISP defaults, numbered variants).",
    "SECURITY_MISMATCH_LOOKALIKE": "A similarly named neighbouring network may simply be configured differently.",
    "MIXED_SECURITY_SAME_SSID": "Guest or captive-portal setups and transition modes sometimes share one name with different security.",
    "BAND_CHANGED": "Rare: some access points reuse a BSSID across radios, or the earlier approval recorded the wrong band.",
    "BSSID_ON_MULTIPLE_CHANNELS": "Channel-switch announcements or scan timing can briefly show one BSSID on two channels.",
    "BSSID_CHANGED": "Roaming between the access points of one network changes the BSSID in normal operation.",
    "CHANNEL_CHANGED": "Routers with automatic channel selection change channel regularly.",
    "SAME_VENDOR_AS_TRUSTED": "A shared vendor prefix does not prove the device is yours; addresses can be forged.",
    "PERSISTENT_BSSID": "Long presence does not prove legitimacy; it only makes a freshly planted AP less likely.",
}
LIMITATIONS = (
    "A scan only shows what the adapter can hear at this moment; an impostor that is out of range, hidden or powered off is not seen.",
    "These are indicators, not proof: each finding lists its evidence and legitimate explanations. Verify before acting.",
    "Signal strength and channel vary legitimately; they are only ever used as supporting evidence.",
)


@dataclass(frozen=True)
class Indicator:
    code: str
    category: str  # identity | security | radio | naming | behavior
    points: int  # negative = mitigating evidence
    evidence: str

    @property
    def false_positive(self) -> str:
        return FALSE_POSITIVES.get(self.code, "")

    def to_dict(self) -> dict:
        return {"code": self.code, "category": self.category, "points": self.points, "evidence": self.evidence,
                "false_positive_note": self.false_positive}


@dataclass(frozen=True)
class ApAssessment:
    ap: AccessPoint
    indicators: Tuple[Indicator, ...]
    confidence: str  # none | low | medium | high
    connected: bool = False
    trusted: bool = False

    @property
    def points(self) -> int:
        return sum(i.points for i in self.indicators)

    def to_dict(self) -> dict:
        return {**self.ap.to_dict(), "confidence": self.confidence, "points": self.points, "connected": self.connected,
                "trusted_bssid": self.trusted, "indicators": [i.to_dict() for i in self.indicators]}


@dataclass(frozen=True)
class ConfigFinding:
    code: str
    severity: str  # info | low | medium | high
    title: str
    detail: str
    advice: str = ""

    def to_dict(self) -> dict:
        return {"code": self.code, "severity": self.severity, "title": self.title, "detail": self.detail, "advice": self.advice}


@dataclass(frozen=True)
class Assessment:
    aps: Tuple[ApAssessment, ...]
    config: Tuple[ConfigFinding, ...]
    duplicates: Tuple[Tuple[str, Tuple[str, ...]], ...]
    notes: Tuple[str, ...]
    limitations: Tuple[str, ...] = LIMITATIONS

    def flagged(self, minimum: str = "low") -> List[ApAssessment]:
        floor = CONFIDENCE_ORDER[minimum]
        return [a for a in self.aps if CONFIDENCE_ORDER[a.confidence] >= floor]

    def highest(self) -> str:
        return max((a.confidence for a in self.aps), key=CONFIDENCE_ORDER.get, default="none")

    def to_dict(self) -> dict:
        return {
            "access_points": [a.to_dict() for a in self.aps],
            "configuration": [c.to_dict() for c in self.config],
            "duplicate_ssids": [{"ssid": s, "bssids": list(b)} for s, b in self.duplicates],
            "notes": list(self.notes),
            "limitations": list(self.limitations),
        }


# ------------------------------------------------------------------ name similarity
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u200e\u200f\u2060\ufeff"), None)
_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "l", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g",
    "ο": "o", "ν": "v", "α": "a", "ε": "e", "ρ": "p", "τ": "t", "ι": "l", "κ": "k", "η": "h", "н": "h", "т": "t",
    "к": "k", "м": "m", "в": "b", "ӏ": "l", "ɑ": "a",
    "0": "o", "1": "l", "i": "l", "|": "l", "5": "s", "$": "s", "@": "a",
})


def _fold(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH).casefold()
    return re.sub(r"[\s._-]+", "", text)


def _skeleton(text: str) -> str:
    return _fold(text).translate(_HOMOGLYPHS).replace("rn", "m").replace("vv", "w")


def _single_edit(a: str, b: str):
    """The differing characters when a and b are exactly one edit apart, else None."""
    if a == b or abs(len(a) - len(b)) > 1:
        return None
    if len(a) == len(b):
        diffs = [(x, y) for x, y in zip(a, b, strict=True) if x != y]
        return diffs[0] if len(diffs) == 1 else None
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(short) and short[i] == long_[i]:
        i += 1
    return ("", long_[i]) if short[i:] == long_[i + 1:] else None


def lookalike_reason(candidate: str, trusted: str) -> Optional[str]:
    """Why *candidate* may be impersonating *trusted* (None if it does not look similar)."""
    if not candidate or candidate == trusted:
        return None
    if _fold(candidate) == _fold(trusted):
        return "same name apart from case, spacing, punctuation or invisible characters"
    sk_a, sk_b = _skeleton(candidate), _skeleton(trusted)
    if sk_a == sk_b:
        return "visually similar characters (e.g. 0/o, 1/l, Cyrillic or Greek look-alike letters)"
    fold_a, fold_b = _fold(candidate), _fold(trusted)
    edit = _single_edit(fold_a, fold_b)
    # digit-only differences (Cafe-2G / Cafe-5G, Apt101 / Apt102) are ordinary variants, not impersonation
    if min(len(fold_a), len(fold_b)) >= 5 and edit and not all(c.isdigit() for c in edit if c):
        return "differs from the trusted name by a single character"
    return None


# ------------------------------------------------------------------ helpers
def _oui(bssid: str) -> str:
    first = int(bssid[:2], 16) & ~0x02  # ignore the locally-administered bit
    return f"{first:02x}{bssid[2:8]}"


def _label_of_weakest(net) -> str:
    known = [a for a in net.aps if a.rank >= 0]
    return min(known, key=lambda a: a.rank).security if known else "unknown"


def _parse_time(text: str) -> Optional[datetime]:
    try:
        return datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return None


def confidence_of(indicators) -> str:
    positive = [i for i in indicators if i.points > 0]
    points = sum(i.points for i in indicators)
    if not positive or points <= 0:
        return "none"
    categories = {i.category for i in positive}
    if points >= 5 and len(categories) >= 2 and categories & {"identity", "security"}:
        return "high"
    if points >= 3 and len(categories) >= 2:
        return "medium"
    return "low"


def _downgrade_points(ap: AccessPoint) -> int:
    return 4 if ap.security.is_open else 3


# ------------------------------------------------------------------ rules
def _trusted_ssid_rules(ap, net, same_ssid, previous, now) -> list:
    out = []
    known = net.ap(ap.bssid)
    if known:
        if ap.security.known and known.rank >= 0 and ap.security.rank < known.rank:
            out.append(Indicator("SECURITY_DOWNGRADE", "security", _downgrade_points(ap),
                                 f"Approved BSSID {ap.bssid} was recorded with {known.security} but now advertises {ap.security.label}."))
        if known.band and ap.band and known.band != ap.band:
            out.append(Indicator("BAND_CHANGED", "radio", 2,
                                 f"Approved on {known.band} (channel {known.channel}) but now seen on {ap.band} (channel {ap.channel})."))
        elif known.channel and ap.channel and known.channel != ap.channel:
            out.append(Indicator("CHANNEL_CHANGED", "radio", 0,
                                 f"Channel changed from {known.channel} to {ap.channel} (same band)."))
        return out
    approved = ", ".join(sorted(net.bssids))
    out.append(Indicator("UNTRUSTED_BSSID", "identity", 2,
                         f"'{ap.ssid}' is one of your trusted networks, but {ap.bssid} is not an approved access point for it (approved: {approved})."))
    if ap.security.known and net.min_rank >= 0 and ap.security.rank < net.min_rank:
        out.append(Indicator("SECURITY_DOWNGRADE", "security", _downgrade_points(ap),
                             f"Your approved access points use at least {_label_of_weakest(net)}; this one advertises {ap.security.label}."))
    if is_locally_administered(ap.bssid):
        out.append(Indicator("LOCALLY_ADMINISTERED_BSSID", "identity", 1,
                             f"{ap.bssid} is a locally administered (virtual/randomised) address."))
    if any(_oui(a.bssid) == _oui(ap.bssid) for a in net.aps):
        out.append(Indicator("SAME_VENDOR_AS_TRUSTED", "identity", -1,
                             f"{ap.bssid} shares its vendor prefix with one of your approved access points."))
    trusted_signals = [a.signal_dbm for a in same_ssid if a.bssid in net.bssids and a.signal_dbm is not None]
    if ap.signal_dbm is not None and trusted_signals and ap.signal_dbm >= max(trusted_signals) + STRONGER_BY_DB:
        out.append(Indicator("STRONGER_THAN_TRUSTED", "radio", 1,
                             f"Signal {ap.signal_dbm} dBm is at least {STRONGER_BY_DB} dB stronger than your trusted access points here ({max(trusted_signals)} dBm)."))
    seen = (previous.get("trusted_seen") or {}).get(ap.ssid) or {}
    earlier = seen.get(ap.bssid)
    if earlier:
        first = _parse_time(earlier.get("first_seen"))
        if first and now - first >= PERSISTENT_AFTER:
            out.append(Indicator("PERSISTENT_BSSID", "behavior", -1, f"This BSSID has been observed since {earlier['first_seen']}."))
    elif seen:
        out.append(Indicator("NEW_BSSID", "behavior", 1, "This BSSID was not observed in earlier checks of this network."))
    return out


def _untrusted_ssid_rules(ap, trusted, same_ssid) -> list:
    out = []
    for trusted_ssid, net in trusted.items():
        reason = lookalike_reason(ap.ssid, trusted_ssid)
        if reason:
            out.append(Indicator("LOOKALIKE_SSID", "naming", 2, f"'{ap.ssid}' resembles your trusted network '{trusted_ssid}' ({reason})."))
            if ap.security.known and net.min_rank >= 0 and ap.security.rank < net.min_rank:
                out.append(Indicator("SECURITY_MISMATCH_LOOKALIKE", "security", _downgrade_points(ap),
                                     f"'{trusted_ssid}' uses at least {_label_of_weakest(net)}; this similarly named network advertises {ap.security.label}."))
            break
    others = sorted({a.security.label for a in same_ssid if a.security.known and a.security.rank >= 3})
    if ap.security.is_open and others:
        out.append(Indicator("MIXED_SECURITY_SAME_SSID", "security", 3,
                             f"Other access points advertise '{ap.ssid}' with {', '.join(others)}, while this one is open."))
    return out


def _multi_channel_rule(ap, same_bssid) -> list:
    channels = sorted({a.channel for a in same_bssid if a.channel})
    if len(channels) > 1:
        return [Indicator("BSSID_ON_MULTIPLE_CHANNELS", "radio", 2,
                          f"{ap.bssid} was seen on channels {', '.join(map(str, channels))} in the same scan.")]
    return []


def _connection_change_rule(ap, connection, trusted, previous) -> list:
    last = previous.get("last_connection")
    if not last or last.get("ssid") != connection.ssid or not last.get("bssid") or last["bssid"] == ap.bssid:
        return []
    net = trusted.get(connection.ssid)
    if net is not None and ap.bssid in net.bssids:
        return [Indicator("BSSID_CHANGED", "behavior", 0, f"Moved from {last['bssid']} to {ap.bssid}, both approved access points (normal roaming).")]
    return [Indicator("BSSID_CHANGED", "behavior", 2 if net is not None else 1,
                      f"Last time you connected to '{connection.ssid}' it was via {last['bssid']}; now it is {ap.bssid}.")]


def config_findings(connection: Optional[WifiConnection]) -> list:
    """Configuration audit of the *current* connection."""
    if not connection or not connection.connected or connection.security is None or not connection.security.known:
        return []
    sec = connection.security
    name = connection.ssid or connection.bssid
    if sec.is_open:
        return [ConfigFinding("OPEN_NETWORK", "medium", f"'{name}' is an open network",
                              "Nothing is encrypted at the Wi-Fi layer: anyone nearby can read unprotected traffic.",
                              "Prefer WPA2/WPA3; on open networks use a VPN and HTTPS only.")]
    if sec.label.startswith("WEP"):
        return [ConfigFinding("WEP", "high", f"'{name}' uses WEP", "WEP can be broken in minutes and offers no real protection.",
                              "Reconfigure the access point to WPA2 or WPA3.")]
    if sec.rank == 1:
        return [ConfigFinding("OWE", "info", f"'{name}' uses Enhanced Open (OWE)",
                              "Traffic is encrypted, but the network is not authenticated, so an impostor can still be joined.")]
    if sec.rank in (2, 3):
        return [ConfigFinding("LEGACY_WPA", "medium", f"'{name}' allows legacy WPA ({sec.label})",
                              "WPA (TKIP) is deprecated and weakens the network.", "Switch to WPA2-AES or WPA3 only.")]
    if sec.tkip:
        return [ConfigFinding("TKIP", "medium", f"'{name}' uses TKIP encryption", "TKIP is deprecated.", "Use AES/CCMP.")]
    return [ConfigFinding("MODERN_SECURITY", "info", f"'{name}' uses {sec.label}", "Modern encryption is in use.")]


def analyze(aps, connection: Optional[WifiConnection] = None, trusted: Optional[dict] = None,
            previous: Optional[dict] = None, now: Optional[datetime] = None) -> Assessment:
    """Compare observed access points with the trusted baseline and previous observations."""
    trusted, previous, now = trusted or {}, previous or {}, now or datetime.now()
    aps = list(aps)
    by_ssid: Dict[str, list] = {}
    by_bssid: Dict[str, list] = {}
    for ap in aps:
        if ap.ssid:
            by_ssid.setdefault(ap.ssid, []).append(ap)
        by_bssid.setdefault(ap.bssid, []).append(ap)
    connected_bssid = connection.bssid if connection is not None and connection.connected else ""
    results = []
    for ap in aps:
        indicators: list = []
        if ap.ssid in trusted:
            indicators += _trusted_ssid_rules(ap, trusted[ap.ssid], by_ssid[ap.ssid], previous, now)
        elif ap.ssid:
            indicators += _untrusted_ssid_rules(ap, trusted, by_ssid[ap.ssid])
        indicators += _multi_channel_rule(ap, by_bssid[ap.bssid])
        is_connected = bool(ap.in_use or (connected_bssid and ap.bssid == connected_bssid))
        if connected_bssid and ap.bssid == connected_bssid:
            indicators += _connection_change_rule(ap, connection, trusted, previous)
        net = trusted.get(ap.ssid)
        results.append(ApAssessment(ap, tuple(indicators), confidence_of(indicators), is_connected, bool(net and ap.bssid in net.bssids)))
    results.sort(key=lambda r: (-CONFIDENCE_ORDER[r.confidence], not r.connected, -(r.ap.signal_dbm if r.ap.signal_dbm is not None else -200)))
    duplicates = tuple(sorted((ssid, tuple(sorted({a.bssid for a in group}))) for ssid, group in by_ssid.items()
                              if len({a.bssid for a in group}) > 1))
    notes = []
    if not trusted:
        notes.append("No trusted networks are defined, so only generic checks ran (mixed security on one name, one BSSID on several channels). "
                     "Add your own networks under 'Trusted networks' to enable baseline comparison.")
    return Assessment(tuple(results), tuple(config_findings(connection)), duplicates, tuple(notes))
