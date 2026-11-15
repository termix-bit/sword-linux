"""Rendering of scan results and assessments (console + plain-text report share one source)."""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional, Tuple

from rich.table import Table
from rich.text import Text

from core import ui
from modules.wireless.detect import Assessment

CONFIDENCE_STYLE = {"high": "error", "medium": "warning", "low": "info", "none": "success"}
SEVERITY_STYLE = {"high": "error", "medium": "warning", "low": "info", "info": "note"}


def _s(text) -> str:
    return ui.sanitize(text)


def signal_text(ap) -> str:
    return f"{ap.signal_dbm} dBm" if ap.signal_dbm is not None else "?"


def by_signal(aps) -> list:
    return sorted(aps, key=lambda a: (a.signal_dbm is None, -(a.signal_dbm or 0)))


def ap_table(aps, title: str = "Nearby access points", numbered: bool = False) -> Table:
    table = Table(title=title)
    if numbered:
        table.add_column("#")
    for column in ("", "SSID", "BSSID", "Ch", "Band", "Signal", "Security"):
        table.add_column(column)
    for index, ap in enumerate(aps, 1):
        cells = ["●" if ap.in_use else "", _s(ap.ssid) or "(hidden)", ap.bssid, str(ap.channel or "?"), ap.band or "?",
                 signal_text(ap), ap.security.label]
        table.add_row(*([str(index)] if numbered else []), *(Text(c) for c in cells))
    return table


def ap_text(aps) -> str:
    lines = []
    for ap in aps:
        lines.append(f"{'*' if ap.in_use else ' '} {(_s(ap.ssid) or '(hidden)'):<32} {ap.bssid}  ch {str(ap.channel or '?'):>3}  "
                     f"{ap.band or '?':<7} {signal_text(ap):>8}  {ap.security.label}")
    return "\n".join(lines)


def connection_lines(connection) -> List[str]:
    if connection is None or not connection.connected:
        return ["Not connected to a Wi-Fi network."]
    lines = [f"Interface: {connection.interface or 'unknown'}", f"SSID: {_s(connection.ssid) or 'unknown'}",
             f"BSSID: {connection.bssid or 'unknown'}"]
    if connection.channel or connection.frequency_mhz:
        lines.append(f"Channel: {connection.channel or '?'} ({connection.frequency_mhz or '?'} MHz)")
    if connection.signal_dbm is not None:
        lines.append(f"Signal: {connection.signal_dbm} dBm")
    lines.append(f"Security: {connection.security.label if connection.security else 'unknown (needs nmcli)'}")
    if connection.bitrate:
        lines.append(f"Bitrate: {_s(connection.bitrate)}")
    lines.append(f"IP address: {connection.ip or 'unknown'}")
    return lines


def assessment_lines(assessment: Assessment, connection=None, scan=None, trusted_count: int = 0,
                     when: Optional[datetime] = None) -> List[Tuple[str, str]]:
    """(style, text) lines for the assessment; style is a theme style name or ''."""
    when = when or datetime.now()
    out: List[Tuple[str, str]] = [
        ("heading", f"Wireless security assessment - {when.strftime('%Y-%m-%d %H:%M:%S')}"),
        ("", f"Access points observed: {len(assessment.aps)}   Trusted networks defined: {trusted_count}"),
    ]
    if scan is not None:
        note = " (cached results)" if scan.stale else ""
        out.append(("", f"Scan source: {scan.source}{note}   Interface: {scan.interface or 'default'}"))
        out.extend(("warning", f"Note: {_s(w)}") for w in scan.warnings)
    out.append(("", "Connection: " + ("; ".join(connection_lines(connection)[:3]) if connection and connection.connected else "not connected")))
    out += [("", ""), ("heading", "CONFIGURATION AUDIT (current connection)")]
    if assessment.config:
        for finding in assessment.config:
            out.append((SEVERITY_STYLE[finding.severity], f"  [{finding.severity.upper()}] {_s(finding.title)}"))
            out.append(("", f"      {finding.detail}"))
            if finding.advice:
                out.append(("", f"      Advice: {finding.advice}"))
    else:
        out.append(("", "  Nothing to audit (not connected, or the security mode is unknown)."))
    out += [("", ""), ("heading", "ROGUE AP / EVIL TWIN INDICATORS")]
    out.append(("note", "  Confidence says how strongly the evidence points to an impostor. It is not proof."))
    flagged = assessment.flagged("low")
    if not flagged:
        out.append(("success", "  No indicators found." if assessment.config is not None else ""))
    for item in flagged:
        ap = item.ap
        tag = "  <- you are connected to this AP" if item.connected else ""
        out.append((CONFIDENCE_STYLE[item.confidence],
                    f"  [{item.confidence.upper()} confidence] {_s(ap.ssid) or '(hidden)'}  {ap.bssid}  ch {ap.channel or '?'}  "
                    f"{signal_text(ap)}  {ap.security.label}{tag}"))
        for indicator in item.indicators:
            sign = f"+{indicator.points}" if indicator.points > 0 else str(indicator.points)
            out.append(("", f"      - {indicator.category} ({sign}): {_s(indicator.evidence)}"))
            if indicator.false_positive and indicator.points > 0:
                out.append(("note", f"        Could also be: {indicator.false_positive}"))
    informational = [r for r in assessment.aps if r.confidence == "none" and r.indicators]
    if informational:
        out += [("", ""), ("heading", "OBSERVATIONS (no concern on their own)")]
        for item in informational:
            for indicator in item.indicators:
                out.append(("note", f"  {_s(item.ap.ssid)} {item.ap.bssid}: {_s(indicator.evidence)}"))
    if assessment.duplicates:
        out += [("", ""), ("heading", "SSIDs ADVERTISED BY SEVERAL BSSIDs (normal for multi-AP and dual-band networks)")]
        for ssid, bssids in assessment.duplicates:
            out.append(("", f"  {_s(ssid)}: {', '.join(bssids)}"))
    if assessment.notes:
        out += [("", ""), ("heading", "NOTES")] + [("warning", f"  {n}") for n in assessment.notes]
    out += [("", ""), ("heading", "LIMITATIONS")] + [("note", f"  - {l}") for l in assessment.limitations]
    return out


def assessment_text(*args, **kwargs) -> str:
    return "\n".join(text for _, text in assessment_lines(*args, **kwargs))


def print_assessment(*args, **kwargs) -> None:
    for style, text in assessment_lines(*args, **kwargs):
        ui.say(text, style=style)
