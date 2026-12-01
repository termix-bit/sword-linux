"""Linux Wi-Fi back-end built on NetworkManager (nmcli), iw and sysfs.

Parsers are pure functions (unit-tested against fixtures).  The back-end only ever
*reads*: it never enables radios, changes modes, joins networks or injects frames.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Callable, Optional

from core import executor
from core.validators import validate_interface_name
from platforms.wifi import (
    AccessPoint,
    Capability,
    ScanResult,
    Security,
    WifiBackend,
    WifiCapabilities,
    WifiConnection,
    WifiInterface,
    WifiRadioDisabled,
    WifiUnavailable,
    band_of,
    freq_to_channel,
    normalize_bssid,
    parse_security,
    percent_to_dbm,
)

NMCLI_FIELDS_FULL = ("IN-USE", "BSSID", "SSID", "MODE", "CHAN", "FREQ", "SIGNAL", "SECURITY", "RSN-FLAGS", "WPA-FLAGS")
NMCLI_FIELDS_BASIC = ("IN-USE", "BSSID", "SSID", "MODE", "CHAN", "FREQ", "SIGNAL", "SECURITY")
_PHY_RE = re.compile(r"^phy\d+$")


# --------------------------------------------------------------------------- nmcli parsing
def split_terse(line: str) -> list:
    """Split an ``nmcli -t`` line on unescaped ':' (nmcli escapes ':' and '\\' with a backslash)."""
    fields, current, i = [], [], 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            current.append(line[i + 1])
            i += 2
            continue
        if ch == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(ch)
        i += 1
    fields.append("".join(current))
    return fields


def _int_prefix(text: str) -> Optional[int]:
    match = re.match(r"\s*(\d+)", text or "")
    return int(match.group(1)) if match else None


def parse_nmcli_wifi_list(text: str, fields=NMCLI_FIELDS_FULL, interface: str = "") -> list:
    aps = []
    for line in text.splitlines():
        if not line.strip():
            continue
        values = split_terse(line)
        if len(values) < len(fields):
            continue
        row = dict(zip(fields, values, strict=False))  # extra columns are ignored by design
        try:
            bssid = normalize_bssid(row.get("BSSID", ""))
        except ValueError:
            continue
        ssid = row.get("SSID", "")
        if ssid == "--":
            ssid = ""
        freq = _int_prefix(row.get("FREQ", ""))
        signal = _int_prefix(row.get("SIGNAL", ""))
        flags = f"{row.get('RSN-FLAGS', '')} {row.get('WPA-FLAGS', '')}"
        tkip = "pair_tkip" in flags and "pair_ccmp" not in flags
        aps.append(
            AccessPoint(
                ssid=ssid,
                bssid=bssid,
                channel=_int_prefix(row.get("CHAN", "")) or freq_to_channel(freq),
                frequency_mhz=freq,
                signal_dbm=percent_to_dbm(signal) if signal is not None else None,
                security=parse_security(row.get("SECURITY", ""), tkip=tkip),
                in_use=row.get("IN-USE", "").strip() == "*",
                interface=interface,
                mode=row.get("MODE", ""),
                source="nmcli",
            )
        )
    return aps


# --------------------------------------------------------------------------- iw parsing
def decode_iw_ssid(text: str) -> str:
    """iw prints SSID bytes with \\xNN escapes (and '\\\\' for a backslash)."""
    data = text.encode("utf-8")
    out = bytearray()
    i = 0
    while i < len(data):
        if data[i] == 0x5C and i + 1 < len(data):
            if data[i + 1] == 0x78 and i + 3 < len(data) + 0 and re.fullmatch(rb"[0-9a-fA-F]{2}", data[i + 2 : i + 4]):
                out.append(int(data[i + 2 : i + 4], 16))
                i += 4
                continue
            if data[i + 1] == 0x5C:
                out.append(0x5C)
                i += 2
                continue
        out.append(data[i])
        i += 1
    ssid = out.decode("utf-8", errors="replace")
    return "" if set(ssid) <= {"\x00"} else ssid


def parse_iw_dev(text: str) -> list:
    phy, current, found = "", None, []
    for raw in text.splitlines():
        line = raw.strip()
        match = re.match(r"phy#(\d+)", line)
        if match:
            phy, current = f"phy{match.group(1)}", None
            continue
        if line.startswith("Interface "):
            current = {"name": line.split(None, 1)[1], "phy": phy, "type": "", "addr": "", "ssid": "", "channel": None, "freq": None}
            found.append(current)
            continue
        if line.startswith("Unnamed/non-netdev"):
            current = None
            continue
        if current is None:
            continue
        if line.startswith("addr "):
            current["addr"] = line[5:].strip().lower()
        elif line.startswith("type "):
            current["type"] = line[5:].strip()
        elif line.startswith("ssid "):
            current["ssid"] = raw.lstrip("\t ")[5:]
        elif line.startswith("channel "):
            m = re.match(r"channel (\d+) \((\d+) MHz\)", line)
            if m:
                current["channel"], current["freq"] = int(m.group(1)), int(m.group(2))
    return found


def parse_iw_phy_info(text: str) -> dict:
    modes, freqs, in_modes = [], set(), False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("Supported interface modes:"):
            in_modes = True
            continue
        if in_modes:
            match = re.match(r"\*\s+(.+)$", line)
            if match:
                modes.append(match.group(1).strip())
                continue
            in_modes = False
        match = re.match(r"\*\s+(\d+(?:\.\d+)?)\s+MHz\s+\[(\d+)\]\s*(.*)", line)
        if match and "disabled" not in match.group(3):
            freqs.add(int(float(match.group(1))))
    return {"modes": tuple(modes), "bands": tuple(sorted({band_of(f) for f in freqs if band_of(f)}))}


def parse_iw_link(text: str, interface: str = "") -> Optional[WifiConnection]:
    if not text or text.strip().startswith("Not connected"):
        return None
    match = re.match(r"\s*Connected to ([0-9a-fA-F:]{17})(?: \(on (\S+)\))?", text)
    if not match:
        return None

    def grab(pattern):
        found = re.search(pattern, text, re.M)
        return found.group(1) if found else ""

    freq = grab(r"^\s*freq: (\d+(?:\.\d+)?)")
    signal = grab(r"^\s*signal: (-?\d+(?:\.\d+)?)")
    ssid = re.search(r"^\s*SSID: (.*)$", text, re.M)
    freq_i = int(float(freq)) if freq else None
    return WifiConnection(
        interface=match.group(2) or interface,
        ssid=decode_iw_ssid(ssid.group(1)) if ssid else "",
        bssid=normalize_bssid(match.group(1)),
        frequency_mhz=freq_i,
        channel=freq_to_channel(freq_i),
        signal_dbm=int(float(signal)) if signal else None,
        bitrate=grab(r"^\s*tx bitrate: (.+)$"),
        source="iw",
    )


def _iw_security(block: str) -> Security:
    tokens, tkip = [], False
    rsn = re.search(r"(?ms)^\tRSN:(.*?)(?=^\t\S|\Z)", block)
    wpa = re.search(r"(?ms)^\tWPA:(.*?)(?=^\t\S|\Z)", block)
    if rsn:
        body = rsn.group(1)
        suites = (re.search(r"Authentication suites:\s*(.+)", body) or [None, ""])[1].upper()
        if "SAE" in suites:
            tokens.append("WPA3")
        if "PSK" in suites:
            tokens.append("WPA2")
        if "802.1X" in suites:
            tokens += ["WPA2", "802.1X"]
        if "OWE" in suites:
            tokens.append("OWE")
        if not tokens:
            tokens.append("WPA2")
        ciphers = (re.search(r"Pairwise ciphers:\s*(.+)", body) or [None, ""])[1].upper()
        tkip = "TKIP" in ciphers and "CCMP" not in ciphers and "GCMP" not in ciphers
    if wpa:
        tokens.append("WPA1")
        if not rsn:
            wpa_ciphers = (re.search(r"Pairwise ciphers:\s*(.+)", wpa.group(1)) or [None, ""])[1].upper()
            tkip = "TKIP" in wpa_ciphers and "CCMP" not in wpa_ciphers
    if not tokens:
        capability = re.search(r"^\tcapability:(.*)$", block, re.M)
        if capability and "Privacy" in capability.group(1):
            tokens.append("WEP")
    return parse_security(" ".join(dict.fromkeys(tokens)), tkip=tkip)


def parse_iw_scan(text: str, interface: str = "") -> list:
    aps = []
    for block in re.split(r"(?m)^(?=BSS )", text):
        head = re.match(r"BSS ([0-9a-fA-F:]{17})(?:\(on (\S+)\))?([^\n]*)", block)
        if not head:
            continue
        try:
            bssid = normalize_bssid(head.group(1))
        except ValueError:
            continue
        freq_m = re.search(r"(?m)^\s*freq: (\d+(?:\.\d+)?)", block)
        sig_m = re.search(r"(?m)^\s*signal: (-?\d+(?:\.\d+)?) dBm", block)
        ssid_m = re.search(r"(?m)^\tSSID: ?(.*)$", block)
        ds_m = re.search(r"DS Parameter set: channel (\d+)", block)
        freq = int(float(freq_m.group(1))) if freq_m else None
        aps.append(
            AccessPoint(
                ssid=decode_iw_ssid(ssid_m.group(1)) if ssid_m else "",
                bssid=bssid,
                channel=freq_to_channel(freq) or (int(ds_m.group(1)) if ds_m else None),
                frequency_mhz=freq,
                signal_dbm=int(float(sig_m.group(1))) if sig_m else None,
                security=_iw_security(block),
                in_use="-- associated" in head.group(3),
                interface=head.group(2) or interface,
                source="iw",
            )
        )
    return aps


# --------------------------------------------------------------------------- sysfs helpers
def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def sysfs_wireless_names(root: Path) -> list:
    net = Path(root) / "class" / "net"
    try:
        names = sorted(p.name for p in net.iterdir())
    except OSError:
        return []
    return [n for n in names if (net / n / "wireless").is_dir() or (net / n / "phy80211").exists()]


def sysfs_iface_info(root: Path, name: str) -> dict:
    base = Path(root) / "class" / "net" / name
    driver = phy = ""
    try:
        driver = os.path.basename(os.readlink(base / "device" / "driver"))
    except OSError:
        pass
    try:
        phy = os.path.basename(os.readlink(base / "phy80211"))
    except OSError:
        pass
    return {"driver": driver, "phy": phy, "mac": _read(base / "address"), "state": _read(base / "operstate")}


def rfkill_states(root: Path) -> dict:
    """phy name -> (soft_blocked, hard_blocked) for wlan rfkill switches."""
    base = Path(root) / "class" / "rfkill"
    states = {}
    try:
        entries = list(base.iterdir())
    except OSError:
        return states
    for entry in entries:
        if _read(entry / "type") == "wlan":
            states[_read(entry / "name")] = (_read(entry / "soft") == "1", _read(entry / "hard") == "1")
    return states


def _first_line(text: str) -> str:
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()
    return ""


# --------------------------------------------------------------------------- back-end
class LinuxWifiBackend(WifiBackend):
    name = "linux (nmcli / iw)"

    def __init__(self, runner: Optional[Callable] = None, which: Optional[Callable] = None, sysfs_root="/sys"):
        self._run = runner or executor.run
        self._which = which or executor.find_executable
        self._sys = Path(sysfs_root)
        self._phy_cache: dict = {}

    # -- plumbing
    def _exec(self, argv, timeout: float = 15):
        return self._run(argv, timeout=timeout, env=executor.PARSE_ENV)

    def tools(self) -> dict:
        return {name: self._which(name) or "" for name in ("nmcli", "iw", "ip")}

    def nm_state(self) -> str:
        nmcli = self._which("nmcli")
        if not nmcli:
            return "missing"
        result = self._exec([nmcli, "-t", "-f", "RUNNING", "general"], timeout=10)
        if result.ok and "running" in result.output.lower() and "not running" not in result.output.lower():
            return "running"
        return "not-running" if result.returncode == 8 or "not running" in result.output.lower() else "unknown"

    def radio_enabled(self) -> Optional[bool]:
        nmcli = self._which("nmcli")
        if not nmcli:
            return None
        result = self._exec([nmcli, "radio", "wifi"], timeout=10)
        text = result.output.strip().lower()
        if result.ok and text in ("enabled", "disabled"):
            return text == "enabled"
        return None

    # -- interfaces
    def _phy_caps(self, phy: str):
        if phy not in self._phy_cache:
            caps = {"modes": (), "bands": ()}
            iw = self._which("iw")
            if iw and _PHY_RE.match(phy):
                result = self._exec([iw, "phy", phy, "info"], timeout=10)
                if result.ok:
                    caps = parse_iw_phy_info(result.output)
            self._phy_cache[phy] = caps
        return self._phy_cache[phy]["modes"], self._phy_cache[phy]["bands"]

    def interfaces(self) -> list:
        found: dict = {}
        iw = self._which("iw")
        if iw:
            result = self._exec([iw, "dev"], timeout=10)
            if result.ok:
                for item in parse_iw_dev(result.output):
                    found[item["name"]] = item
        for name in sysfs_wireless_names(self._sys):
            found.setdefault(name, {"name": name, "phy": "", "type": "", "addr": "", "ssid": ""})
        rfkill = rfkill_states(self._sys)
        interfaces = []
        for name in sorted(found):
            item = found[name]
            info = sysfs_iface_info(self._sys, name)
            phy = item.get("phy") or info["phy"]
            modes, bands = self._phy_caps(phy) if phy else ((), ())
            soft, hard = rfkill.get(phy, (None, None))
            interfaces.append(
                WifiInterface(
                    name=name, phy=phy, mode=item.get("type", ""), mac=item.get("addr") or info["mac"],
                    ssid=item.get("ssid", ""), driver=info["driver"], supported_modes=modes, bands=bands,
                    soft_blocked=soft, hard_blocked=hard,
                )
            )
        return interfaces

    def _pick_interface(self, interface: Optional[str]) -> str:
        interfaces = self.interfaces()
        if interface:
            name = validate_interface_name(interface)
            if interfaces and name not in {i.name for i in interfaces}:
                raise WifiUnavailable(f"{name} is not a wireless interface (found: {', '.join(i.name for i in interfaces)}).")
            chosen = next((i for i in interfaces if i.name == name), None)
        else:
            usable = [i for i in interfaces if i.mode in ("", "managed")] or interfaces
            chosen = next((i for i in usable if not i.blocked), usable[0] if usable else None)
            name = chosen.name if chosen else ""
        if chosen and chosen.blocked:
            kind = "hardware switch" if chosen.hard_blocked else "software (rfkill)"
            raise WifiUnavailable(
                f"Wi-Fi interface {chosen.name} is blocked by a {kind} switch. Unblock it yourself "
                "(desktop Wi-Fi toggle or 'rfkill unblock wifi'); Sword never changes radio state."
            )
        return name

    # -- scanning
    def _nmcli_list(self, nmcli: str, iface: str, fields, rescan: bool):
        argv = [nmcli, "-t", "--escape", "yes", "-f", ",".join(fields), "device", "wifi", "list"]
        if iface:
            argv += ["ifname", iface]
        argv += ["--rescan", "yes" if rescan else "no"]
        return self._exec(argv, timeout=40)

    def _scan_nmcli(self, nmcli: str, iface: str, rescan: bool, warnings: list) -> ScanResult:
        fields, stale = NMCLI_FIELDS_FULL, not rescan
        result = self._nmcli_list(nmcli, iface, fields, rescan)
        if not result.ok and result.returncode == 2:  # older NetworkManager without RSN-FLAGS/WPA-FLAGS
            fields = NMCLI_FIELDS_BASIC
            result = self._nmcli_list(nmcli, iface, fields, rescan)
        if not result.ok and rescan:
            retry = self._nmcli_list(nmcli, iface, fields, False)
            if retry.ok:
                warnings.append("NetworkManager refused a new scan; showing its most recent (cached) results.")
                result, stale = retry, True
        if not result.ok:
            raise WifiUnavailable(_first_line(result.output) or "nmcli failed")
        aps = parse_nmcli_wifi_list(result.output, fields, iface)
        if not aps:
            if self.radio_enabled() is False:
                raise WifiRadioDisabled("The Wi-Fi radio is disabled. Enable it yourself (e.g. 'nmcli radio wifi on'); Sword does not change radio state.")
            warnings.append("No access points were reported.")
        return ScanResult(tuple(aps), interface=iface, source="nmcli", warnings=tuple(warnings), stale=stale)

    def _scan_iw(self, iw: str, iface: str, warnings: list) -> ScanResult:
        if not iface:
            raise WifiUnavailable("No wireless interface found (checked iw and /sys/class/net).")
        result = self._exec([iw, "dev", iface, "scan", "dump"], timeout=20)
        if not result.ok:
            raise WifiUnavailable(_first_line(result.output) or "iw scan dump failed")
        warnings.append(
            "Showing iw's cached scan results (no new scan was triggered: that needs root or NetworkManager)."
        )
        aps = parse_iw_scan(result.output, iface)
        return ScanResult(tuple(aps), interface=iface, source="iw", warnings=tuple(warnings), stale=True)

    def scan(self, interface: Optional[str] = None, rescan: bool = True) -> ScanResult:
        nmcli, iw = self._which("nmcli"), self._which("iw")
        if not nmcli and not iw:
            raise WifiUnavailable(
                "Neither nmcli nor iw is installed. Install 'iw' (apt install iw) or NetworkManager to scan."
            )
        iface = self._pick_interface(interface)
        if not iface and not nmcli:
            raise WifiUnavailable("No wireless interface found (checked iw and /sys/class/net).")
        warnings: list = []
        if nmcli and self.nm_state() != "not-running":
            try:
                return self._scan_nmcli(nmcli, iface, rescan, warnings)
            except WifiRadioDisabled:
                raise
            except WifiUnavailable as exc:
                if not iw:
                    raise
                warnings.append(f"nmcli scan failed ({exc}); fell back to iw.")
        elif nmcli:
            warnings.append("NetworkManager is not running; using iw.")
        if not iw:
            raise WifiUnavailable("NetworkManager is not running and iw is not installed.")
        return self._scan_iw(iw, iface, warnings)

    # -- current connection
    def _ipv4_of(self, iface: str) -> str:
        ip = self._which("ip")
        if not ip or not iface:
            return ""
        result = self._exec([ip, "-4", "-o", "addr", "show", "dev", iface], timeout=5)
        match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/\d+", result.output) if result.ok else None
        return match.group(1) if match else ""

    def current_connection(self, interface: Optional[str] = None) -> Optional[WifiConnection]:
        if interface:
            interface = validate_interface_name(interface)
        conn: Optional[WifiConnection] = None
        nmcli = self._which("nmcli")
        if nmcli and self.nm_state() != "not-running":
            try:
                scan = self._scan_nmcli(nmcli, interface or "", False, [])
            except WifiUnavailable:
                scan = None
            for ap in scan.aps if scan else ():
                if ap.in_use:
                    conn = WifiConnection(
                        interface=interface or "", ssid=ap.ssid, bssid=ap.bssid, frequency_mhz=ap.frequency_mhz,
                        channel=ap.channel, signal_dbm=ap.signal_dbm, security=ap.security, source="nmcli",
                    )
                    break
        iw = self._which("iw")
        if iw:
            names = [interface] if interface else [i.name for i in self.interfaces()]
            for name in names:
                result = self._exec([iw, "dev", name, "link"], timeout=10)
                link = parse_iw_link(result.output, name) if result.ok else None
                if not link:
                    continue
                if conn is None:
                    conn = link
                elif conn.bssid in ("", link.bssid):
                    conn = WifiConnection(
                        interface=link.interface, ssid=conn.ssid or link.ssid, bssid=link.bssid,
                        frequency_mhz=link.frequency_mhz or conn.frequency_mhz, channel=link.channel or conn.channel,
                        signal_dbm=link.signal_dbm if link.signal_dbm is not None else conn.signal_dbm,
                        security=conn.security, bitrate=link.bitrate, source="nmcli+iw",
                    )
                break
        if conn is None:
            return None
        iface = conn.interface or interface or ""
        return WifiConnection(**{**conn.__dict__, "interface": iface, "ip": self._ipv4_of(iface)})

    # -- capabilities
    def capabilities(self) -> WifiCapabilities:
        tools = self.tools()
        interfaces = self.interfaces()
        nm = self.nm_state() if tools["nmcli"] else "missing"
        if interfaces:
            iface_cap = Capability(True)
        else:
            iface_cap = Capability(False, "No wireless interface found (is there a Wi-Fi adapter / driver loaded?)")
        can_scan = bool(interfaces or nm == "running") and (nm in ("running", "unknown") or bool(tools["iw"]))
        if not tools["nmcli"] and not tools["iw"]:
            scan_cap = Capability(False, "Install 'iw' or NetworkManager (nmcli)")
        elif not can_scan:
            scan_cap = Capability(False, "No wireless interface / NetworkManager not running")
        elif interfaces and all(i.blocked for i in ([i for i in interfaces if i.mode in ("", "managed")] or interfaces)):
            scan_cap = Capability(False, "Wi-Fi is blocked by rfkill")
        elif nm != "running":
            scan_cap = Capability(True, "iw only: cached results, no fresh scan without root")
        else:
            scan_cap = Capability(True)
        conn_cap = scan_cap if (tools["nmcli"] or tools["iw"]) else Capability(False, "Install 'iw' or NetworkManager (nmcli)")
        return WifiCapabilities(tools=tools, interfaces=iface_cap, scan=scan_cap, connection=conn_cap)
