"""Read-only Bluetooth inspection through BlueZ command-line tools.

All external commands go through ``core.executor``. Nothing here pairs, connects,
enables services, changes adapter state or starts a scan unless a user explicitly calls
:func:`scan` from the menu. Every collaborator (runner, which, sysfs root, clock) is
injectable so the whole module is testable on hosts without Bluetooth hardware.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import List, Optional

from core import executor
from core.logger import get_logger

PASS, FAIL, WARN, SKIP, UNAVAILABLE = "PASS", "FAIL", "WARN", "SKIP", "UNAVAILABLE"
DEFAULT_TIMEOUT = 10.0
SCAN_TIMEOUT = 15.0
MAX_SCAN_TIMEOUT = 60
MAX_OUTPUT = 128 * 1024
_MAC = re.compile(r"\A(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\Z")


@dataclass(frozen=True)
class Adapter:
    address: str
    name: str = ""
    powered: Optional[bool] = None
    discoverable: Optional[bool] = None
    pairable: Optional[bool] = None
    controller: str = ""
    capabilities: str = ""

    def lines(self) -> List[str]:
        def state(value):
            return "unknown" if value is None else ("yes" if value else "no")

        return [
            f"Address:      {self.address}",
            f"Name:         {self.name or 'unknown'}",
            f"Powered:      {state(self.powered)}",
            f"Discoverable: {state(self.discoverable)}",
            f"Pairable:     {state(self.pairable)}",
            f"Controller:   {self.controller or 'unknown'}",
            f"Capabilities: {self.capabilities or 'unknown'}",
        ]


@dataclass(frozen=True)
class Device:
    address: str
    name: str = ""
    kind: str = ""
    rssi: Optional[int] = None
    paired: bool = False
    trusted: bool = False
    connected: bool = False

    def lines(self) -> List[str]:
        return [
            f"Address:  {self.address}",
            f"Name:     {self.name or 'unknown'}",
            f"Type:     {self.kind or 'unknown'}",
            f"RSSI:     {'unknown' if self.rssi is None else str(self.rssi) + ' dBm'}",
            f"Paired:   {'yes' if self.paired else 'no'}",
            f"Trusted:  {'yes' if self.trusted else 'no'}",
            f"Connected:{'yes' if self.connected else 'no'}",
        ]


@dataclass(frozen=True)
class Check:
    key: str
    name: str
    status: str
    detail: str
    advice: str = ""


@dataclass
class ScanResult:
    devices: List[Device] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    timed_out: bool = False
    interrupted: bool = False


def _run(argv, runner, timeout):
    """Run through the injected runner or core.executor; results, never exceptions."""
    run = runner or executor.run
    try:
        return run(argv, timeout=timeout, max_output=MAX_OUTPUT, env=executor.PARSE_ENV)
    except TypeError:  # minimal test doubles accept only (argv, timeout)
        return run(argv, timeout=timeout)


def _yes(value: Optional[str]) -> Optional[bool]:
    text = (value or "").strip().lower()
    return {"yes": True, "no": False, "true": True, "false": False}.get(text)


def _field(lines, label):
    prefix = label + ":"
    for line in lines:
        if line.strip().startswith(prefix):
            return line.strip()[len(prefix):].strip()
    return ""


def validate_address(value: str) -> str:
    """Accept only a canonical Bluetooth MAC address."""
    address = (value or "").strip()
    if not _MAC.match(address):
        raise ValueError("Bluetooth address must look like AA:BB:CC:DD:EE:FF")
    return address.upper()


# ------------------------------------------------------------------- parsers
def parse_list(text: str) -> List[Adapter]:
    """Parse `bluetoothctl list`: `Controller <addr> <name> [default]`."""
    adapters = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].lower() == "controller" and _MAC.match(parts[1]):
            name = " ".join(parts[2:]).replace("[default]", "").strip()
            adapters.append(Adapter(parts[1].upper(), name))
    return adapters


def parse_show(text: str, address: str = "") -> Adapter:
    """Parse `bluetoothctl show [addr]` (Controller/Name/Powered/Discoverable/Pairable)."""
    lines = (text or "").splitlines()
    found = re.search(r"\bController\s+([0-9A-Fa-f:]{17})", text or "")
    return Adapter(
        address or (found.group(1).upper() if found else ""),
        _field(lines, "Name"),
        _yes(_field(lines, "Powered")),
        _yes(_field(lines, "Discoverable")),
        _yes(_field(lines, "Pairable")),
        _field(lines, "Controller") or (found.group(0).split()[-1] if found else ""),
        _field(lines, "Capabilities") or _field(lines, "Supported capabilities"),
    )


def parse_devices(text: str) -> List[Device]:
    """Parse `Device <addr> <name>` lines from list/scan output."""
    devices, seen = [], set()
    for line in (text or "").splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) >= 2 and parts[0].lower() == "device" and _MAC.match(parts[1]):
            address = parts[1].upper()
            if address not in seen:
                seen.add(address)
                devices.append(Device(address, parts[2].strip() if len(parts) == 3 else ""))
    return devices


def parse_info(text: str, address: str) -> Device:
    """Parse `bluetoothctl info <addr>` into a Device (missing fields stay unknown)."""
    lines = (text or "").splitlines()
    rssi = _field(lines, "RSSI")
    try:
        level = int(rssi.split()[0]) if rssi else None
    except ValueError:
        level = None
    return Device(
        address.upper(),
        _field(lines, "Name"),
        _field(lines, "Icon") or _field(lines, "Type"),
        level,
        bool(_yes(_field(lines, "Paired"))),
        bool(_yes(_field(lines, "Trusted"))),
        bool(_yes(_field(lines, "Connected"))),
    )


def merge_device(base: Device, info: Device) -> Device:
    """Fill blanks in *base* from *info* (info wins for status fields)."""
    return Device(
        base.address,
        base.name or info.name,
        base.kind or info.kind,
        base.rssi if base.rssi is not None else info.rssi,
        info.paired or base.paired,
        info.trusted or base.trusted,
        info.connected or base.connected,
    )


# ------------------------------------------------------------------ operations
def adapter_info(runner=None, which=None, timeout=None) -> List[Adapter]:
    """Return adapters with details; [] means none found or Bluetooth unavailable."""
    which = which or executor.find_executable
    if which("bluetoothctl") is None:
        return []
    listed = _run(["bluetoothctl", "list"], runner, timeout or DEFAULT_TIMEOUT)
    if not listed.ok:
        get_logger().debug("bluetoothctl list failed: %s %s", listed.error, listed.output[:200])
        return []
    adapters = parse_list(listed.output)
    detailed = []
    for adapter in adapters:
        result = _run(["bluetoothctl", "show", adapter.address], runner, timeout or DEFAULT_TIMEOUT)
        detailed.append(merge_adapter(adapter, parse_show(result.output, adapter.address)) if result.ok else adapter)
    return detailed


def merge_adapter(base: Adapter, detail: Adapter) -> Adapter:
    return Adapter(
        base.address,
        detail.name or base.name,
        detail.powered if detail.powered is not None else base.powered,
        detail.discoverable if detail.discoverable is not None else base.discoverable,
        detail.pairable if detail.pairable is not None else base.pairable,
        detail.controller or base.controller,
        detail.capabilities or base.capabilities,
    )


def paired_devices(adapter: str = "", runner=None, which=None, timeout=None) -> List[Device]:
    """List paired devices; optionally restricted to one adapter address."""
    which = which or executor.find_executable
    if which("bluetoothctl") is None:
        return []
    argv = ["bluetoothctl", "devices", "Paired"]
    if adapter:
        argv.insert(2, adapter)
    result = _run(argv, runner, timeout or DEFAULT_TIMEOUT)
    if not result.ok:
        get_logger().debug("bluetoothctl %s failed: %s", " ".join(argv), result.error or result.returncode)
        return []
    devices = []
    for device in parse_devices(result.output):
        info = _run(["bluetoothctl", "info", device.address], runner, timeout or DEFAULT_TIMEOUT)
        devices.append(merge_device(device, parse_info(info.output, device.address)) if info.ok else device)
    return devices


def scan(timeout: float = SCAN_TIMEOUT, runner=None, which=None) -> ScanResult:
    """Explicitly scan for nearby devices for at most *timeout* seconds, then stop.

    A timeout is a normal way to end a scan: ``bluetoothctl`` is killed by the executor
    and the discovered `Device` lines are kept. `scan off` is always attempted.
    """
    which = which or executor.find_executable
    result = ScanResult()
    if which("bluetoothctl") is None:
        result.warnings.append("bluetoothctl is not installed; cannot scan.")
        return result
    discovery = _run(["bluetoothctl", "scan", "on"], runner, timeout)
    if discovery.timed_out:
        result.timed_out = True
    if discovery.interrupted:
        result.interrupted = True
    if discovery.error:
        result.warnings.append(f"Scan could not start: {discovery.output.strip() or discovery.error}")
    else:
        result.devices = parse_devices(discovery.output)
    stopped = _run(["bluetoothctl", "scan", "off"], runner, min(DEFAULT_TIMEOUT, timeout))
    if not stopped.ok and not stopped.timed_out:
        result.warnings.append("Could not stop the scan cleanly; check bluetoothctl state.")
    return result


def rfkill_state(runner=None, timeout=None) -> Optional[List[str]]:
    """Blocked adapter descriptions from `rfkill list bluetooth`, or None if unknown."""
    result = _run(["rfkill", "list", "bluetooth"], runner, timeout or DEFAULT_TIMEOUT)
    if not result.ok or not result.output.strip():
        return None
    blocked = []
    current = ""
    for line in result.output.splitlines():
        stripped = line.strip()
        if stripped and not stripped[0].isspace() and stripped.endswith(":"):
            current = stripped.rstrip(":")
        if "soft blocked:" in stripped.lower() and "yes" in stripped.lower():
            blocked.append(f"{current}: soft-blocked")
        if "hard blocked:" in stripped.lower() and "yes" in stripped.lower():
            blocked.append(f"{current}: hard-blocked")
    return blocked


def diagnostics(runner=None, which=None, sysfs_root: str = "/sys", timeout=None) -> List[Check]:
    """Five-state, read-only diagnostics; never raises when Bluetooth is absent."""
    which = which or executor.find_executable
    timeout = timeout or DEFAULT_TIMEOUT
    checks: List[Check] = []

    try:
        names = [n for n in os.listdir(os.path.join(sysfs_root, "class", "bluetooth")) if n.startswith("hci")]
    except OSError:
        names = []
    if names:
        checks.append(Check("hardware", "Bluetooth hardware", PASS, f"Found {len(names)} adapter(s): {', '.join(sorted(names))}."))
    else:
        checks.append(Check("hardware", "Bluetooth hardware", UNAVAILABLE, "No Bluetooth adapter was found.",
                            "Enable Bluetooth in your laptop's hardware switch/UEFI, or plug in a USB adapter."))

    daemon = which("bluetoothd") or (
        "/usr/lib/bluetooth/bluetoothd" if os.path.isfile("/usr/lib/bluetooth/bluetoothd") else None
    )
    if daemon:
        checks.append(Check("bluez", "BlueZ stack", PASS, f"BlueZ daemon found at {daemon}."))
    else:
        checks.append(Check("bluez", "BlueZ stack", FAIL, "BlueZ is not installed.",
                            "Install bluez with your package manager (see the Linux installation docs)."))

    if which("systemctl"):
        state = _run(["systemctl", "is-active", "bluetooth"], runner, timeout)
        active = state.output.strip().lower()
        if state.ok and active == "active":
            checks.append(Check("service", "bluetoothd service", PASS, "The bluetoothd service is active."))
        elif state.error == "not-found":
            checks.append(Check("service", "bluetoothd service", UNAVAILABLE, "systemctl is unavailable."))
        elif active == "inactive" or active == "failed" or state.returncode != 0:
            checks.append(Check("service", "bluetoothd service", WARN,
                                f"bluetoothd is not active ({active or 'unknown'}).",
                                "Start it with: sudo systemctl start bluetooth (not done by Sword)."))
        else:
            checks.append(Check("service", "bluetoothd service", UNAVAILABLE,
                                f"Service state could not be determined: {active or 'no output'}."))
    else:
        checks.append(Check("service", "bluetoothd service", SKIP, "No systemctl: service state not checked."))

    ctl = which("bluetoothctl")
    checks.append(Check("bluetoothctl", "bluetoothctl utility", PASS, f"Found at {ctl}.") if ctl else
                  Check("bluetoothctl", "bluetoothctl utility", FAIL, "bluetoothctl is not installed.",
                        "Install the bluez package (bluez-utils on some distributions)."))

    blocked = rfkill_state(runner, timeout)
    if blocked:
        checks.append(Check("rfkill", "Blocked adapters", WARN, "; ".join(blocked) + ".",
                            "Unblock with: sudo rfkill unblock bluetooth (not done by Sword)."))
    elif blocked == []:
        checks.append(Check("rfkill", "Blocked adapters", PASS, "No adapter is reported as blocked."))
    else:
        checks.append(Check("rfkill", "Blocked adapters", UNAVAILABLE,
                            "rfkill is unavailable, so blocked state could not be checked."))
    return checks


def verdict(checks: List[Check]) -> str:
    """One conclusive sentence, safe for empty/incomplete check lists."""
    if not checks:
        return "Bluetooth could not be checked."
    bad = [c.name for c in checks if c.status == FAIL]
    if bad:
        return "Bluetooth is not ready: " + ", ".join(bad) + " failed."
    good = sum(c.status == PASS for c in checks)
    return f"Bluetooth checks finished: {good} passed and {len(checks) - good} inconclusive."
