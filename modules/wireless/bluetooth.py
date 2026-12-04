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

from core import executor, privilege
from core.dependencies import adapters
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


def scan(timeout: float = SCAN_TIMEOUT, runner=None, which=None, check_block: bool = True) -> ScanResult:
    """Explicitly scan for nearby devices for at most *timeout* seconds, then stop.

    A timeout is a normal way to end a scan: ``bluetoothctl`` is killed by the executor
    and the discovered `Device` lines are kept. `scan off` is always attempted after a
    started scan. A hard or soft rfkill block prevents a useless scan: the user must
    resolve it explicitly (unblocking is offered for soft blocks only).
    """
    which = which or executor.find_executable
    result = ScanResult()
    if which("bluetoothctl") is None:
        result.warnings.append("bluetoothctl is not installed; cannot scan.")
        return result
    if check_block:
        block = blocker_state(runner, timeout, which)
        if block.kind == HARD:
            result.warnings.append("Bluetooth is hard-blocked; no scan was started. " + block.details)
            return result
        if block.kind == SOFT:
            result.warnings.append("Bluetooth is soft-blocked; no scan was started. "
                                   "Use Bluetooth > Unblock Bluetooth after confirming.")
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


@dataclass(frozen=True)
class BlockState:
    """Parsed rfkill state. SOFT can be unblocked by the user; HARD never can."""
    kind: str  # NONE | SOFT | HARD | UNKNOWN
    details: str = ""

    @property
    def blocked(self) -> bool:
        return self.kind in (SOFT, HARD)


NONE, SOFT, HARD, UNKNOWN = "NONE", "SOFT", "HARD", "UNKNOWN"


def parse_rfkill(text: str) -> List[dict]:
    """Parse `rfkill list bluetooth` into {index, name, soft, hard} records."""
    devices: List[dict] = []
    current: Optional[dict] = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        header = re.match(r"^(\d+):\s*(.*?)\s*$", line)
        if header:
            current = {"index": header.group(1), "name": header.group(2).strip(), "soft": None, "hard": None}
            devices.append(current)
            continue
        if current is None:
            continue
        match = re.match(r"^(soft|hard)\s+blocked:\s*(yes|no)", line, re.I)
        if match:
            current[match.group(1).lower()] = match.group(2).lower() == "yes"
    return devices


def blocker_state(runner=None, timeout=None, which=None) -> BlockState:
    """SOFT/HARD/NONE/UNKNOWN from rfkill. Missing rfkill is UNKNOWN (never fatal)."""
    which = which or executor.find_executable
    if which("rfkill") is None:
        return BlockState(UNKNOWN, "rfkill is not installed; block state cannot be checked.")
    result = _run(["rfkill", "list", "bluetooth"], runner, timeout or DEFAULT_TIMEOUT)
    if not result.ok or not result.output.strip():
        return BlockState(UNKNOWN, (result.output.strip() or result.error or "rfkill returned no data")[:200])
    devices = parse_rfkill(result.output)
    if not devices:
        return BlockState(UNKNOWN, "rfkill reported no Bluetooth devices.")
    hard = [d for d in devices if d["hard"] is True]
    soft = [d for d in devices if d["soft"] is True]
    label = lambda items: ", ".join(f"{d['index']}: {d['name']}" for d in items)  # noqa: E731 - tiny local formatter
    if hard:
        return BlockState(HARD, f"Hard-blocked: {label(hard)}. A hardware switch or UEFI setting must be changed.")
    if soft:
        return BlockState(SOFT, f"Soft-blocked: {label(soft)}.")
    return BlockState(NONE, "No adapter is reported as blocked.")


def rfkill_state(runner=None, timeout=None) -> Optional[List[str]]:
    """Backward-compatible list of blocked adapter descriptions (None = unknown)."""
    state = blocker_state(runner, timeout)
    if state.kind == UNKNOWN:
        return None
    if state.kind == NONE:
        return []
    return [state.details]


@dataclass(frozen=True)
class InitManager:
    name: str
    binary: str
    status: tuple
    start: tuple
    enabled: tuple
    enable: tuple


INIT_MANAGERS = (
    InitManager("systemd", "systemctl", ("systemctl", "is-active", "bluetooth"),
                ("systemctl", "start", "bluetooth"), ("systemctl", "is-enabled", "bluetooth"),
                ("systemctl", "enable", "bluetooth")),
    InitManager("runit", "sv", ("sv", "status", "bluetooth"), ("sv", "start", "bluetooth"),
                ("test", "-e", "/var/service/bluetooth"),
                ("ln", "-s", "/etc/sv/bluetooth", "/var/service/bluetooth")),
    InitManager("OpenRC", "rc-service", ("rc-service", "bluetooth", "status"),
                ("rc-service", "bluetooth", "start"), ("rc-update", "show", "bluetooth"),
                ("rc-update", "add", "bluetooth", "default")),
    InitManager("SysVinit", "service", ("service", "bluetooth", "status"),
                ("service", "bluetooth", "start"), ("test", "-e", "/etc/rc2.d/S01bluetooth"),
                ("update-rc.d", "bluetooth", "defaults")),
)


def detect_init(which=None) -> Optional[InitManager]:
    """Pick the first available init manager; systemd is preferred on hybrid hosts."""
    which = which or executor.find_executable
    for manager in INIT_MANAGERS:
        if which(manager.binary):
            return manager
    return None


def service_status(runner=None, which=None, timeout=None, init=None) -> dict:
    """Read-only status and boot-enable state across systemd/runit/OpenRC/SysVinit."""
    which = which or executor.find_executable
    init = init or detect_init(which)
    if init is None:
        return {"status": SKIP, "detail": "No supported service manager (systemctl/sv/rc-service/service) is available.",
                "manager": "none", "enabled": "unknown"}
    result = _run(list(init.status), runner, timeout or DEFAULT_TIMEOUT)
    output = result.output.strip().lower()
    first = output.splitlines()[0] if output else ""
    active = result.ok and (output == "active" or "* status: run" in first or "is running" in output
                            or "is running" in first or "running" in first)
    status = PASS if active else WARN
    detail = f"bluetoothd is {'active' if active else 'not running'} ({init.name})."
    if not active and output:
        detail += f" Manager said: {output.splitlines()[0][:120]}"
    enabled = "unknown"
    check = _run(list(init.enabled), runner, timeout or DEFAULT_TIMEOUT)
    # is-enabled / test -e use exit status; rc-update show lists the service on success.
    enabled = "yes" if check.ok else "no"
    return {"status": status, "detail": detail, "manager": init.name, "enabled": enabled}


def service_state(runner=None, which=None, timeout=None) -> tuple:
    """Backward-compatible (status, detail) view of :func:`service_status`."""
    result = service_status(runner, which, timeout)
    return result["status"], result["detail"]


def _privileged(argv, reason, timeout=None):
    """Explain and run one elevated command through the central privilege helper."""
    if not privilege.confirm_elevation(argv, reason):
        return None
    return privilege.run_privileged(argv, timeout=timeout or DEFAULT_TIMEOUT)


def service_action(action: str, runner=None, which=None, timeout=None, init=None, sysfs_root: str = "/sys") -> dict:
    """Start or enable bluetoothd via the detected init system (explicit confirmation only)."""
    which = which or executor.find_executable
    init = init or detect_init(which)
    if init is None:
        return {"ok": False, "status": UNAVAILABLE, "message": "No supported init system was detected."}
    if not adapters(sysfs_root):
        return {"ok": False, "status": UNAVAILABLE, "message": "No Bluetooth adapter is present."}
    if which("bluetoothd") is None and not os.path.isfile("/usr/lib/bluetooth/bluetoothd"):
        return {"ok": False, "status": FAIL, "message": "BlueZ bluetoothd is not installed."}
    argv = list(init.start if action == "start" else init.enable)
    reason = ("Start bluetoothd now using " + init.name + "; Sword runs only this one command as root."
              if action == "start" else
              "Enable Bluetooth at boot using " + init.name + "; this is a persistent system change.")
    result = _privileged(argv, reason, timeout)
    if result is None:
        return {"ok": False, "status": SKIP, "message": "Cancelled by user."}
    if not result.ok:
        return {"ok": False, "status": WARN,
                "message": f"{init.name} rejected the command: {result.output.strip() or result.error}"}
    state = service_status(runner, which, timeout, init)
    return {"ok": True, "status": state["status"], "manager": init.name,
            "message": f"{action.title()} requested via {init.name}; status: {state['detail']}",
            "enabled": state["enabled"]}


def readiness(runner=None, which=None, sysfs_root: str = "/sys", timeout=None) -> dict:
    """Combined readiness snapshot used by the menu before scanning/unblocking."""
    checks = diagnostics(runner=runner, which=which, sysfs_root=sysfs_root, timeout=timeout)
    block = blocker_state(runner, timeout, which)
    service = service_status(runner, which, timeout)
    return {"checks": checks, "block": block, "service": service}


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

    state = service_status(runner, which, timeout)
    advice = "" if state["status"] == PASS else (
        "Use Bluetooth > Start Bluetooth Service in the menu (explicit confirmation); "
        f"detected manager: {state['manager']}, enabled at boot: {state['enabled']}."
    )
    checks.append(Check("service", "bluetoothd service", state["status"], state["detail"], advice))

    ctl = which("bluetoothctl")
    checks.append(Check("bluetoothctl", "bluetoothctl utility", PASS, f"Found at {ctl}.") if ctl else
                  Check("bluetoothctl", "bluetoothctl utility", FAIL, "bluetoothctl is not installed.",
                        "Install the bluez package (bluez-utils on some distributions)."))

    block = blocker_state(runner, timeout, which)
    if block.kind == SOFT:
        checks.append(Check("rfkill", "Blocked adapters", WARN, block.details,
                            "Use Bluetooth > Unblock Bluetooth (explicit confirmation required)."))
    elif block.kind == HARD:
        checks.append(Check("rfkill", "Blocked adapters", WARN, block.details,
                            "Sword never bypasses a hard block; use the hardware switch or UEFI setting."))
    elif block.kind == NONE:
        checks.append(Check("rfkill", "Blocked adapters", PASS, block.details))
    else:
        checks.append(Check("rfkill", "Blocked adapters", UNAVAILABLE, block.details))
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
