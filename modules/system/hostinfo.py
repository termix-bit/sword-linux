"""Read-only Linux host inspection from /proc and /etc (no root needed; every function takes its roots as parameters)."""
from __future__ import annotations

import os
import pwd
import socket
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT",
              "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}


@dataclass(frozen=True)
class Socket:
    proto: str
    local: str
    port: int
    remote: str
    remote_port: int
    state: str
    inode: int
    uid: int
    pid: Optional[int] = None
    process: str = ""

    @property
    def exposed(self) -> bool:
        """Listening on all interfaces (not just loopback)."""
        # B104 false positive: comparing parsed addresses, never binding a socket.
        return self.state == "LISTEN" and self.local in ("0.0.0.0", "::")  # nosec B104


@dataclass(frozen=True)
class Proc:
    pid: int
    user: str
    name: str
    rss_kb: int
    cmdline: str


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str  # info | low | medium | high
    title: str
    detail: str
    advice: str = ""


def _hex_addr(text: str) -> str:
    raw = bytes.fromhex(text)
    if len(raw) == 4:
        return socket.inet_ntop(socket.AF_INET, raw[::-1])
    words = struct.unpack("<4I", raw)  # each 32-bit group is stored little-endian
    return socket.inet_ntop(socket.AF_INET6, struct.pack(">4I", *words))


def _state(proto: str, code: str, remote_port: int) -> str:
    if proto.startswith("tcp"):
        return TCP_STATES.get(code, code)
    if code == "07":  # UDP socket in the 'close' state that is not connected = bound and waiting for datagrams
        return "LISTEN" if remote_port == 0 else "UNCONNECTED"
    return "ESTABLISHED" if code == "01" else code


def parse_net_table(text: str, proto: str) -> List[Socket]:
    sockets = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 10:
            continue
        try:
            local, lport = fields[1].rsplit(":", 1)
            remote, rport = fields[2].rsplit(":", 1)
            sockets.append(Socket(proto, _hex_addr(local), int(lport, 16), _hex_addr(remote), int(rport, 16),
                                  _state(proto, fields[3], int(rport, 16)),
                                  int(fields[9]), int(fields[7])))
        except (ValueError, OSError):
            continue  # malformed row: skip it rather than abort the whole table
    return sockets


def inode_owners(proc_root: Path = Path("/proc")) -> Tuple[Dict[int, Tuple[int, str]], int]:
    """socket inode -> (pid, process name) for processes we may inspect; second value = unreadable processes."""
    owners: Dict[int, Tuple[int, str]] = {}
    unreadable = 0
    for entry in Path(proc_root).iterdir():
        if not entry.name.isdigit():
            continue
        try:
            name = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
            for fd in (entry / "fd").iterdir():
                target = os.readlink(fd)
                if target.startswith("socket:["):
                    owners[int(target[8:-1])] = (int(entry.name), name)
        except PermissionError:
            unreadable += 1  # other users' processes: visible only to root
        except OSError:
            continue  # process exited while we looked
    return owners, unreadable


def list_sockets(proc_root: Path = Path("/proc"), listening_only: bool = True) -> Tuple[List[Socket], int]:
    sockets: List[Socket] = []
    for table, proto in (("tcp", "tcp"), ("tcp6", "tcp6"), ("udp", "udp"), ("udp6", "udp6")):
        try:
            sockets += parse_net_table((Path(proc_root) / "net" / table).read_text(encoding="utf-8"), proto)
        except OSError:
            continue  # IPv6 may be disabled
    owners, unreadable = inode_owners(Path(proc_root))
    result = []
    for s in sockets:
        if listening_only and s.state != "LISTEN":
            continue
        pid, name = owners.get(s.inode, (None, ""))
        result.append(Socket(s.proto, s.local, s.port, s.remote, s.remote_port, s.state, s.inode, s.uid, pid, name))
    return sorted(result, key=lambda s: (s.port, s.proto)), unreadable


def _user(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def list_processes(proc_root: Path = Path("/proc"), limit: int = 40) -> List[Proc]:
    procs = []
    for entry in Path(proc_root).iterdir():
        if not entry.name.isdigit():
            continue
        try:
            status = (entry / "status").read_text(encoding="utf-8", errors="replace")
            fields = {}
            for line in status.splitlines():
                key, _, value = line.partition(":")
                fields[key] = value.strip()
            cmdline = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", errors="replace").strip()
            rss = int(fields.get("VmRSS", "0 kB").split()[0]) if fields.get("VmRSS") else 0
            procs.append(Proc(int(entry.name), _user(int(fields.get("Uid", "0").split()[0])), fields.get("Name", "?"), rss, cmdline[:120]))
        except (OSError, ValueError, IndexError):
            continue  # process vanished or is unreadable
    return sorted(procs, key=lambda p: -p.rss_kb)[:limit]


def _read(path: Path) -> Optional[str]:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def effective_sshd_settings(path: Path, base: Path, depth: int = 0, etc_root: Path = Path("/etc")) -> Optional[Dict[str, str]]:
    """Global sshd settings as sshd would apply them: first value wins, Include files are expanded in place,
    parsing stops at the first Match block (settings after it are conditional)."""
    text = _read(path)
    if text is None or depth > 3:
        return None if depth == 0 else {}
    values: Dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        key, value = parts[0].lower(), (parts[1].strip().lower() if len(parts) == 2 else "")
        if key == "match":
            break
        if key == "include":
            for pattern in value.split():
                if pattern.startswith("/etc/"):  # absolute paths are interpreted inside the inspected /etc root
                    pattern = str(Path(etc_root) / pattern[len("/etc/"):])
                matches = Path("/").glob(pattern.lstrip("/")) if pattern.startswith("/") else Path(base).glob(pattern)
                for included in sorted(matches):
                    for k, v in (effective_sshd_settings(included, base, depth + 1, etc_root) or {}).items():
                        values.setdefault(k, v)
            continue
        values.setdefault(key, value)
    return values


def hardening_findings(proc_root: Path = Path("/proc"), etc_root: Path = Path("/etc")) -> List[Finding]:
    """Quick read-only posture check. Each finding says what was read; unreadable items are reported, not guessed."""
    out: List[Finding] = []
    sysctl = Path(proc_root) / "sys"

    def check(rel, code, bad, severity, title, detail, advice):
        value = _read(sysctl / rel)
        if value is None:
            out.append(Finding(code, "info", f"{title}: could not read {rel}", "The setting is not available here.", ""))
        elif bad(value):
            out.append(Finding(code, severity, title, f"{rel} = {value}. {detail}", advice))

    check("kernel/randomize_va_space", "ASLR", lambda v: v != "2", "high", "ASLR is not fully enabled", "Address-space randomisation is reduced.", "Set kernel.randomize_va_space=2.")
    check("net/ipv4/ip_forward", "IP_FORWARD", lambda v: v == "1", "low", "IPv4 forwarding is enabled", "Fine for routers/containers hosts, unexpected on workstations.", "Disable net.ipv4.ip_forward unless this host routes.")
    check("kernel/kptr_restrict", "KPTR", lambda v: v == "0", "medium", "Kernel pointers are exposed", "Unprivileged users can read kernel addresses.", "Set kernel.kptr_restrict=1 or 2.")
    check("net/ipv4/conf/all/accept_redirects", "REDIRECTS", lambda v: v == "1", "low", "ICMP redirects are accepted", "A neighbour can alter routing.", "Set net.ipv4.conf.all.accept_redirects=0.")
    check("net/ipv4/tcp_syncookies", "SYNCOOKIES", lambda v: v == "0", "low", "TCP SYN cookies are off", "Weaker SYN-flood resistance.", "Set net.ipv4.tcp_syncookies=1.")
    passwd = _read(Path(etc_root) / "passwd")
    if passwd is None:
        out.append(Finding("PASSWD", "info", "Could not read /etc/passwd", ""))
    else:
        root_like = [l.split(":")[0] for l in passwd.splitlines() if l.count(":") >= 3 and l.split(":")[2] == "0" and l.split(":")[0] != "root"]
        if root_like:
            out.append(Finding("UID0", "high", "Extra accounts with UID 0", f"UID 0 besides root: {', '.join(root_like)}", "Investigate; only root should have UID 0."))
    sshd_main = Path(etc_root) / "ssh" / "sshd_config"
    if sshd_main.exists():
        values = effective_sshd_settings(sshd_main, Path(etc_root) / "ssh", 0, Path(etc_root))
        if values is None:
            out.append(Finding("SSHD_UNREADABLE", "info", "Could not read sshd_config", "Permission denied or unreadable file.", ""))
        else:
            root_login = values.get("permitrootlogin", "prohibit-password")
            if root_login == "yes":
                out.append(Finding("SSH_ROOT", "high", "sshd allows direct root login", "PermitRootLogin yes", "Use PermitRootLogin no (or prohibit-password)."))
            if values.get("passwordauthentication", "yes") == "yes":
                source = "set explicitly" if "passwordauthentication" in values else "not set, so the OpenSSH default 'yes' applies"
                out.append(Finding("SSH_PASSWORD", "low", "sshd allows password logins", f"PasswordAuthentication yes ({source})", "Prefer key-based authentication."))
    if not out:
        out.append(Finding("OK", "info", "No problems found in the checked settings", "Only the settings listed in the docs are checked; this is not a full audit."))
    return out
