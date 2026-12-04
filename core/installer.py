"""Safe, non-shell installation helpers for dependencies not in a distribution repo.

All subprocesses go through ``core.executor``. Downloads use HTTPS via urllib, are
size-limited, verified against a published SHA-256 checksum when one exists, and are
extracted without allowing path traversal. No `curl | sh`, no sudo pip, no writes to
system Python.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Optional, Sequence

from core import executor, privilege, tools

API = "https://api.github.com/repos/{repo}/releases/tags/{tag}"
MAX_DOWNLOAD = 128 * 1024 * 1024
TIMEOUT = 30

# Pinned versions: predictable, reviewable installations.
PINNED = {
    "maigret": "maigret>=1.0,<2",       # bounded; override with SWORD_MAIGRET_VERSION
    "ffuf": "v2.3.0",
    "rustscan": "2.4.1",
    "sqlmap": "1.10.12",
    "whatweb": "v0.6.4",
}

# Ordered fallback chains. "source" is a documented manual last resort, never a shell script.
STRATEGIES = {
    "hping3": ("repository", "source"),
    "rustscan": ("repository", "official-release", "cargo", "source"),
    "sqlmap": ("repository", "git", "source"),
    "ffuf": ("repository", "official-release", "go", "source"),
    "whatweb": ("repository", "git", "source"),
    "maigret": ("venv", "repository"),
    "kismet": ("repository", "source"),
    "exiftool": ("repository", "source"),
    "nmcli": ("repository", "manual"),
    "bluetoothctl": ("repository", "source"),
}

RELEASES = {
    "rustscan": {
        "repo": "RustScan/RustScan",
        "tag": PINNED["rustscan"],
        "binary": "rustscan",
        "assets": {
            "x86_64": ("x86_64-linux-rustscan.tar.gz.zip", "x86_64-linux-rustscan.tar.gz.1.zip"),
            "aarch64": ("aarch64-linux-rustscan.zip",),
        },
    },
    "ffuf": {
        "repo": "ffuf/ffuf",
        "tag": PINNED["ffuf"],
        "binary": "ffuf",
        "assets": {
            "x86_64": ("linux_amd64.tar.gz", "linux_amd64.zip"),
            "aarch64": ("linux_arm64.tar.gz", "linux_arm64.zip"),
        },
    },
}
GIT_SOURCES = {
    "sqlmap": ("https://github.com/sqlmapproject/sqlmap.git", "~/sqlmap", "sqlmap.py", PINNED["sqlmap"]),
    "whatweb": ("https://github.com/urbanadventurer/WhatWeb.git", "~/WhatWeb", "whatweb", PINNED["whatweb"]),
}
VENV_PACKAGES = {"maigret": PINNED["maigret"]}
MANUAL_SOURCES = {
    "kismet": "https://www.kismetwireless.net/docs/readme/installing/",
    "hping3": "Build from https://github.com/antirez/hping or install from your distribution",
    "exiftool": "https://exiftool.org/install.html",
    "nmcli": "Install NetworkManager with your distribution (service is not started by Sword)",
    "bluetoothctl": "Install bluez/bluez-utils with your distribution",
    "sqlmap": "git clone --depth 1 --branch " + PINNED["sqlmap"] + " https://github.com/sqlmapproject/sqlmap.git ~/sqlmap",
    "whatweb": "git clone --depth 1 --branch " + PINNED["whatweb"] + " https://github.com/urbanadventurer/WhatWeb.git ~/WhatWeb",
}


def _valid_url(url: str) -> bool:
    """Only HTTPS downloads from GitHub's API/release hosts are allowed."""
    from urllib.parse import urlparse

    parsed = urlparse(url)
    return parsed.scheme == "https" and parsed.hostname in ("api.github.com", "github.com", "objects.githubusercontent.com")


def _get_json(url: str) -> dict:
    if not _valid_url(url):
        raise ValueError("Refusing to fetch from an untrusted URL")
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                                   "User-Agent": "sword-linux-installer"})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:  # nosec B310 - HTTPS host validated above
        return json.loads(response.read(1024 * 1024).decode("utf-8"))


def _download(url: str, path: Path) -> None:
    if not _valid_url(url):
        raise ValueError("Refusing to download from an untrusted URL")
    request = urllib.request.Request(url, headers={"User-Agent": "sword-linux-installer"})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:  # nosec B310 - HTTPS host validated above
        length = response.headers.get("Content-Length")
        if length and int(length) > MAX_DOWNLOAD:
            raise ValueError(f"Download too large ({length} bytes)")
        data = response.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise ValueError("Download exceeded the size limit")
    path.write_bytes(data)


def _checksum_for(text: str, asset_name: str) -> Optional[str]:
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-1].strip("*") == asset_name:
            digest = parts[0].lower()
            return digest if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest) else None
    return None


def _safe_zip(archive: Path, destination: Path, binary: str) -> Optional[Path]:
    found = None
    with zipfile.ZipFile(archive) as handle:
        for member in handle.infolist():
            name = member.filename
            if name.startswith("/") or ".." in Path(name).parts:
                raise ValueError("Unsafe path in downloaded archive")
            if member.is_dir():
                continue
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            handle.extract(member, destination)
            if os.path.basename(name) == binary:
                found = target
    return found


def _safe_tar(archive: Path, destination: Path, binary: str) -> Optional[Path]:
    found = None
    with tarfile.open(archive) as handle:
        for member in handle.getmembers():
            if member.name.startswith("/") or ".." in Path(member.name).parts or not (member.isfile() or member.isdir()):
                raise ValueError("Unsafe path in downloaded archive")
            handle.extract(member, destination)
            if member.isfile() and os.path.basename(member.name) == binary:
                found = destination / member.name
    return found


def _finalize(binary_path: Path, venv: str) -> dict:
    target_dir = Path(venv) / "bin"
    if not target_dir.is_dir():
        return {"ok": False, "message": f"Virtualenv bin directory not found: {target_dir}"}
    target = target_dir / binary_path.name
    shutil.copy2(binary_path, target)
    target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    check = executor.run([str(target), "--version"], timeout=15, max_output=8192)
    if check.error or check.returncode not in (0, 1):  # some tools exit 1 for --version
        return {"ok": False, "message": f"Installed binary failed its version check: {check.output.strip()[:200]}"}
    return {"ok": True, "path": str(target), "message": f"Installed {target.name} into the Sword virtualenv."}


def install_release(key: str, venv: str, arch: str, fetch: bool = True) -> dict:
    """Install a GitHub release binary, verifying a checksum when the publisher provides one."""
    spec = RELEASES[key]
    if arch not in spec["assets"]:
        return {"ok": False, "unsupported": True,
                "message": f"No {key} release asset is published for architecture {arch}."}
    if not fetch:
        return {"ok": False, "message": "Fetching is disabled; use the documented manual installation."}
    try:
        release = _get_json(API.format(repo=spec["repo"], tag=spec["tag"]))
        assets = {a["name"]: a["browser_download_url"] for a in release.get("assets", [])}
        name = next((n for n in assets if any(pattern in n for pattern in spec["assets"][arch])
                     and n.endswith((".zip", ".tar.gz"))), None)
        if not name:
            return {"ok": False, "message": f"Release asset for {key}/{arch} not found at {spec['repo']}."}
        with tempfile.TemporaryDirectory(prefix="sword-release-") as tmp:
            directory = Path(tmp)
            archive = directory / name
            _download(assets[name], archive)
            checksum_asset = next((n for n in assets if "checksum" in n.lower() or n.endswith(".sha256")), None)
            verified = False
            if checksum_asset:
                checksum_file = directory / checksum_asset
                _download(assets[checksum_asset], checksum_file)
                expected = _checksum_for(checksum_file.read_text(encoding="utf-8", errors="replace"), name)
                if not expected:
                    return {"ok": False, "message": "Published checksum file had no matching SHA-256 entry."}
                actual = hashlib.sha256(archive.read_bytes()).hexdigest()
                if actual != expected:
                    return {"ok": False, "message": "Downloaded release failed SHA-256 verification."}
                verified = True
            extracted = directory / "unpacked"
            extracted.mkdir()
            binary = _safe_zip(archive, extracted, spec["binary"]) if name.endswith(".zip") else \
                     _safe_tar(archive, extracted, spec["binary"])
            if binary is None or not binary.is_file():
                return {"ok": False, "message": f"Release archive did not contain {spec['binary']}."}
            result = _finalize(binary, venv)
    except (OSError, ValueError, KeyError, urllib.error.URLError, zipfile.BadZipFile, tarfile.TarError) as exc:
        return {"ok": False, "message": f"Could not install {key}: {exc.__class__.__name__}: {exc}"}
    result["checksum_verified"] = verified
    return result


def install_git(key: str, fetch: bool = True) -> dict:
    url, target, expected, tag = GIT_SOURCES[key]
    destination = Path(os.path.expanduser(target))
    if (destination / expected).is_file():
        return {"ok": True, "message": f"{key} is already present at {destination}; nothing to do."}
    if not fetch:
        return {"ok": False, "message": "Fetching is disabled; use the documented manual installation."}
    if not executor.find_executable("git"):
        return {"ok": False, "message": "git is not installed; install it with your package manager first."}
    result = executor.run(["git", "clone", "--depth", "1", "--branch", tag, url, str(destination)],
                          timeout=180, max_output=65536)
    if not result.ok or not (destination / expected).is_file():
        return {"ok": False, "message": f"git clone failed: {result.output.strip()[:300]}"}
    return {"ok": True, "path": str(destination / expected), "message": f"Installed {key} from its official repository."}


def install_venv(key: str, venv: str, fetch: bool = True) -> dict:
    python = str(Path(venv) / "bin" / "python")
    if not Path(python).is_file():
        return {"ok": False, "message": f"Virtualenv Python not found: {python}"}
    check = executor.run([python, "-c", f"import importlib.util,sys;sys.exit(0 if importlib.util.find_spec('{VENV_PACKAGES[key]}') else 1)"],
                         timeout=15, max_output=4096)
    if check.ok:
        return {"ok": True, "message": f"{key} is already installed in the virtualenv."}
    if not fetch:
        return {"ok": False, "message": "Fetching is disabled; use the documented manual installation."}
    result = executor.run([python, "-m", "pip", "install", VENV_PACKAGES[key]], timeout=300, max_output=65536)
    if not result.ok:
        return {"ok": False, "message": f"pip install failed: {result.output.strip()[:300]}"}
    return {"ok": True, "message": f"Installed {key} into the Sword virtualenv (not system Python)."}


def _copy_to_venv(source: Path, venv: str, binary: str) -> dict:
    target_dir = Path(venv) / "bin"
    if not target_dir.is_dir():
        return {"ok": False, "message": f"Virtualenv bin directory not found: {target_dir}"}
    target = target_dir / binary
    shutil.copy2(source, target)
    target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return {"ok": True, "path": str(target)}


def install_go(key: str, venv: str, fetch: bool = True) -> dict:
    if not fetch:
        return {"ok": False, "message": "Fetching disabled; use: go install github.com/ffuf/ffuf/v2@" + PINNED["ffuf"]}
    if not executor.find_executable("go"):
        return {"ok": False, "message": "go is not installed; install the golang-go package first."}
    result = executor.run(["go", "install", f"github.com/ffuf/ffuf/v2@{PINNED['ffuf']}"],
                          timeout=600, max_output=65536)
    if not result.ok:
        return {"ok": False, "message": f"go install failed: {result.output.strip()[:300]}"}
    source = Path(os.path.expanduser("~/go/bin/ffuf"))
    return _copy_to_venv(source, venv, "ffuf") if source.is_file() else \
        {"ok": False, "message": "go install produced no ~/go/bin/ffuf binary."}


def install_cargo(key: str, venv: str, fetch: bool = True) -> dict:
    if not fetch:
        return {"ok": False, "message": "Fetching disabled; use: cargo install rustscan --version " + PINNED["rustscan"]}
    if not executor.find_executable("cargo"):
        return {"ok": False, "message": "cargo is not installed; install the Rust toolchain first."}
    result = executor.run(["cargo", "install", "rustscan", "--version", PINNED["rustscan"], "--locked"],
                          timeout=900, max_output=65536)
    if not result.ok:
        return {"ok": False, "message": f"cargo install failed: {result.output.strip()[:300]}"}
    source = Path(os.path.expanduser("~/.cargo/bin/rustscan"))
    return _copy_to_venv(source, venv, "rustscan") if source.is_file() else \
        {"ok": False, "message": "cargo install produced no ~/.cargo/bin/rustscan binary."}


def verify(key: str, venv: str = ".venv") -> bool:
    """Verify the executable is discoverable, with the virtualenv bin dir on PATH."""
    bin_dir = str((Path(venv) / "bin").resolve())
    previous = os.environ.get("PATH", "")
    os.environ["PATH"] = bin_dir + os.pathsep + previous if bin_dir not in previous.split(os.pathsep) else previous
    try:
        return tools.is_available(key)
    finally:
        os.environ["PATH"] = previous


def install_repository(key: str, manager: str, assume_yes: bool = True) -> dict:
    """Install a distribution package through Sword's central privilege helper."""
    from core.platform_manager import PackageManager

    spec = tools.get_spec(key)
    package = spec.packages.get(manager, "")
    if not package:
        return {"ok": False, "message": f"No {manager} package mapping for {key}."}
    binary = {"apt": "apt-get", "dnf": "dnf", "pacman": "pacman"}.get(manager, manager)
    argv = PackageManager(manager, binary).install_argv([package], assume_yes=True)
    reason = f"Install the {key} toolbox utility ({package}) from the distribution repository."
    if not assume_yes and not privilege.confirm_elevation(argv, reason):
        return {"ok": False, "status": "cancelled", "message": "User declined privileged installation."}
    result = privilege.run_privileged(argv, timeout=600, authenticate=not assume_yes)
    if not result.ok:
        return {"ok": False, "message": f"Package install failed: {result.output.strip()[:300]}"}
    return {"ok": True, "message": f"Installed {package} from the {manager} repository.", "package": package}


def install(key: str, manager: str = "apt", venv: str = ".venv", *, fetch: bool = True,
            assume_yes: bool = True, strategy: str | None = None) -> dict:
    """Try every safe strategy for *key* in order; verify the executable after each."""
    spec = tools.get_spec(key)
    if verify(key, venv):
        return {"ok": True, "message": f"{key} is already installed and verified; no action needed.",
                "strategy": "already-installed"}
    strategies = (strategy,) if strategy else STRATEGIES.get(key, ("repository",))
    attempts = []
    for current in strategies:
        if current == "repository":
            result = install_repository(key, manager, assume_yes)
        elif current == "venv":
            result = install_venv(key, venv, fetch)
        elif current == "git":
            result = install_git(key, fetch)
        elif current == "official-release":
            from core.dependencies import machine_arch

            result = install_release(key, venv, machine_arch(), fetch) if key in RELEASES else \
                {"ok": False, "message": "No official release is configured."}
        elif current == "go":
            result = install_go(key, venv, fetch)
        elif current == "cargo":
            result = install_cargo(key, venv, fetch)
        else:
            result = {"ok": False, "manual": MANUAL_SOURCES.get(key, tools.install_hint_for(spec, manager)),
                      "message": f"Automatic {current} installation is not available for {key}."}
        if result.get("ok") and verify(key, venv):
            return {**result, "strategy": current, "verified": True}
        attempts.append(f"{current}: {result.get('message', 'failed')}")
        if result.get("status") == "cancelled":
            break
    return {"ok": False, "attempts": attempts, "manual": MANUAL_SOURCES.get(key, tools.install_hint_for(spec, manager)),
            "message": f"All installation strategies failed for {key}."}


REPORT_FILE = Path(os.environ.get("SWORD_INSTALL_REPORT", ".install-report.json"))


def _parse_options(rest: Sequence[str]) -> dict:
    options = {"manager": "apt", "venv": ".venv", "fetch": True, "yes": True, "strategy": None}
    for name, key in (("--manager", "manager"), ("--venv", "venv"), ("--strategy", "strategy")):
        if name in rest:
            options[key] = rest[rest.index(name) + 1]
    if "--no-fetch" in rest:
        options["fetch"] = False
    if "--confirm" in rest:
        options["yes"] = False
    return options


def repair(manager: str = "apt", venv: str = ".venv", *, fetch: bool = True, assume_yes: bool = True) -> dict:
    """Install/repair only missing toolbox utilities, then save a structured report."""
    from core.dependencies import install_plan

    results = []
    for step in install_plan(manager, "full"):
        key = step["key"]
        if step["method"] == "repository":
            result = install(key, manager, venv, fetch=fetch, assume_yes=assume_yes, strategy="repository")
        else:
            result = install(key, manager, venv, fetch=fetch, assume_yes=assume_yes)
        result["key"] = key
        results.append(result)
        print(f"[{result['key']}] {'OK' if result.get('ok') else 'FAILED'}: {result.get('message', '')}", flush=True)
    report = {"results": results,
              "installed": [r["key"] for r in results if r.get("ok")],
              "failed": [r["key"] for r in results if not r.get("ok")],
              "manual": {r["key"]: r.get("manual", "") for r in results if not r.get("ok")}}
    try:
        REPORT_FILE.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass
    return report


def _cli(argv: Sequence[str]) -> int:
    if len(argv) >= 2 and argv[0] == "install":
        key, rest = argv[1], argv[2:]
        options = _parse_options(rest)
        try:
            result = install(key, options["manager"], options["venv"], fetch=options["fetch"],
                             assume_yes=options["yes"], strategy=options["strategy"])
        except (ValueError, KeyError) as exc:
            print(json.dumps({"ok": False, "message": str(exc)}))
            return 2
        print(json.dumps(result, ensure_ascii=False))
        return 0 if result.get("ok") else 1
    if argv and argv[0] == "repair":
        options = _parse_options(argv[1:])
        report = repair(options["manager"], options["venv"], fetch=options["fetch"], assume_yes=options["yes"])
        return 0 if not report["failed"] else 1
    if argv and argv[0] == "report":
        try:
            print(REPORT_FILE.read_text(encoding="utf-8"))
        except OSError:
            print(json.dumps({"results": [], "installed": [], "failed": [], "manual": {}}))
        return 0
    print("usage: python3 -m core.installer install|repair|report [--manager apt|dnf|pacman] [--venv DIR] "
          "[--no-fetch] [--confirm] [--strategy NAME]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
