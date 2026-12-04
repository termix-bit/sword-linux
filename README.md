# Sword Linux

**A modular security framework for Linux, built with Python and Rich.**

Sword Linux is a terminal-based security toolkit designed to bring multiple security and system-inspection utilities together in one modular interface.

It provides tools for network diagnostics, web security testing, OSINT, wireless inspection, Bluetooth diagnostics, cryptography, forensics, custom tools, and report management.

> **Status:** Beta  
> Sword Linux is under active development. Some features depend on installed system tools, permissions, and available hardware.

## Features

- **Network** — network utilities, profiles, and read-only network diagnostics
- **Web** — web security and website inspection tools
- **OSINT** — open-source intelligence utilities
- **Wireless** — wireless interface and environment inspection
- **Bluetooth** — adapter information, manual device scanning, paired-device listing, and diagnostics
- **Crypto** — cryptography utilities
- **Forensics** — file and digital-forensics helpers
- **Custom** — run custom tools through the framework
- **Reports** — manage generated reports
- **Settings** — application configuration and language selection
- **System** — Linux host inspection and read-only security checks

## Requirements

- Debian/Ubuntu (including antiX and Devuan) with `apt`, Fedora with `dnf`, or Arch with `pacman`
- Python 3.10+ with `venv` support; Git for cloning and update checks
- External tools listed by `python3 -m core.dependencies check` (READY, MISSING AND INSTALLABLE, INSTALLED BUT NOT CONFIGURED, UNSUPPORTED ON THIS OS/ARCHITECTURE, UNAVAILABLE NO HARDWARE, UNAVAILABLE REQUIRES PRIVILEGE)

The installer installs **every** advertised module tool by default, including `hping3`, `rustscan`, `sqlmap`, `ffuf`, `whatweb`, `maigret`, `kismet`, `exiftool`, BlueZ and `rfkill`. Repository packages come from the distribution; Maigret is pinned and installed into the virtualenv; SQLMap/WhatWeb are cloned from tagged official repositories; RustScan/FFUF come from pinned official releases with SHA-256 verification when published, falling back to Cargo/Go. Hardware readiness (Bluetooth adapter, monitor-mode Wi-Fi) is reported separately from software installation.

## Installation

Clone the repository:

```bash
git clone https://github.com/termix-bit/sword-linux.git
cd sword-linux
```

Run the installer:

```bash
bash installers/install-linux.sh          # FULL toolbox: every supported module tool
bash installers/install-linux.sh --repair # retry only missing/broken tools
bash installers/install-linux.sh --check-only  # read-only dependency report
```

The FULL install includes `hping3`, `rustscan`, `sqlmap`, `ffuf`, `whatweb`, `maigret`, `kismet`, `exiftool`, BlueZ and every other discovered dependency. Installation uses repository packages first, then official Git repositories, verified release binaries, the virtualenv, Go/Cargo, and finally documented manual instructions. The installer asks before privileged operations, routes them through Sword's central privilege helper, verifies each executable, is idempotent, and exits non-zero if a toolbox utility failed. `--minimal` installs only the core for constrained environments; `--with-optional` and `--with-bluetooth` remain accepted as no-op compatibility aliases. `--no-fetch` prints manual instructions instead of downloading.

After a source update that changes dependency definitions, Settings → Update Sword offers to run `--repair`. Reports, configuration and user data are never modified by installation or repair.

To skip system package installation and manage dependencies yourself:

```bash
bash installers/install-linux.sh --no-system-packages
```

## Usage

Check the environment and required tools:

```bash
./run.sh --check
```

Launch Sword Linux:

```bash
./run.sh
```

The application is designed to run as a regular user. Do not run it with `sudo` unless a specific operation explicitly requires elevated privileges.

## Language support

Sword Linux includes English and Persian interface translations.

Persian text is displayed in logical character order. Right-to-left alignment and shaping depend on the terminal emulator and font.

## Safety

Sword Linux is intended for authorized security testing, education, and system inspection.

Only use the tools against systems and networks you own or have explicit permission to test.

Many features are read-only by default. Some tools may require additional privileges or external utilities. Review the behavior of each tool before using it.

## Platform limitations

- Bluetooth service inspection and start support systemd (`systemctl`), runit (`sv`, common on antiX), OpenRC (`rc-service`) and SysVinit (`service`). Enabling at boot is a persistent change and always requires explicit confirmation.
- Kismet passive capture needs a monitor-mode capable adapter and `CAP_NET_ADMIN`/`CAP_NET_RAW` (or root); Sword never changes interface modes or enables services.
- Wi-Fi scanning needs `nmcli` with NetworkManager or `iw`; monitor-mode support is only reported, never enabled.
- Some commands (`hping3` raw packets, `nmap -O/-sS/-sU`) need privileges and are requested per command through sudo.
- Bluetooth and Wi-Fi features cannot be verified on machines without the corresponding hardware; diagnostics report `UNAVAILABLE` instead of failing.

## Development and testing

Create and activate a virtual environment, then install development dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
```

Run the test suite:

```bash
python -m pytest -q
```

Run Ruff:

```bash
ruff check .
```

## Project

- **Repository:** https://github.com/termix-bit/sword-linux
- **Original Termux project:** https://github.com/termix-bit/sword

Sword Linux is developed independently from the original Termux version.

## License

Sword Linux is licensed under the MIT License. See [LICENSE](LICENSE) for details.
