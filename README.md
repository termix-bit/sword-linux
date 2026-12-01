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

- A supported Linux distribution
- Python 3
- Git
- Required system utilities listed or checked by the installer

Some modules require additional tools to be installed. Bluetooth functionality requires compatible hardware and BlueZ utilities such as `bluetoothctl`.

## Installation

Clone the repository:

```bash
git clone https://github.com/termix-bit/sword-linux.git
cd sword-linux
```

Run the installer:

```bash
bash installers/install-linux.sh
```

The installer may ask for permission to install required system packages.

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
