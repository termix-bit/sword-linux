# Sword - Linux installation (beta)

Supported: Debian/Ubuntu and derivatives including antiX and Devuan (apt), Fedora (dnf), Arch (pacman). Other distributions: install Python >= 3.10 with venv support and the tools yourself; the installer reports an unsupported package manager instead of guessing.

```bash
git clone https://github.com/termix-bit/sword-linux.git sword && cd sword
bash installers/install-linux.sh              # FULL toolbox + virtualenv
bash installers/install-linux.sh --repair     # retry only missing/broken tools
./run.sh                                      # launch   (./run.sh --check = diagnostics)
```

Options: `--yes` (authorize privileged installs), `--no-system-packages`, `--minimal` (core only), `--check-only`, `--venv-dir DIR`, `--no-fetch` (show manual instructions instead of downloading); `--with-optional` and `--with-bluetooth` are accepted as compatibility aliases and do nothing. Extra pip arguments via `SWORD_PIP_ARGS`. Re-running is safe: installed tools and the virtualenv are reused; `--repair` retries only failures. Every privileged command is shown and routed through Sword's central privilege helper; nothing is installed with `sudo pip`, and radios/services are never enabled automatically. The installer saves `.install-report.json` with installed/failed/manual categories and exits non-zero if a toolbox utility could not be installed.

### Dependency inventory and installation methods

| Tool | Module | Source / installation | Permission or hardware note |
|---|---|---|---|
| `nmap`, `ping`/`tracepath`, `traceroute`, `dig`, `nslookup`, `whois`, `curl`, `ip`, `file`, `strings`, `xxd`, `xdg-open`, `iw`, `util-linux`/`rfkill` | network, web, osint, forensics, reports, wireless | distribution repository (automatic) | `nmap -O/-sS/-sU` needs root; requested per command |
| `hping3` | network | distribution repository, then documented source build | raw sockets need CAP_NET_RAW/root |
| `rustscan` | network | repository, pinned official release 2.4.1 (x86_64/aarch64, SHA-256 when published), fallback `cargo install rustscan --version 2.4.1 --locked` | no root for basic scans |
| `ffuf` | web | repository, pinned release v2.3.0 with published checksums, fallback `go install github.com/ffuf/ffuf/v2@v2.3.0` | no root |
| `sqlmap`, `whatweb` | web | repository, then tagged official clones (sqlmap 1.10.12, WhatWeb v0.6.4); WhatWeb needs Ruby | no root |
| `maigret` | osint | bounded pip dependency into Sword's virtualenv only | no root; never system Python |
| `exiftool` | forensics | distribution repository (`libimage-exiftool-perl` on apt) | no root |
| `bluetoothctl` / `bluez`, `bluetoothd` | wireless (Bluetooth) | distribution repository (FULL install) | adapter + running daemon required |
| `nmcli` | wireless (Wi-Fi) | repository package NetworkManager (service never started) | service start requires explicit consent |
| `kismet` | wireless | distribution repository where packaged, otherwise official build instructions (FULL install attempts it) | monitor-mode adapter and CAP_NET_ADMIN/CAP_NET_RAW or root for capture |
| `systemctl`, `service`, `sv`, `rc-service`, `sudo` | system / privilege | provided by the distribution/init system | used only when present |

Use `python3 -m core.dependencies check apt` (or `dnf`/`pacman`) for the current status of every tool. Unsupported architecture, missing hardware, missing permissions and post-install configuration are reported separately from genuinely missing packages.

Files (XDG): config `~/.config/sword`, data/reports/plugins/wireless `~/.local/share/sword`, logs `~/.local/state/sword`.
Overrides: `SWORD_CONFIG_DIR`, `SWORD_DATA_DIR`, `SWORD_STATE_DIR`, `SWORD_CACHE_DIR`; `SWORD_PLATFORM=linux|termux`.

Root: on Linux Sword refuses to start as root (override: `--allow-root` / `SWORD_ALLOW_ROOT=1`, after which every command runs as root without per-command prompts; `--check` always works). Root-only operations (nmap -O/-sS/-sU, hping3) ask first and run only that command through `sudo`.
Wireless: scanning needs NetworkManager (`nmcli`) or `iw`; monitor-mode support is only *reported*, never enabled. Wireless
features are defensive only (no deauth, handshake capture, fake APs or credential collection).
Termux users keep using `bash install.sh` (unchanged).

## Languages and terminal requirements

Sword defaults to English. Open **Settings → Change Language** and pick **فارسی (Persian)** to translate menus, prompts,
messages and reports; the choice is written to `~/.config/sword/settings.json` and persists across restarts. Missing
translations safely fall back to English.

Persian text is stored in natural (not reversed) order, so Persian letters join correctly. The terminal must use a UTF-8
locale (for example `LANG=en_US.UTF-8`) and a font with Persian glyphs. Right-to-left shaping and mixed Persian/Latin
text depend on the terminal's bidi support: Sword does not add bidi control characters and does not reverse strings.
On terminals without bidi support the text is readable but aligned left; Rich tables, menu borders and columns keep
their left-to-right layout, and LTR tokens such as URLs, MAC addresses and commands keep their direction. User input is
plain text and is not direction-switched. No extra Python package is required for Persian.

## Bluetooth

Bluetooth support needs BlueZ. Install it with your distribution's package manager:

```bash
sudo apt install bluez                 # Debian / Ubuntu
sudo dnf install bluez bluez-utils     # Fedora
sudo pacman -S bluez bluez-utils       # Arch
```

`bluetoothctl` (from `bluez`/`bluez-utils`) provides adapter information, paired-device listing and scanning; `rfkill` reports soft/hard blocks. Service status uses whichever manager is available: systemd (`systemctl`), runit (`sv`, common on antiX), OpenRC (`rc-service`) or SysVinit (`service`). Sword never assumes `systemctl` exists.

Open **Wireless → Bluetooth** to:

1. read adapter name, address, powered/discoverable/pairable state and controller details;
2. start a nearby-device scan explicitly (choose a 5–60 s timeout; Ctrl+C stops early) — Sword never scans on its own;
3. list paired/trusted devices and their connection state;
4. run **Bluetooth Diagnostics** — adapter hardware, BlueZ, daemon, `bluetoothctl`, init manager and blocked adapters, using PASS / FAIL / WARN / SKIP / UNAVAILABLE;
5. explicitly unblock a *soft* block (`sudo rfkill unblock bluetooth` after confirmation; hard blocks are never bypassed), then recheck readiness;
6. inspect/start the Bluetooth service or enable it at boot through the detected manager. Both actions require confirmation; enabling is a persistent change and is never done automatically.

Without Bluetooth hardware the menu still works: adapter views and scans report `UNAVAILABLE`/no devices and diagnostics explain the missing hardware. No root is required for information or diagnostics. Sword never pairs, connects, spoofs, jams, or changes adapter modes. Results can be saved as JSON reports under `~/.local/share/sword/reports`.

### Kismet and capture privileges

Kismet is optional and not installed by default. Passive capture requires a monitor-mode capable adapter and `CAP_NET_ADMIN`/`CAP_NET_RAW` (or root); Sword only reads Kismet logs and never switches interface modes or starts capture. Install from your distribution when packaged, otherwise follow https://www.kismetwireless.net/docs/readme/installing/. If the binary is installed but capture prerequisites are absent, the dependency checker reports **INSTALLED BUT NOT CONFIGURED** rather than READY.


## Repair and updates

`bash installers/install-linux.sh --repair` reinstalls only missing or broken toolbox utilities and rewrites `.install-report.json`; installed tools, reports, settings and user data are left untouched. When a source update changes `requirements.txt` or the dependency registry, **Settings → Update Sword** offers to run this repair automatically. If you decline, run the command manually.
