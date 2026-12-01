# Sword - Linux installation (beta)

Supported: Debian/Ubuntu (apt), Fedora (dnf), Arch (pacman). Other distributions: install Python >= 3.10 with venv
support and the tools yourself; the installer reports an unsupported package manager instead of guessing.

Replace `<repo-url>` with the GitHub repository URL you were given, then run:

```bash
git clone <repo-url> sword && cd sword && git checkout feature/linux-port
bash installers/install-linux.sh            # asks before installing system packages (sudo)
./run.sh                                    # launch   (./run.sh --check = diagnostics)
```
Options: `--yes`, `--no-system-packages`, `--with-optional`, `--check-only`, `--venv-dir DIR`; extra pip arguments via `SWORD_PIP_ARGS`.
Nothing is installed with `sudo pip`; Wi-Fi radios and network settings are never changed. NetworkManager (nmcli), Kismet,
RustScan and Maigret are never installed automatically.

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

`bluetoothctl` (from `bluez`/`bluez-utils`) provides adapter information, paired-device listing and scanning; `systemctl is-active bluetooth` and `rfkill list bluetooth` add service and block-state details when available. The installer never enables or starts Bluetooth services.

Open **Wireless → Bluetooth** to:

1. read adapter name, address, powered/discoverable/pairable state and controller details;
2. start a nearby-device scan explicitly (choose a 5–60 s timeout; Ctrl+C stops early) — Sword never scans on its own;
3. list paired/trusted devices and their connection state;
4. run **Bluetooth Diagnostics** — adapter hardware, BlueZ, `bluetoothd`, `bluetoothctl` and blocked adapters, reported as
   PASS / FAIL / WARN / SKIP / UNAVAILABLE.

Without Bluetooth hardware the menu still works: adapter views and scans report `UNAVAILABLE`/no devices, and diagnostics
explain the missing hardware and packages. No root is required; blocked adapters are only *reported*, with the
`rfkill unblock` command shown as advice rather than executed. Sword never pairs, connects, spoofs, jams, or changes
adapter or system settings. Results can be saved as JSON reports under `~/.local/share/sword/reports`.
