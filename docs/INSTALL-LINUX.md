# Sword - Linux installation (beta)

Supported: Debian/Ubuntu (apt), Fedora (dnf), Arch (pacman). Other distributions: install Python >= 3.10 with venv
support and the tools yourself; the installer reports an unsupported package manager instead of guessing.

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
