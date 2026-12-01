#!/usr/bin/env bash
# Sword Linux installer: system packages (apt/dnf/pacman), isolated virtualenv, tool report.
# Never uses 'sudo pip', never enables Wi-Fi, never touches network configuration.
set -Eeuo pipefail

SWORD_DIR="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")/.." && pwd)"
VENV="${SWORD_VENV:-$SWORD_DIR/.venv}"
SYSTEM_PACKAGES=1; WITH_OPTIONAL=0; WITH_BLUETOOTH=0; ASSUME_YES=0; CHECK_ONLY=0
FAILED_REQUIRED=(); FAILED_PACKAGES=()

usage() {
    cat <<USAGE
Usage: install-linux.sh [options]
  --venv-dir DIR         virtual environment location (default: $SWORD_DIR/.venv)
  --no-system-packages   skip installing distribution packages
  --with-optional        also try optional tools (hping3, sqlmap, ffuf, whatweb, exiftool, bluez)
  --with-bluetooth       install BlueZ + rfkill only (Bluetooth information and scanning)
  --yes                  do not ask before installing system packages
  --check-only           only report what is installed; change nothing
  -h, --help
Extra pip arguments can be given in SWORD_PIP_ARGS (e.g. a proxy or --index-url).
USAGE
}
while [ $# -gt 0 ]; do
    case "$1" in
        --venv-dir) [ $# -ge 2 ] || { echo "--venv-dir needs a value" >&2; exit 2; }; VENV="$2"; shift 2 ;;
        --no-system-packages) SYSTEM_PACKAGES=0; shift ;;
        --with-optional) WITH_OPTIONAL=1; shift ;;
        --with-bluetooth) WITH_BLUETOOTH=1; shift ;;
        --yes|-y) ASSUME_YES=1; shift ;;
        --check-only) CHECK_ONLY=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

say() { printf '%s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }

[ "$(uname -s)" = "Linux" ] || { echo "This installer supports Linux only (found $(uname -s))." >&2; exit 1; }

# ---- distribution and package manager (os-release is parsed, never executed)
os_value() {
    local file value=""
    for file in /etc/os-release /usr/lib/os-release; do
        value="$(grep -E "^$1=" "$file" 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '"' || true)"
        [ -n "$value" ] && { printf '%s' "$value"; return 0; }
    done
    return 0
}
DISTRO_ID="$(os_value ID)"; DISTRO_LIKE="$(os_value ID_LIKE)"; DISTRO_NAME="$(os_value PRETTY_NAME)"
PM=""
case " $DISTRO_ID $DISTRO_LIKE " in
    *" debian "*|*" ubuntu "*|*" antix "*|*" devuan "*) command -v apt-get >/dev/null 2>&1 && PM=apt ;;
    *" fedora "*|*" rhel "*)   command -v dnf >/dev/null 2>&1 && PM=dnf ;;
    *" arch "*)                command -v pacman >/dev/null 2>&1 && PM=pacman ;;
esac
if [ -z "$PM" ]; then   # unknown family: use what is actually installed
    for candidate in "apt-get:apt" "dnf:dnf" "pacman:pacman"; do
        command -v "${candidate%%:*}" >/dev/null 2>&1 && { PM="${candidate##*:}"; break; }
    done
fi
say "Distribution   : ${DISTRO_NAME:-unknown}"
say "Package manager: ${PM:-none supported (apt, dnf and pacman are supported)}"
say "Install dir    : $SWORD_DIR"
say "Virtualenv     : $VENV"

# ---- python
PY=""
for candidate in python3 python3.13 python3.12 python3.11 python3.10; do
    if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
        PY="$(command -v "$candidate")"; break
    fi
done

run_privileged() {
    if [ "$(id -u)" -eq 0 ]; then "$@"
    elif command -v sudo >/dev/null 2>&1; then sudo "$@"
    else warn "root privileges are needed for: $*  (install sudo or run this installer as root)"; return 1; fi
}
pm_install() {  # pm_install pkg...  (non-interactive, only the named packages)
    case "$PM" in
        apt) DEBIAN_FRONTEND=noninteractive run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@" ;;
        dnf) run_privileged dnf install -y "$@" ;;
        pacman) run_privileged pacman -S --needed --noconfirm "$@" ;;
        *) return 1 ;;
    esac
}

if [ "$CHECK_ONLY" -eq 0 ] && [ "$SYSTEM_PACKAGES" -eq 1 ]; then
    if [ -z "$PM" ]; then
        warn "No supported package manager found: skipping system packages. Install Python >= 3.10 with venv support and the tools listed below yourself."
    else
        # Package names come from the centralized registry (core.dependencies) when
        # Python is already available; static copies are only a bootstrap fallback.
        dep_packages() { [ -n "$PY" ] || return 0; (cd "$SWORD_DIR" && "$PY" -m core.dependencies packages "$PM" "$1" 2>/dev/null | tr '\n' ' '); }
        BOOT="$(dep_packages bootstrap)"
        RECOMMENDED="$(dep_packages recommended)"
        BLUETOOTH="$(dep_packages bluetooth)"
        case "$PM" in
            apt)    [ -n "$BOOT" ] || BOOT="python3 python3-venv python3-pip git";
                    [ -n "$RECOMMENDED" ] || RECOMMENDED="nmap curl whois dnsutils iputils-ping traceroute file binutils xxd xdg-utils iproute2 iw util-linux";
                    [ -n "$BLUETOOTH" ] || BLUETOOTH="bluez util-linux" ;;
            dnf)    [ -n "$BOOT" ] || BOOT="python3 python3-pip git";
                    [ -n "$RECOMMENDED" ] || RECOMMENDED="nmap curl whois bind-utils iputils traceroute file binutils vim-common xdg-utils iproute iw util-linux";
                    [ -n "$BLUETOOTH" ] || BLUETOOTH="bluez util-linux" ;;
            pacman) [ -n "$BOOT" ] || BOOT="python git";
                    [ -n "$RECOMMENDED" ] || RECOMMENDED="nmap curl whois bind iputils traceroute file binutils xdg-utils iproute2 iw util-linux";
                    [ -n "$BLUETOOTH" ] || BLUETOOTH="bluez bluez-utils util-linux" ;;
        esac
        OPTIONAL=""
        if [ "$WITH_OPTIONAL" -eq 1 ] && [ -n "$PY" ]; then
            OPTIONAL="$(cd "$SWORD_DIR" && "$PY" -m core.tools packages "$PM" optional 2>/dev/null | tr '\n' ' ')"
        fi
        say ""; say "System packages to install with $PM (only after your confirmation, via sudo):"
        say "  required   : $BOOT"
        say "  recommended: $RECOMMENDED"
        [ "$WITH_BLUETOOTH" -eq 1 ] && say "  bluetooth  : $BLUETOOTH"
        [ -n "$OPTIONAL" ] && say "  optional   : $OPTIONAL"
        proceed=$ASSUME_YES
        if [ "$proceed" -eq 0 ]; then
            if [ -t 0 ]; then read -r -p "Install these now? [y/N] " answer; [ "${answer,,}" = "y" ] && proceed=1
            else warn "Not interactive and --yes not given: skipping system packages."; fi
        fi
        if [ "$proceed" -eq 1 ]; then
            # shellcheck disable=SC2086
            pm_install $BOOT || { warn "Could not install the required packages ($BOOT)."; FAILED_REQUIRED+=("system packages: $BOOT"); }
            # shellcheck disable=SC2086
            if ! pm_install $RECOMMENDED; then
                warn "Batch install failed; trying packages one by one."
                for pkg in $RECOMMENDED; do pm_install "$pkg" >/dev/null 2>&1 || FAILED_PACKAGES+=("$pkg"); done
            fi
            if [ "$WITH_BLUETOOTH" -eq 1 ]; then
                # BLUETOOTH is a space-separated package list; pass each name as its
                # own argument (array expansion is quoted, so ShellCheck stays quiet).
                BT_PACKAGES=()
                if [ -n "$BLUETOOTH" ]; then read -r -a BT_PACKAGES <<< "$BLUETOOTH"; fi
                for pkg in "${BT_PACKAGES[@]}"; do
                    pm_install "$pkg" >/dev/null 2>&1 || FAILED_PACKAGES+=("$pkg")
                done
            fi
            if [ -n "$OPTIONAL" ]; then
                for pkg in $OPTIONAL; do pm_install "$pkg" >/dev/null 2>&1 || FAILED_PACKAGES+=("$pkg"); done
            fi
        fi
        # python may only exist now
        if [ -z "$PY" ]; then
            for candidate in python3 python3.13 python3.12 python3.11 python3.10; do
                if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then PY="$(command -v "$candidate")"; break; fi
            done
        fi
    fi
fi

if [ -z "$PY" ]; then
    echo "ERROR: Python 3.10 or newer was not found." >&2
    echo "  Debian/Ubuntu: sudo apt install python3 python3-venv   Fedora: sudo dnf install python3   Arch: sudo pacman -S python" >&2
    exit 1
fi
say "Python         : $PY ($("$PY" -c 'import sys; print(sys.version.split()[0])'))"

if [ "$CHECK_ONLY" -eq 0 ]; then
    if [ -x "$VENV/bin/python" ]; then
        say ""; say "Reusing existing virtual environment at $VENV (safe to run this installer again)."
        if ! "$VENV/bin/python" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
            echo "ERROR: the existing virtualenv uses Python < 3.10. Use --venv-dir DIR for a fresh environment." >&2
            exit 1
        fi
    else
        say ""; say "Creating virtual environment..."
        if ! "$PY" -m venv "$VENV"; then
            echo "ERROR: could not create a virtual environment." >&2
            echo "  Debian/Ubuntu/antiX: sudo apt install python3 python3-venv python3-pip" >&2
            echo "  Fedora: sudo dnf install python3 python3-pip   Arch: sudo pacman -S python" >&2
            echo "  If $VENV is incomplete, choose another location with --venv-dir DIR." >&2
            exit 1
        fi
    fi
    if ! "$VENV/bin/python" -m pip --version >/dev/null 2>&1; then
        echo "ERROR: pip is not available in the virtual environment (ensurepip may be disabled)." >&2
        echo "  Debian/Ubuntu/antiX: sudo apt install python3-venv python3-pip" >&2
        echo "  Then re-run this installer, or use --venv-dir DIR to start clean." >&2
        exit 1
    fi
    say "Installing Python dependencies into the virtualenv (no sudo pip; safe to repeat)..."
    # shellcheck disable=SC2086
    if ! "$VENV/bin/python" -m pip install ${SWORD_PIP_ARGS:-} -r "$SWORD_DIR/requirements.txt"; then
        echo "ERROR: pip failed. Check your network/proxy, or set SWORD_PIP_ARGS (e.g. '--proxy http://host:port')." >&2
        echo "  Offline machines can pre-download wheels and use SWORD_PIP_ARGS='--no-index --find-links /path/to/wheels'." >&2
        exit 1
    fi
    "$VENV/bin/python" -c 'import rich' || { echo "ERROR: 'rich' is not importable after installation." >&2; exit 1; }
fi

say ""; say "Dependency status (READY / MISSING DEPENDENCY / REQUIRES PRIVILEGE):"
(cd "$SWORD_DIR" && "$PY" -m core.dependencies check "${PM:-apt}") || warn "could not read the dependency registry"
if [ -z "${PM:-}" ]; then
    warn "No supported package manager was detected. Install dependencies manually, for example:"
    warn "  Debian/Ubuntu/antiX: sudo apt install python3 python3-venv python3-pip git nmap curl whois dnsutils iputils-ping traceroute file binutils xxd xdg-utils iproute2 iw util-linux"
    warn "  Bluetooth: sudo apt install bluez util-linux"
fi

say ""
if [ ${#FAILED_PACKAGES[@]} -gt 0 ]; then
    warn "These packages could not be installed (names differ per distribution or they are unavailable): ${FAILED_PACKAGES[*]}"
    say "Install them manually, e.g. Debian/Ubuntu/antiX: sudo apt install <package>  (see the exact commands above)."
fi
if [ ${#FAILED_REQUIRED[@]} -gt 0 ]; then warn "Required step(s) failed: ${FAILED_REQUIRED[*]}"; fi
say "Tools never installed automatically: nmcli (NetworkManager), kismet, rustscan, maigret, sudo."
say "Bluetooth packages are installed only with --with-bluetooth or --with-optional; no service is started."
say "Service managers are not modified: this works on systemd, SysVinit, OpenRC and runit systems."
if [ "$CHECK_ONLY" -eq 0 ]; then say "Done. Start Sword with:  $SWORD_DIR/run.sh   (diagnostics: run.sh --check)"; fi
[ ${#FAILED_REQUIRED[@]} -eq 0 ] || exit 1
