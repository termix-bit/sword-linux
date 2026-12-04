#!/usr/bin/env bash
# Sword Linux installer - FULL toolbox by default.
# Bootstrap uses the package manager with consent; every toolbox utility is installed
# and verified by core.installer using repository/upstream/venv/language fallbacks.
set -Eeuo pipefail

SWORD_DIR="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")/.." && pwd)"
VENV="${SWORD_VENV:-$SWORD_DIR/.venv}"
FULL=1; REPAIR=0; ASSUME_YES=0; CHECK_ONLY=0; NO_FETCH=0
FAILED=()

usage() {
    cat <<USAGE
Usage: install-linux.sh [options]
  --minimal              install only the bootstrap/recommended core (not the full toolbox)
  --repair               install/verify only missing toolbox utilities
  --with-optional        accepted for compatibility; FULL is now the default
  --with-bluetooth       accepted for compatibility; Bluetooth tools are in the full install
  --venv-dir DIR         virtual environment location (default: $SWORD_DIR/.venv)
  --no-system-packages   skip the bootstrap package step
  --yes                  authorize privileged installs without an extra prompt
  --check-only           only report what is installed; change nothing
  --no-fetch             do not download tools; print exact manual instructions
  -h, --help
Extra pip arguments can be given in SWORD_PIP_ARGS (e.g. a proxy or --index-url).
USAGE
}
while [ $# -gt 0 ]; do
    case "$1" in
        --minimal) FULL=0; shift ;;
        --repair) REPAIR=1; shift ;;
        --with-optional|--with-bluetooth) say "Note: toolbox tools are installed by default; this flag is no longer needed."; shift ;;
        --venv-dir) [ $# -ge 2 ] || { echo "--venv-dir needs a value" >&2; exit 2; }; VENV="$2"; shift 2 ;;
        --no-system-packages) SYSTEM_PACKAGES=0; shift ;;
        --yes|-y) ASSUME_YES=1; shift ;;
        --check-only) CHECK_ONLY=1; shift ;;
        --no-fetch) NO_FETCH=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

say() { printf '%s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }

[ "$(uname -s)" = "Linux" ] || { echo "This installer supports Linux only (found $(uname -s))." >&2; exit 1; }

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
if [ -z "$PM" ]; then
    for candidate in "apt-get:apt" "dnf:dnf" "pacman:pacman"; do
        command -v "${candidate%%:*}" >/dev/null 2>&1 && { PM="${candidate##*:}"; break; }
    done
fi
SYSTEM_PACKAGES="${SYSTEM_PACKAGES:-1}"
say "Distribution   : ${DISTRO_NAME:-unknown}"
say "Package manager: ${PM:-none supported (apt, dnf and pacman are supported)}"
say "Install mode   : $([ "$FULL" -eq 1 ] && printf FULL || printf minimal)"
say "Install dir    : $SWORD_DIR"
say "Virtualenv     : $VENV"

PY=""
for candidate in python3 python3.13 python3.12 python3.11 python3.10; do
    if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
        PY="$(command -v "$candidate")"; break
    fi
done

privileged() {
    local flags=()
    [ "$ASSUME_YES" -eq 1 ] && flags+=(--yes)
    if [ -n "$PY" ]; then
        (cd "$SWORD_DIR" && "$PY" -m core.privilege run "${flags[@]}" -- "$@")
    elif [ "$(id -u)" -eq 0 ]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        warn "Python is missing: using sudo directly for the bootstrap command only."
        sudo "$@"
    else
        warn "root privileges are needed for: $* (install sudo or run this installer as root)"; return 1
    fi
}
pkg_install() {
    case "$PM" in
        apt) privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@" ;;
        dnf) privileged dnf install -y "$@" ;;
        pacman) privileged pacman -S --needed --noconfirm "$@" ;;
        *) return 1 ;;
    esac
}

if [ "$CHECK_ONLY" -eq 0 ] && [ "$SYSTEM_PACKAGES" -eq 1 ] && [ -n "$PM" ]; then
    BOOT=""
    command -v python3 >/dev/null 2>&1 || BOOT="$BOOT python3"
    command -v git >/dev/null 2>&1 || BOOT="$BOOT git"
    BOOT="$BOOT python3-venv python3-pip"
    if [ -n "$BOOT" ]; then
        read -r -a boot_array <<< "$BOOT"
        proceed=$ASSUME_YES
        if [ "$proceed" -eq 0 ]; then
            if [ -t 0 ]; then read -r -p "Install bootstrap packages ($BOOT) with $PM? [y/N] " answer
                 [ "${answer,,}" = "y" ] && proceed=1
            else warn "Not interactive and --yes not given: skipping bootstrap packages."; fi
        fi
        [ "$proceed" -eq 1 ] && pkg_install "${boot_array[@]}" >/dev/null 2>&1 || FAILED+=("bootstrap: $BOOT")
    fi
    if [ -z "$PY" ]; then
        for candidate in python3 python3.13 python3.12 python3.11 python3.10; do
            if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
                PY="$(command -v "$candidate")"; break
            fi
        done
    fi
fi

if [ -z "$PY" ]; then
    echo "ERROR: Python 3.10 or newer was not found." >&2
    echo "  Debian/Ubuntu/antiX: sudo apt install python3 python3-venv python3-pip git" >&2
    exit 1
fi
say "Python         : $PY ($("$PY" -c 'import sys; print(sys.version.split()[0])'))"

if [ "$CHECK_ONLY" -eq 0 ]; then
    if [ -x "$VENV/bin/python" ]; then
        say "Reusing existing virtual environment at $VENV (safe to re-run)."
        "$VENV/bin/python" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null || \
            { echo "ERROR: existing virtualenv uses Python < 3.10; use --venv-dir DIR." >&2; exit 1; }
    else
        say "Creating virtual environment..."
        "$PY" -m venv "$VENV" || { echo "ERROR: could not create virtualenv; install python3-venv." >&2; exit 1; }
    fi
    "$VENV/bin/python" -m pip --version >/dev/null 2>&1 || \
        { echo "ERROR: pip is missing in the virtualenv; install python3-venv python3-pip." >&2; exit 1; }
    PIP_ARGS=()
    [ -z "${SWORD_PIP_ARGS:-}" ] || read -r -a PIP_ARGS <<< "$SWORD_PIP_ARGS"
    say "Installing Python dependencies into the virtualenv (no sudo pip; safe to repeat)..."
    if ! "$VENV/bin/python" -m pip install "${PIP_ARGS[@]}" -r "$SWORD_DIR/requirements.txt"; then
        echo "ERROR: pip failed. Check your network/proxy or set SWORD_PIP_ARGS." >&2
        echo "  Offline: SWORD_PIP_ARGS='--no-index --find-links /path/to/wheels'" >&2; exit 1
    fi
    "$VENV/bin/python" -c 'import rich' || { echo "ERROR: 'rich' is not importable after installation." >&2; exit 1; }

    flags=(--manager "$PM" --venv "$VENV")
    [ "$NO_FETCH" -eq 1 ] && flags+=(--no-fetch)
    [ "$ASSUME_YES" -eq 1 ] || flags+=(--confirm)
    if [ "$REPAIR" -eq 1 ]; then
        say ""; say "Repairing missing or broken toolbox utilities only..."
        (cd "$SWORD_DIR" && "$VENV/bin/python" -m core.installer repair "${flags[@]}") || FAILED+=("repair")
    else
        group="full"; [ "$FULL" -eq 1 ] || group="recommended"
        say ""; say "Installing the $group toolbox (every tool; strategies fall back automatically)..."
        while IFS='|' read -r method key _packages; do
            [ -n "$key" ] || continue
            if result="$(cd "$SWORD_DIR" && "$VENV/bin/python" -m core.installer install "$key" "${flags[@]}" 2>/dev/null)"; then
                say "  [$key] installed and verified (plan: $method)"
            else
                warn "  [$key] failed: $(printf '%s' "$result" | tr -d '\n' | cut -c1-200)"
                FAILED+=("$key")
            fi
        done < <(cd "$SWORD_DIR" && "$PY" -m core.dependencies plan "$PM" "$group")
    fi
fi

say ""; say "Final dependency report:"
(cd "$SWORD_DIR" && "$PY" -m core.dependencies check "${PM:-apt}") || warn "could not read the dependency registry"
if [ "$CHECK_ONLY" -eq 0 ] && [ -f "$SWORD_DIR/.install-report.json" ]; then
    (cd "$SWORD_DIR" && "$PY" -m core.installer report) || true
fi
if [ ${#FAILED[@]} -gt 0 ]; then
    warn "These toolbox steps failed: ${FAILED[*]}"
    warn "Re-run with --repair to retry only the failed tools."
fi
if [ -z "${PM:-}" ]; then
    warn "No supported package manager: install dependencies manually (see docs/INSTALL-LINUX.md)."
fi
if [ "$CHECK_ONLY" -eq 0 ]; then say "Done. Start Sword with: $SWORD_DIR/run.sh  (diagnostics: run.sh --check)"; fi
[ ${#FAILED[@]} -eq 0 ] || exit 1
exit 0
