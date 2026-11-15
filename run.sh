#!/usr/bin/env bash
# Launch Sword (Linux edition) from its virtual environment, from any directory.
set -Eeuo pipefail
SWORD_DIR="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd)"
VENV="${SWORD_VENV:-$SWORD_DIR/.venv}"
if [ ! -x "$VENV/bin/python" ]; then
    echo "Sword is not installed yet (no virtual environment at $VENV)." >&2
    echo "Run: bash \"$SWORD_DIR/installers/install-linux.sh\"" >&2
    exit 1
fi
cd "$SWORD_DIR"
export PATH="$VENV/bin:$PATH"
exec "$VENV/bin/python" "$SWORD_DIR/main.py" "$@"
