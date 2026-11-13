"""Persistent settings (platform-aware location, validated, atomic, owner-only).

Public API kept from the original: ``get_settings()`` and ``animations_enabled()``.
A corrupted settings file is moved aside (never silently discarded) and defaults are used.
"""
from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Any, Optional

from core import fsutil, paths
from core.validators import validate_proxy_url

DEFAULTS: dict = {
    "language": "English",
    "animations": True,
    "proxy": "",
    "safe_mode": False,  # reserved by the original project; currently unused
    "theme": "default",
    "log_level": "warning",
    "command_timeout": 120,  # seconds per external command
    "max_output_kb": 1024,  # captured output per command
    "browser_wait": 45,  # seconds to wait for the browser to load a report
}
LANGUAGES = ("English", "Persian (فارسی)")
THEME_NAMES = ("default", "light", "mono", "high-contrast")
LOG_LEVELS = ("off", "error", "warning", "info", "debug")
PROXY_ENV_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
_INT_LIMITS = {"command_timeout": (5, 86400), "max_output_kb": (16, 65536), "browser_wait": (5, 600)}

_pending_warning: Optional[str] = None


def _coerce(raw: dict) -> dict:
    settings = dict(raw)  # unknown keys are preserved (forward compatibility)
    for key, default in DEFAULTS.items():
        value = settings.get(key, default)
        if isinstance(default, bool):
            ok = isinstance(value, bool)
        elif key in _INT_LIMITS:
            low, high = _INT_LIMITS[key]
            ok = isinstance(value, int) and not isinstance(value, bool) and low <= value <= high
        elif key == "language":
            ok = value in LANGUAGES
        elif key == "theme":
            ok = value in THEME_NAMES
        elif key == "log_level":
            ok = value in LOG_LEVELS
        else:
            ok = isinstance(value, str)
        settings[key] = value if ok else default
    settings["proxy"] = settings["proxy"].strip()
    return settings


def _quarantine(path, reason: str) -> None:
    global _pending_warning
    stamp = datetime.now().strftime("%Y%m%d%H%M%S")
    backup = path.with_name(f"{path.name}.corrupt-{stamp}")
    try:
        os.replace(path, backup)
        _pending_warning = f"Settings file was unreadable ({reason}); defaults are in use. Old file kept as {backup}"
    except OSError:
        _pending_warning = f"Settings file is unreadable ({reason}); defaults are in use."


def get_settings() -> dict:
    path = paths.settings_file()
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return dict(DEFAULTS)
    except (OSError, UnicodeDecodeError) as exc:
        _quarantine(path, exc.__class__.__name__)
        return dict(DEFAULTS)
    try:
        data = json.loads(text)
    except ValueError:
        _quarantine(path, "invalid JSON")
        return dict(DEFAULTS)
    if not isinstance(data, dict):
        _quarantine(path, "not a JSON object")
        return dict(DEFAULTS)
    return _coerce(data)


load_settings = get_settings


def pop_load_warning() -> Optional[str]:
    """Message about a corrupted settings file, returned once."""
    global _pending_warning
    message, _pending_warning = _pending_warning, None
    return message


def save_settings(settings: dict) -> None:
    path = paths.settings_file()
    if path.parent == paths.PROJECT_DIR / "core":  # legacy Termux layout: never re-permission the source tree
        path.parent.mkdir(parents=True, exist_ok=True)
    else:
        fsutil.ensure_private_dir(path.parent)
    fsutil.atomic_write_text(path, json.dumps(_coerce(settings), indent=4, ensure_ascii=False))


def update_setting(key: str, value: Any) -> dict:
    settings = get_settings()
    settings[key] = value
    save_settings(settings)
    return get_settings()


def reset_settings() -> dict:
    save_settings(dict(DEFAULTS))
    return dict(DEFAULTS)


def get_setting(key: str) -> Any:
    return get_settings().get(key, DEFAULTS.get(key))


def animations_enabled() -> bool:
    return bool(get_settings().get("animations", True))


def normalize_proxy(value: str) -> str:
    """Accept 'host:port' (assume http) and return a full proxy URL."""
    value = (value or "").strip()
    if value and "://" not in value:
        value = "http://" + value
    return value


def apply_proxy_env(settings: Optional[dict] = None) -> bool:
    """Export the configured proxy to the environment (and clear any other proxy variables).

    Returns True when a proxy is active.  An invalid stored proxy is *not* exported.
    """
    for key in PROXY_ENV_KEYS:
        os.environ.pop(key, None)
    proxy = normalize_proxy((settings or get_settings()).get("proxy", ""))
    if not proxy:
        return False
    try:
        validate_proxy_url(proxy)
    except ValueError:
        return False
    for key in PROXY_ENV_KEYS:
        os.environ[key] = proxy
    return True
