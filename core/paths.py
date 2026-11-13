"""Filesystem locations, computed lazily from the active platform.

Linux follows the XDG Base Directory specification:
  config  ~/.config/sword      data   ~/.local/share/sword
  cache   ~/.cache/sword       state  ~/.local/state/sword  (logs)
Termux keeps its original project-relative layout so existing installs keep working.
``SWORD_CONFIG_DIR`` / ``SWORD_DATA_DIR`` / ``SWORD_CACHE_DIR`` / ``SWORD_STATE_DIR`` override locations.
"""
from __future__ import annotations

import dataclasses
import os
from pathlib import Path
from typing import Mapping, Optional

from platforms.base import PathLayout

PROJECT_DIR = Path(__file__).resolve().parents[1]
HOME = Path.home()


def _override(env: Mapping[str, str], name: str) -> Optional[Path]:
    value = env.get(name, "").strip()
    if not value:
        return None
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise ValueError(f"{name} must be an absolute path")
    return path


def get_layout(env: Optional[Mapping[str, str]] = None) -> PathLayout:
    from core.platform_manager import get_platform

    env = os.environ if env is None else env
    layout = get_platform().path_layout(env, Path.home(), PROJECT_DIR)
    config = _override(env, "SWORD_CONFIG_DIR")
    data = _override(env, "SWORD_DATA_DIR")
    cache = _override(env, "SWORD_CACHE_DIR")
    state = _override(env, "SWORD_STATE_DIR")
    if config:
        layout = dataclasses.replace(layout, config_dir=config, settings_file=config / "settings.json")
    if data:
        layout = dataclasses.replace(
            layout, data_dir=data, reports_dir=data / "reports", plugins_dir=data / "custom_scripts",
            wireless_dir=data / "wireless",
        )
    if cache:
        layout = dataclasses.replace(layout, cache_dir=cache)
    if state:
        layout = dataclasses.replace(layout, state_dir=state)
    return layout


def config_dir() -> Path:
    return get_layout().config_dir


def data_dir() -> Path:
    return get_layout().data_dir


def cache_dir() -> Path:
    return get_layout().cache_dir


def state_dir() -> Path:
    return get_layout().state_dir


def settings_file() -> Path:
    return get_layout().settings_file


def reports_dir() -> Path:
    return get_layout().reports_dir


def plugins_dir() -> Path:
    return get_layout().plugins_dir


def wireless_dir() -> Path:
    return get_layout().wireless_dir


def log_file() -> Path:
    return get_layout().state_dir / "sword.log"


# Backwards-compatible module constants (evaluated on access, so they follow the active platform).
_LEGACY = {
    "SETTINGS_FILE": lambda: str(settings_file()),
    "REPORTS_DIR": lambda: str(reports_dir()),
    "CUSTOM_SCRIPTS_DIR": lambda: str(plugins_dir()),
    "SQLMAP_PATH": lambda: str(HOME / "sqlmap" / "sqlmap.py"),
    "WHATWEB_PATH": lambda: str(HOME / "WhatWeb" / "whatweb"),
}


def __getattr__(name: str):
    if name in _LEGACY:
        return _LEGACY[name]()
    raise AttributeError(f"module 'core.paths' has no attribute {name!r}")
