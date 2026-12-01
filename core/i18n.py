"""Centralized localization for Sword.

Translation keys are the English UI source strings. English is the source language and
needs no dictionary: an unknown key is returned unchanged. Persian lives in
``core/locales/fa.py``. Every UI helper in ``core.ui`` translates its text through :func:`t`,
so modules keep passing readable English source text while the user sees the selected
language.

Design rules:
  * English is always the default, including when settings are unreadable.
  * Missing translations degrade to the source text; localization never raises.
  * Persian text is stored in its natural (logical) order. We do NOT reverse strings:
    reversing breaks Persian letter joining. The terminal is responsible for RTL display.
  * Templates with ``{name}`` placeholders can be translated as a whole; see ``_translate``.
"""
from __future__ import annotations

import re
from typing import Any, Mapping, Optional

from core.locales.fa import FA

LANG_EN = "en"
LANG_FA = "fa"
LANGUAGES = {"1": LANG_EN, "2": LANG_FA}
DISPLAY_NAMES = {LANG_EN: "English", LANG_FA: "Persian (فارسی)"}

_ALIASES = {
    "": LANG_EN, "en": LANG_EN, "english": LANG_EN, "default": LANG_EN,
    "fa": LANG_FA, "fas": LANG_FA, "persian": LANG_FA, "فارسی": LANG_FA,
    "persian (فارسی)": LANG_FA,
}

_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_TEMPLATES: Optional[dict] = None


def normalize_language(value: Any) -> str:
    """Map a stored/selected language value to a language code (English on doubt)."""
    return _ALIASES.get(str(value or "").strip().casefold(), LANG_EN)


def get_language() -> str:
    """Current language code, read from persistent settings on every call."""
    try:
        from core.settings_manager import get_settings

        return normalize_language(get_settings().get("language", "English"))
    except Exception:  # corrupt settings must never break rendering
        return LANG_EN


def set_language(value: Any) -> str:
    """Persist a language selection and return its code."""
    from core.settings_manager import update_setting

    lang = normalize_language(value)
    update_setting("language", DISPLAY_NAMES[lang])
    return lang


def available_languages() -> Mapping[str, str]:
    """Choice number -> localized display name (uses the current language)."""
    return {key: t(DISPLAY_NAMES[code]) for key, code in LANGUAGES.items()}


def translations(lang: str = LANG_FA) -> Mapping[str, str]:
    """Translation dictionary for *lang* (English is the identity function)."""
    return FA if normalize_language(lang) == LANG_FA else {}


def _compile_templates() -> dict:
    global _TEMPLATES
    if _TEMPLATES is None:
        compiled = {}
        for source, target in FA.items():
            if "{" not in source:
                continue
            parts, names, pos = [], [], 0
            for match in _PLACEHOLDER.finditer(source):
                parts.append(re.escape(source[pos:match.start()]))
                parts.append("(.+?)")
                names.append(match.group(1))
                pos = match.end()
            parts.append(re.escape(source[pos:]))
            compiled[source] = (re.compile(r"\A" + "".join(parts) + r"\Z", re.DOTALL), target, tuple(names))
        _TEMPLATES = compiled
    return _TEMPLATES


def _translate(text: str, lang: str) -> str:
    if lang == LANG_EN:
        return text
    if text in FA:
        return FA[text]
    for pattern, target, names in _compile_templates().values():
        match = pattern.match(text)
        if match:
            try:
                return target.format(**dict(zip(names, match.groups(), strict=True)))
            except (KeyError, IndexError, ValueError):
                return text
    return text


def t(text: Any, **kwargs: Any) -> Any:
    """Translate *text* into the selected language, formatting ``{placeholders}``.

    Non-strings, unknown keys and malformed placeholders are returned safely.
    """
    if not isinstance(text, str):
        return text
    result = _translate(text, get_language())
    if kwargs:
        try:
            return result.format(**kwargs)
        except (KeyError, IndexError, ValueError):
            try:
                return text.format(**kwargs)
            except (KeyError, IndexError, ValueError):
                return text
    return result
