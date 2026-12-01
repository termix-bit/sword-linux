"""Localization tests: language persistence, fallback, templates, UI coverage."""
import ast
import pathlib
import unittest
from unittest import mock

from core import i18n
from core.menu import show_main_menu
from core.settings_manager import DEFAULTS, get_settings, save_settings
from tests.helpers import SwordTestCase

ROOT = pathlib.Path(__file__).resolve().parent.parent
UI_CALLS = {"print_info", "print_error", "print_success", "print_warning", "say",
            "draw_menu", "confirm", "pause", "ask", "notice_once", "module_loading"}
# Non-user-facing identifiers intentionally passed to notice_once / logging helpers.
NOT_UI_TEXT = {"authorization", "wireless-boundary", "bluetooth-boundary"}


class I18nTests(SwordTestCase):
    def setUp(self):
        super().setUp()
        save_settings(dict(DEFAULTS))

    def test_default_language_is_english(self):
        self.assertEqual(i18n.get_language(), i18n.LANG_EN)
        self.assertEqual(i18n.t("Network Tools"), "Network Tools")

    def test_persian_translation_and_no_character_reversal(self):
        i18n.set_language("fa")
        self.assertEqual(i18n.t("Network Tools"), "ابزارهای شبکه")
        self.assertEqual(i18n.t("MAIN MENU"), "منوی اصلی")
        self.assertEqual(i18n.t("main_menu"), "منوی اصلی")  # legacy key
        self.assertNotEqual(i18n.t("Network Tools"), "Network Tools"[::-1])

    def test_missing_translation_falls_back_to_source(self):
        unknown = "A string that Sword has never translated"
        self.assertEqual(i18n.t(unknown), unknown)
        i18n.set_language("fa")
        self.assertEqual(i18n.t(unknown), unknown)
        self.assertEqual(i18n.t(None), None)

    def test_templates_are_translated_and_formatted(self):
        i18n.set_language("fa")
        self.assertEqual(i18n.t("Report saved: {filename}", filename="a.json"), "گزارش ذخیره شد: a.json")
        self.assertEqual(i18n.t("Scanning {subnet}...", subnet="192.0.2.0/24"), "در حال اسکن 192.0.2.0/24...")
        self.assertEqual(i18n.t("{missing}", other="x"), "{missing}")

    def test_language_persists_through_settings(self):
        code = i18n.set_language("Persian (فارسی)")
        self.assertEqual(code, "fa")
        self.assertEqual(get_settings()["language"], "Persian (فارسی)")
        from core import paths
        self.assertIn("Persian", paths.settings_file().read_text(encoding="utf-8"))
        i18n.set_language("English")
        self.assertEqual(get_settings()["language"], "English")

    def test_unknown_stored_language_is_safe(self):
        save_settings({**DEFAULTS, "language": "Klingon"})
        self.assertEqual(i18n.get_language(), "en")
        for value, expected in (("fa", "fa"), ("FARSI", "en"), ("فارسی", "fa"), (None, "en")):
            self.assertEqual(i18n.normalize_language(value), expected)

    def test_main_menu_uses_localized_strings(self):
        i18n.set_language("fa")
        with mock.patch("builtins.input", return_value="0"):
            show_main_menu()
        output = self.output()
        self.assertIn("منوی اصلی", output)
        self.assertIn("ابزارهای شبکه", output)
        self.assertNotIn("MAIN MENU", output)

    def test_settings_menu_uses_localized_strings(self):
        from modules.settings import settings_menu

        i18n.set_language("fa")
        with mock.patch("builtins.input", return_value="0"):
            settings_menu()
        output = self.output()
        self.assertIn("تنظیمات و تنظیمات از پیش تعیین شده", output)
        self.assertIn("تغییر زبان", output)

    def test_translation_coverage_detects_untranslated_ui_strings(self):
        """Every literal UI string in source must have a Persian translation or an allowlist entry."""
        missing = set()
        files = [ROOT / "main.py", *(ROOT / "core").glob("*.py"), *(ROOT / "modules").rglob("*.py")]
        for path in files:
            if path.name == "ui.py":
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
                if name not in UI_CALLS:
                    continue
                for arg in node.args:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        text = arg.value.strip()
                        if (len(text) > 1 and any(c.isalpha() for c in text)
                                and not text.startswith(("[", "---", "═", "█", "\n"))
                                and text not in NOT_UI_TEXT and text not in i18n.FA):
                            missing.add(f"{path.relative_to(ROOT)}: {text!r}")
        self.assertEqual(missing, set(), "Add Persian translations for these UI strings")


if __name__ == "__main__":
    unittest.main()
