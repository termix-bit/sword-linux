import contextlib
import io
import os
import unittest
from unittest import mock

import main
from core import platform_manager
from tests.helpers import SwordTestCase, make_platform


class RootGuardTests(SwordTestCase):
    def start(self, argv=(), env=None, root=True):
        with mock.patch("main.running_as_root", lambda: root), mock.patch.dict(os.environ, env or {}), \
                mock.patch("core.menu.show_main_menu", return_value="0") as menu, contextlib.redirect_stdout(io.StringIO()) as printed:
            self.printed = printed
            return main.main(list(argv)), menu

    def test_root_is_refused_on_linux(self):
        with self.assertRaises(SystemExit) as ctx:
            self.start()
        self.assertIn("refuses to start as root", str(ctx.exception))
        self.assertIn("per-command", str(ctx.exception))

    def test_explicit_overrides(self):
        for argv, env in ((["--allow-root"], {}), ([], {"SWORD_ALLOW_ROOT": "1"})):
            code, menu = self.start(argv, env)
            self.assertEqual(code, 0)
            menu.assert_called_once()
        self.assertIn("Running as root", self.output())

    def test_normal_user_and_check_and_help_are_unaffected(self):
        self.assertEqual(self.start(root=False)[0], 0)
        self.assertEqual(self.start(["--check"])[0], 0)  # read-only diagnostics are allowed as root
        self.assertEqual(self.start(["--help"])[0], 0)
        self.assertIn("Usage: python main.py", self.printed.getvalue())  # captured, not leaked to the test runner's stdout
        self.assertEqual(self.start(["--allow-root", "--check"])[0], 0)

    def test_termux_is_never_blocked(self):
        platform_manager.set_platform(make_platform("termux"))
        self.assertEqual(self.start()[0], 0)

    def test_unknown_option_still_rejected(self):
        self.assertEqual(self.start(["--bogus"], root=False)[0], 2)


if __name__ == "__main__":
    unittest.main()
