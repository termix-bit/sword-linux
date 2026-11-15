import ast
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROD_DIRS = ("core", "modules", "platforms", "tools")


def production_files():
    yield os.path.join(ROOT, "main.py")
    for folder in PROD_DIRS:
        for dirpath, _, names in os.walk(os.path.join(ROOT, folder)):
            for name in names:
                if name.endswith(".py"):
                    yield os.path.join(dirpath, name)


class StaticSecurityTests(unittest.TestCase):
    def test_only_executor_uses_subprocess_or_os_system(self):
        executor = os.path.join(ROOT, "core", "executor.py")
        offenders = []
        for path in production_files():
            if path == executor:
                continue
            tree = ast.parse(open(path, encoding="utf-8").read())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import) and any(a.name.split(".")[0] == "subprocess" for a in node.names):
                    offenders.append(path)
                if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "subprocess":
                    offenders.append(path)
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os" and node.attr in ("system", "popen"):
                    offenders.append(path)
        self.assertEqual(offenders, [])

    def test_no_shell_true_eval_exec_or_unverified_tls(self):
        pattern = re.compile(r"shell\s*=\s*True|\beval\(|\bexec\(|pickle\.loads|yaml\.load\(|_create_unverified_context|CERT_NONE|check_hostname\s*=\s*False|verify\s*=\s*False")
        offenders = [p for p in production_files() if pattern.search(open(p, encoding="utf-8").read())]
        self.assertEqual(offenders, [])

    def test_every_subprocess_call_in_executor_sets_shell_false(self):
        tree = ast.parse(open(os.path.join(ROOT, "core", "executor.py"), encoding="utf-8").read())
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and isinstance(n.func.value, ast.Name) and n.func.value.id == "subprocess" and n.func.attr in ("Popen", "run")]
        self.assertGreaterEqual(len(calls), 3)
        for call in calls:
            shell = [k for k in call.keywords if k.arg == "shell"]
            self.assertTrue(shell and isinstance(shell[0].value, ast.Constant) and shell[0].value.value is False, ast.dump(call)[:80])

    def test_no_sh_dash_c_in_production_code(self):
        for path in production_files():
            text = open(path, encoding="utf-8").read()
            self.assertNotRegex(text, r'["\'](?:ba)?sh["\']\s*,\s*["\']-c["\']', path)

    def test_no_hardcoded_termux_paths_outside_platform_layer(self):
        allowed = {"platforms/termux.py", "platforms/termux_wifi.py", "core/platform_manager.py", "modules/wireless/termux_menu.py", "core/tools.py",
               "modules/network/__init__.py"}  # network: only the preserved Termux report-label string
        for path in production_files():
            rel = os.path.relpath(path, ROOT)
            text = open(path, encoding="utf-8").read()
            if rel not in allowed:
                self.assertNotIn("/data/data/com.termux", text, rel)
                self.assertNotIn("termux-open-url", text, rel)
                self.assertNotIn("termux-wifi", text, rel)

    def test_all_modules_import(self):
        import importlib
        for name in ("network", "web", "osint", "wireless", "crypto", "forensics", "custom", "reports", "settings"):
            module = importlib.import_module(f"modules.{name}")
            self.assertTrue(callable(getattr(module, f"{name}_menu")), name)


if __name__ == "__main__":
    unittest.main()
