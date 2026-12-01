import operator
import unittest
from pathlib import Path

from core import paths, platform_manager as pm
from tests.helpers import SwordTestCase, make_platform

OS_RELEASES = {
    "ubuntu": 'NAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\n',
    "debian": 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian\n',
    "mint": 'NAME="Linux Mint"\nVERSION_ID="21.3"\nID=linuxmint\nID_LIKE="ubuntu debian"\n',
    "fedora": "NAME=Fedora\nVERSION_ID=40\nID=fedora\nPRETTY_NAME='Fedora Linux 40'\n",
    "rocky": 'NAME="Rocky Linux"\nVERSION_ID="9.3"\nID="rocky"\nID_LIKE="rhel centos fedora"\n',
    "arch": 'NAME="Arch Linux"\nPRETTY_NAME="Arch Linux"\nID=arch\n',
    "manjaro": 'NAME="Manjaro Linux"\nID=manjaro\nID_LIKE=arch\n',
    "suse": 'NAME="openSUSE Leap"\nVERSION_ID="15.5"\nID="opensuse-leap"\nID_LIKE="suse opensuse"\n',
    "alpine": "NAME=Alpine\nID=alpine\nVERSION_ID=3.19\n",
    "weird": "NAME=Foo\nID=foolinux\nID_LIKE=bar\n",
}


class DistroTests(SwordTestCase):
    def detect(self, key):
        path = Path(self.tmp) / f"os-release-{key}"
        path.write_text(OS_RELEASES[key])
        return pm.detect_distro([path])

    def test_families(self):
        expected = {"ubuntu": "debian", "debian": "debian", "mint": "debian", "fedora": "fedora", "rocky": "fedora",
                    "arch": "arch", "manjaro": "arch", "suse": "suse", "alpine": "alpine", "weird": "unknown"}
        for key, family in expected.items():
            with self.subTest(key=key):
                self.assertEqual(self.detect(key).family, family)

    def test_parse_quoting_and_labels(self):
        data = pm.parse_os_release('A="x y"\nB=\'z\'\n# c\n\nC=plain\nBAD\nD="q\\"uote"\n')
        self.assertEqual(data, {"A": "x y", "B": "z", "C": "plain", "D": 'q"uote'})
        self.assertEqual(self.detect("ubuntu").label, "Ubuntu 24.04.1 LTS")
        self.assertEqual(self.detect("fedora").label, "Fedora Linux 40")

    def test_missing_os_release(self):
        distro = pm.detect_distro([Path(self.tmp) / "nope"])
        self.assertEqual((distro.id, distro.family), ("unknown", "unknown"))

    def test_package_manager_detection(self):
        have = lambda *names: (lambda b: f"/usr/bin/{b}" if b in names else None)
        self.assertEqual(pm.detect_package_manager(self.detect("ubuntu"), have("apt-get")).name, "apt")
        self.assertEqual(pm.detect_package_manager(self.detect("fedora"), have("dnf")).name, "dnf")
        self.assertEqual(pm.detect_package_manager(self.detect("arch"), have("pacman")).name, "pacman")
        self.assertEqual(pm.detect_package_manager(self.detect("weird"), have("dnf")).name, "dnf")  # probed
        self.assertIsNone(pm.detect_package_manager(self.detect("weird"), have()))
        suse = pm.detect_package_manager(self.detect("suse"), have("zypper"))
        self.assertEqual(suse.name, "zypper")
        self.assertFalse(suse.supported)
        # family says apt but only dnf exists: trust what is actually installed
        self.assertEqual(pm.detect_package_manager(self.detect("ubuntu"), have("dnf")).name, "dnf")

    def test_install_commands(self):
        self.assertEqual(pm.PackageManager("apt", "apt-get").install_argv(["a", "b"]),
                         ["apt-get", "install", "-y", "--no-install-recommends", "a", "b"])
        self.assertEqual(pm.PackageManager("dnf", "dnf").install_argv(["a"]), ["dnf", "install", "-y", "a"])
        self.assertEqual(pm.PackageManager("pacman", "pacman").install_argv(["a"]), ["pacman", "-S", "--needed", "--noconfirm", "a"])
        with self.assertRaises(pm.PlatformError):
            pm.PackageManager("zypper", "zypper", supported=False).install_argv(["a"])
        self.assertEqual(pm.PackageManager("apt", "apt-get").install_hint(["nmap"]), "sudo apt install nmap")

    def test_unsupported_distribution_is_reported_not_hidden(self):
        platform = make_platform("linux", distro=self.detect("weird"), package_manager=None)
        self.assertEqual(platform.package_manager_label(), "none detected")
        self.assertIn("package manager", platform.install_hint("nmap"))
        self.assertIn("cargo install rustscan", platform.install_hint("rustscan"))


class PlatformNameTests(unittest.TestCase):
    def test_detection(self):
        self.assertEqual(pm.detect_platform_name({"TERMUX_VERSION": "0.118"}, "linux"), "termux")
        self.assertEqual(pm.detect_platform_name({"PREFIX": "/data/data/com.termux/files/usr"}, "linux"), "termux")
        self.assertEqual(pm.detect_platform_name({}, "linux"), "linux")
        self.assertEqual(pm.detect_platform_name({"SWORD_PLATFORM": "TERMUX"}, "linux"), "termux")
        self.assertEqual(pm.detect_platform_name({"SWORD_PLATFORM": "linux", "TERMUX_VERSION": "1"}, "linux"), "linux")

    def test_unsupported(self):
        for plat in ("darwin", "win32", "freebsd14", "android"):
            with self.subTest(plat=plat), self.assertRaises(pm.PlatformError):
                pm.detect_platform_name({}, plat)
        with self.assertRaises(pm.PlatformError):
            pm.detect_platform_name({"SWORD_PLATFORM": "beos"}, "linux")

    def test_detect_platform_builds_the_right_class(self):
        self.assertEqual(pm.detect_platform({"SWORD_PLATFORM": "termux"}).name, "termux")
        linux = pm.detect_platform({"SWORD_PLATFORM": "linux"}, which=lambda b: "/x" if b == "dnf" else None)
        self.assertEqual((linux.name, linux.package_manager.name if linux.package_manager else None), ("linux", "dnf"))


class PathTests(SwordTestCase):
    def layout(self, env, platform="linux"):
        pm.set_platform(make_platform(platform))
        return paths.get_layout(env)

    def test_xdg_defaults(self):
        home = Path.home()
        layout = self.layout({})
        self.assertEqual(layout.settings_file, home / ".config/sword/settings.json")
        self.assertEqual(layout.reports_dir, home / ".local/share/sword/reports")
        self.assertEqual(layout.plugins_dir, home / ".local/share/sword/custom_scripts")
        self.assertEqual(layout.cache_dir, home / ".cache/sword")
        self.assertEqual(layout.state_dir, home / ".local/state/sword")
        self.assertFalse(layout.legacy)

    def test_xdg_variables_and_relative_values(self):
        env = {"XDG_CONFIG_HOME": "/xdg/c", "XDG_DATA_HOME": "/xdg/d", "XDG_CACHE_HOME": "/xdg/k", "XDG_STATE_HOME": "relative/s"}
        layout = self.layout(env)
        self.assertEqual(layout.config_dir, Path("/xdg/c/sword"))
        self.assertEqual(layout.reports_dir, Path("/xdg/d/sword/reports"))
        self.assertEqual(layout.cache_dir, Path("/xdg/k/sword"))
        self.assertEqual(layout.state_dir, Path.home() / ".local/state/sword")  # relative path ignored per spec

    def test_sword_overrides(self):
        layout = self.layout({"SWORD_CONFIG_DIR": "/o/c", "SWORD_DATA_DIR": "/o/d", "SWORD_STATE_DIR": "/o/s", "SWORD_CACHE_DIR": "/o/k"})
        self.assertEqual(layout.settings_file, Path("/o/c/settings.json"))
        self.assertEqual(layout.wireless_dir, Path("/o/d/wireless"))
        self.assertEqual(layout.state_dir, Path("/o/s"))
        with self.assertRaises(ValueError):
            self.layout({"SWORD_DATA_DIR": "relative"})

    def test_termux_keeps_legacy_layout(self):
        layout = self.layout({}, "termux")
        self.assertTrue(layout.legacy)
        self.assertEqual(layout.settings_file, paths.PROJECT_DIR / "core" / "settings.json")
        self.assertEqual(layout.reports_dir, paths.PROJECT_DIR / "reports")
        self.assertEqual(layout.plugins_dir, paths.PROJECT_DIR / "custom_scripts")

    def test_no_termux_paths_on_linux(self):
        text = " ".join(str(p) for p in vars(self.layout({})).values())
        self.assertNotIn("termux", text.lower())
        self.assertNotIn(str(paths.PROJECT_DIR), text)

    def test_legacy_constants_follow_active_platform(self):
        self.assertEqual(paths.REPORTS_DIR, str(paths.reports_dir()))
        self.assertTrue(paths.SQLMAP_PATH.endswith("sqlmap/sqlmap.py"))
        with self.assertRaises(AttributeError):
            operator.attrgetter("NOPE")(paths)


if __name__ == "__main__":
    unittest.main()
