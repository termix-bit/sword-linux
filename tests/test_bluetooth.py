"""Bluetooth tests: pure parsers, diagnostics and menu flows, all with mocked commands."""
import os
import tempfile
import unittest
from unittest import mock

from core.executor import ExecResult
from modules.wireless import bluetooth as bt
from modules.wireless import bluetooth_menu
from tests.helpers import FakeRunner, SwordTestCase, fail, ok

LIST = "Controller 00:11:22:33:44:55 my-laptop [default]\n"
SHOW = ("Controller 00:11:22:33:44:55\n\tName: my-laptop\n\tPowered: yes\n"
        "\tDiscoverable: no\n\tPairable: yes\n\tClass: 0x0c0104\n")
DEVICES = ("Device AA:BB:CC:DD:EE:01 Phone\nDevice AA:BB:CC:DD:EE:02 Headphones\n")
INFO = ("Name: Phone\nIcon: phone\nPaired: yes\nTrusted: yes\nConnected: no\nRSSI: -67 dBm\n")
MALFORMED = "garbage\nDevice not-a-mac Ghost\nController\n\n"


def available(*names):
    return lambda name: f"/usr/bin/{name}" if name in names else None


class BluetoothLogicTests(unittest.TestCase):
    def test_parse_list_and_show(self):
        adapters = bt.parse_list(LIST)
        self.assertEqual(len(adapters), 1)
        self.assertEqual(adapters[0].address, "00:11:22:33:44:55")
        self.assertEqual(adapters[0].name, "my-laptop")
        detail = bt.parse_show(SHOW, adapters[0].address)
        self.assertTrue(detail.powered)
        self.assertFalse(detail.discoverable)
        self.assertTrue(detail.pairable)

    def test_parse_devices_and_info(self):
        devices = bt.parse_devices(DEVICES)
        self.assertEqual([d.address for d in devices], ["AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02"])
        merged = bt.merge_device(devices[0], bt.parse_info(INFO, devices[0].address))
        self.assertEqual(merged.name, "Phone")
        self.assertEqual(merged.kind, "phone")
        self.assertEqual(merged.rssi, -67)
        self.assertTrue(merged.paired and merged.trusted)
        self.assertFalse(merged.connected)

    def test_malformed_output_and_invalid_address(self):
        self.assertEqual(bt.parse_devices(MALFORMED), [])
        self.assertEqual(bt.parse_list(MALFORMED), [])
        self.assertIsNone(bt.parse_info(MALFORMED, "AA:BB:CC:DD:EE:01").rssi)
        with self.assertRaises(ValueError):
            bt.validate_address("not-a-mac")
        self.assertEqual(bt.validate_address("aa:bb:cc:dd:ee:01"), "AA:BB:CC:DD:EE:01")

    def test_adapter_available_and_unavailable(self):
        runner = FakeRunner({("bluetoothctl", "list"): ok(LIST),
                             ("bluetoothctl", "show", "00:11:22:33:44:55"): ok(SHOW)})
        adapters = bt.adapter_info(runner=runner, which=available("bluetoothctl"))
        self.assertEqual(len(adapters), 1)
        self.assertTrue(adapters[0].powered)
        self.assertEqual(bt.adapter_info(which=available()), [])
        self.assertEqual(bt.adapter_info(runner=FakeRunner(), which=available("bluetoothctl")), [])

    def test_paired_devices(self):
        runner = FakeRunner({("bluetoothctl", "devices", "Paired"): ok(DEVICES),
                             ("bluetoothctl", "info", "AA:BB:CC:DD:EE:01"): ok(INFO),
                             ("bluetoothctl", "info", "AA:BB:CC:DD:EE:02"): fail("No info")})
        devices = bt.paired_devices(runner=runner, which=available("bluetoothctl"))
        self.assertEqual(len(devices), 2)
        self.assertTrue(devices[0].paired)
        self.assertFalse(devices[1].paired)

    def test_scan_success_empty_timeout_and_missing_tool(self):
        runner = FakeRunner({("bluetoothctl", "scan", "on"): ok(f"Scanning on...\n{DEVICES}"),
                             ("bluetoothctl", "scan", "off"): ok("Scanning off")})
        result = bt.scan(runner=runner, which=available("bluetoothctl"))
        self.assertEqual(len(result.devices), 2)
        self.assertEqual(result.warnings, [])
        self.assertIn(("bluetoothctl", "scan", "off"), runner.calls)

        runner = FakeRunner({("bluetoothctl", "scan", "on"): ok("Scanning on...\n"),
                             ("bluetoothctl", "scan", "off"): ok("Scanning off")})
        self.assertEqual(bt.scan(runner=runner, which=available("bluetoothctl")).devices, [])

        timed = FakeRunner({("bluetoothctl", "scan", "on"): ExecResult(-1, "Command timed out.", timed_out=True),
                            ("bluetoothctl", "scan", "off"): ok("off")})
        result = bt.scan(runner=timed, which=available("bluetoothctl"))
        self.assertTrue(result.timed_out)
        self.assertIn(("bluetoothctl", "scan", "off"), timed.calls)

        self.assertIn("not installed", bt.scan(which=available()).warnings[0])

    def test_scan_permission_error(self):
        runner = FakeRunner({("bluetoothctl", "scan", "on"): ExecResult(-1, "Permission denied: bluetoothctl", error="permission"),
                             ("bluetoothctl", "scan", "off"): ExecResult(-1, "Permission denied", error="permission")})
        result = bt.scan(runner=runner, which=available("bluetoothctl"))
        self.assertTrue(result.warnings)
        self.assertEqual(result.devices, [])

    def test_diagnostics_all_states(self):
        runner = FakeRunner({("systemctl", "is-active", "bluetooth"): ok("active\n"),
                             ("rfkill", "list", "bluetooth"): ok("0: hci0: Bluetooth\n\tSoft blocked: yes\n")})
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "class", "bluetooth", "hci0"))
            checks = bt.diagnostics(runner=runner, which=available("bluetoothctl", "bluetoothd", "systemctl", "rfkill"),
                                    sysfs_root=root)
        states = {c.key: c.status for c in checks}
        self.assertEqual(states, {"hardware": bt.PASS, "bluez": bt.PASS, "service": bt.PASS,
                                  "bluetoothctl": bt.PASS, "rfkill": bt.WARN})
        self.assertTrue(bt.verdict(checks).startswith("Bluetooth checks finished"))

    def test_diagnostics_no_hardware_no_bluez(self):
        with tempfile.TemporaryDirectory() as root:
            checks = bt.diagnostics(runner=FakeRunner(), which=available(), sysfs_root=root)
        states = {c.key: c.status for c in checks}
        self.assertEqual(states["hardware"], bt.UNAVAILABLE)
        self.assertEqual(states["bluez"], bt.FAIL)
        self.assertEqual(states["bluetoothctl"], bt.FAIL)
        self.assertEqual(states["service"], bt.SKIP)
        self.assertEqual(states["rfkill"], bt.UNAVAILABLE)
        self.assertIn("not ready", bt.verdict(checks))
        self.assertEqual(bt.verdict([]), "Bluetooth could not be checked.")

    def test_diagnostics_bluetoothd_unavailable(self):
        runner = FakeRunner({("systemctl", "is-active", "bluetooth"): fail("inactive", code=3)})
        with tempfile.TemporaryDirectory() as root:
            checks = bt.diagnostics(runner=runner, which=available("systemctl", "bluetoothctl"),
                                    sysfs_root=root)
        self.assertEqual({c.key: c.status for c in checks}["service"], bt.WARN)
        self.assertEqual({c.key: c.status for c in checks}["bluez"], bt.FAIL)


class BluetoothMenuTests(SwordTestCase):
    def test_adapter_and_paired_views_with_no_hardware(self):
        with mock.patch("modules.wireless.bluetooth_menu.bt.adapter_info", return_value=[]), \
             mock.patch("modules.wireless.bluetooth_menu.bt.paired_devices", return_value=[]), \
             self.scripted_input("", ""):
            bluetooth_menu.adapter_view()
            bluetooth_menu.paired_view()
        self.assertIn("No Bluetooth adapter is available", self.output())
        self.assertIn("No paired Bluetooth devices", self.output())

    def test_scan_view_requires_confirmation_and_valid_timeout(self):
        with mock.patch("modules.wireless.bluetooth_menu.ui.confirm", return_value=False):
            bluetooth_menu.scan_view()
        with mock.patch("modules.wireless.bluetooth_menu.ui.confirm", return_value=True), \
             self.scripted_input("1", ""):
            bluetooth_menu.scan_view()
        self.assertIn("Invalid input", self.output())

    def test_diagnostics_view_uses_statuses_and_saves_report(self):
        checks = [bt.Check("hardware", "Bluetooth hardware", bt.UNAVAILABLE, "No adapter."),
                  bt.Check("bluez", "BlueZ stack", bt.FAIL, "Not installed.")]
        with mock.patch("modules.wireless.bluetooth_menu.bt.diagnostics", return_value=checks), \
             self.scripted_input(""):
            bluetooth_menu.diagnostics_view()
        self.assertIn("[UNAVAILABLE]", self.output())
        self.assertIn("[FAIL]", self.output())
        from tests.helpers import report_files
        from core import paths
        self.assertTrue(any(name.startswith("Bluetooth_Diagnostics") for name in report_files(paths.reports_dir())))

    def test_menu_dispatch_stays_read_only(self):
        with mock.patch("modules.wireless.bluetooth_menu.adapter_view") as view, \
             self.scripted_input("1", "0"):
            bluetooth_menu.bluetooth_menu()
        view.assert_called_once()


class SequenceRunner:
    """Returns canned results in order; records every argv for assertions."""

    def __init__(self, *results):
        self.results = list(results)
        self.calls = []

    def __call__(self, argv, timeout=15, **kwargs):
        self.calls.append(tuple(argv))
        return self.results.pop(0) if self.results else ExecResult(-1, "", error="not-found")


class BluetoothReadinessTests(unittest.TestCase):
    SOFT = "0: hci0: Bluetooth\n\tSoft blocked: yes\n\tHard blocked: no\n"
    HARD = "0: hci0: Bluetooth\n\tSoft blocked: no\n\tHard blocked: yes\n"
    CLEAR = "0: hci0: Bluetooth\n\tSoft blocked: no\n\tHard blocked: no\n"

    def test_parse_rfkill_records(self):
        records = bt.parse_rfkill(self.SOFT + "1: hci1: Other\n\tSoft blocked: no\n\tHard blocked: yes\n")
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["name"], "hci0: Bluetooth")
        self.assertTrue(records[0]["soft"])
        self.assertTrue(records[1]["hard"])

    def test_blocker_state_soft_hard_none_and_missing_tool(self):
        have_rfkill = available("rfkill")
        self.assertEqual(bt.blocker_state(FakeRunner({("rfkill", "list", "bluetooth"): ok(self.SOFT)}),
                                          which=have_rfkill).kind, bt.SOFT)
        self.assertEqual(bt.blocker_state(FakeRunner({("rfkill", "list", "bluetooth"): ok(self.HARD)}),
                                          which=have_rfkill).kind, bt.HARD)
        self.assertEqual(bt.blocker_state(FakeRunner({("rfkill", "list", "bluetooth"): ok(self.CLEAR)}),
                                          which=have_rfkill).kind, bt.NONE)
        self.assertEqual(bt.blocker_state(which=available()).kind, bt.UNKNOWN)
        self.assertTrue(bt.BlockState(bt.HARD).blocked)
        self.assertFalse(bt.BlockState(bt.NONE).blocked)

    def test_service_state_without_systemd_and_with_sysvinit(self):
        self.assertEqual(bt.service_state(which=available())[0], bt.SKIP)
        sysv = FakeRunner({("service", "bluetooth", "status"): ok("* bluetooth is running")})
        status, detail = bt.service_state(sysv, which=available("service"))
        self.assertEqual(status, bt.PASS)
        self.assertIn("SysVinit", detail)
        systemd = FakeRunner({("systemctl", "is-active", "bluetooth"): fail("inactive", code=3)})
        self.assertEqual(bt.service_state(systemd, which=available("systemctl"))[0], bt.WARN)

    def test_scan_is_prevented_by_soft_and_hard_blocks(self):
        which = available("bluetoothctl", "rfkill")
        for text in (self.SOFT, self.HARD):
            runner = FakeRunner({
                ("rfkill", "list", "bluetooth"): ok(text),
                ("bluetoothctl", "scan", "on"): ok("Device AA:BB:CC:DD:EE:01 Phone\n"),
                ("bluetoothctl", "scan", "off"): ok("off"),
            })
            result = bt.scan(runner=runner, which=which)
            self.assertEqual(result.devices, [])
            self.assertTrue(result.warnings)
            self.assertNotIn(("bluetoothctl", "scan", "on"), runner.calls)

    def test_diagnostics_covers_non_systemd_and_block_states(self):
        runner = FakeRunner({
            ("service", "bluetooth", "status"): ok("* bluetooth is running"),
            ("rfkill", "list", "bluetooth"): ok(self.SOFT),
        })
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "class", "bluetooth", "hci0"))
            checks = bt.diagnostics(runner=runner, which=available("bluetoothctl", "bluetoothd", "service", "rfkill"),
                                    sysfs_root=root)
        states = {c.key: c.status for c in checks}
        self.assertEqual(states["service"], bt.PASS)
        self.assertEqual(states["rfkill"], bt.WARN)
        self.assertIn("Bluetooth > Unblock", [c.advice for c in checks if c.key == "rfkill"][0])
        snapshot = bt.readiness(runner=runner, which=available("bluetoothctl", "bluetoothd", "service", "rfkill"),
                                sysfs_root=root)
        self.assertEqual(snapshot["block"].kind, bt.SOFT)
        self.assertEqual(snapshot["service"]["status"], bt.PASS)


class BluetoothUnblockTests(SwordTestCase):
    def test_hard_block_is_never_unblocked(self):
        runner = FakeRunner({("rfkill", "list", "bluetooth"): ok("0: hci0: Bluetooth\n\tHard blocked: yes\n")})
        with mock.patch("modules.wireless.bluetooth_menu.privilege.confirm_elevation") as confirm, \
             self.scripted_input(""):
            result = bluetooth_menu.unblock_view(runner, which=available("rfkill"))
        self.assertFalse(result)
        confirm.assert_not_called()
        self.assertIn("hard-blocked", self.output())

    def test_soft_block_uses_confirmed_privilege_and_rechecks(self):
        runner = SequenceRunner(ok("0: hci0: Bluetooth\n\tSoft blocked: yes\n"),
                                ok("0: hci0: Bluetooth\n\tSoft blocked: no\n"))
        with mock.patch("modules.wireless.bluetooth_menu.privilege.confirm_elevation", return_value=True) as confirm, \
             mock.patch("modules.wireless.bluetooth_menu.privilege.run_privileged", return_value=ok("unblocked")) as run, \
             mock.patch("modules.wireless.bluetooth_menu.bt.diagnostics", return_value=[]), \
             self.scripted_input(""):
            result = bluetooth_menu.unblock_view(runner, which=available("rfkill"))
        self.assertTrue(result)
        confirm.assert_called_once()
        self.assertEqual(run.call_args[0][0], ["rfkill", "unblock", "bluetooth"])
        self.assertEqual(runner.calls[1], ("rfkill", "list", "bluetooth"))

    def test_missing_dependency_is_reported_not_fatal(self):
        item = {"status": "MISSING DEPENDENCY", "key": "bluetoothctl",
                "reason": "BlueZ utility", "hint": "sudo apt install bluez"}
        with mock.patch("modules.wireless.bluetooth_menu.dependencies.status", return_value=item), \
             mock.patch("modules.wireless.bluetooth_menu.bt.adapter_info", return_value=[]), \
             self.scripted_input(""):
            bluetooth_menu.adapter_view()
        self.assertIn("MISSING DEPENDENCY", self.output())
        self.assertIn("sudo apt install bluez", self.output())


class BluetoothServiceTests(unittest.TestCase):
    def test_init_detection_prefers_systemd_and_supports_antiX(self):
        with mock.patch("modules.wireless.bluetooth.executor.find_executable",
                        side_effect=lambda n: f"/usr/bin/{n}" if n in ("systemctl", "sv", "service") else None):
            self.assertEqual(bt.detect_init().name, "systemd")
        with mock.patch("modules.wireless.bluetooth.executor.find_executable",
                        side_effect=lambda n: f"/usr/bin/{n}" if n in ("sv", "service") else None):
            self.assertEqual(bt.detect_init().name, "runit")
        with mock.patch("modules.wireless.bluetooth.executor.find_executable",
                        side_effect=lambda n: f"/usr/bin/{n}" if n == "service" else None):
            self.assertEqual(bt.detect_init().name, "SysVinit")
        with mock.patch("modules.wireless.bluetooth.executor.find_executable", return_value=None):
            self.assertIsNone(bt.detect_init())

    def test_service_status_uses_detected_manager_and_reports_enabled(self):
        runner = FakeRunner({
            ("service", "bluetooth", "status"): ok(" * bluetooth is running"),
            ("test", "-e", "/etc/rc2.d/S01bluetooth"): ok(""),
        })
        init = bt.detect_init(lambda n: "/usr/bin/service" if n == "service" else None)
        state = bt.service_status(runner, which=lambda n: "/usr/bin/service" if n == "service" else None, init=init)
        self.assertEqual(state["manager"], "SysVinit")
        self.assertEqual(state["status"], bt.PASS)
        self.assertEqual(state["enabled"], "yes")

    def test_service_action_refuses_without_adapter_or_without_permission(self):
        with mock.patch("modules.wireless.bluetooth.adapters", return_value=[]), \
             mock.patch("modules.wireless.bluetooth.privilege.confirm_elevation", return_value=True) as confirm:
            result = bt.service_action("start", sysfs_root="/fake")
        self.assertEqual(result["status"], bt.UNAVAILABLE)
        confirm.assert_not_called()
        with mock.patch("modules.wireless.bluetooth.adapters", return_value=["hci0"]), \
             mock.patch("modules.wireless.bluetooth.executor.find_executable",
                        side_effect=lambda n: f"/usr/bin/{n}" if n in ("systemctl", "bluetoothd") else None), \
             mock.patch("modules.wireless.bluetooth.privilege.confirm_elevation", return_value=False), \
             mock.patch("modules.wireless.bluetooth.privilege.run_privileged") as run, \
             mock.patch("modules.wireless.bluetooth.service_status", return_value={"status": bt.SKIP,
                        "detail": "not checked", "manager": "systemd", "enabled": "unknown"}):
            result = bt.service_action("start", sysfs_root="/fake")
        self.assertEqual(result["status"], bt.SKIP)
        run.assert_not_called()

    def test_service_action_starts_through_systemd_and_sysvinit(self):
        for binary, expected in (("systemctl", ["systemctl", "start", "bluetooth"]),
                                 ("service", ["service", "bluetooth", "start"])):
            with mock.patch("modules.wireless.bluetooth.adapters", return_value=["hci0"]), \
                 mock.patch("modules.wireless.bluetooth.executor.find_executable",
                            side_effect=lambda n, b=binary: f"/usr/bin/{n}" if n in (b, "bluetoothd") else None), \
                 mock.patch("modules.wireless.bluetooth.privilege.confirm_elevation", return_value=True), \
                 mock.patch("modules.wireless.bluetooth.privilege.run_privileged", return_value=ok("")) as run, \
                 mock.patch("modules.wireless.bluetooth.service_status", return_value={"status": bt.PASS,
                            "detail": "active", "manager": binary, "enabled": "yes"}):
                result = bt.service_action("start", sysfs_root="/fake")
            self.assertTrue(result["ok"])
            self.assertEqual(run.call_args[0][0], expected)

    def test_enable_uses_persistent_command_and_explicit_confirmation(self):
        with mock.patch("modules.wireless.bluetooth.adapters", return_value=["hci0"]), \
             mock.patch("modules.wireless.bluetooth.executor.find_executable",
                        side_effect=lambda n: f"/usr/bin/{n}" if n in ("systemctl", "bluetoothd") else None), \
             mock.patch("modules.wireless.bluetooth.privilege.confirm_elevation", return_value=True) as confirm, \
             mock.patch("modules.wireless.bluetooth.privilege.run_privileged", return_value=ok("")) as run, \
             mock.patch("modules.wireless.bluetooth.service_status", return_value={"status": bt.PASS,
                        "detail": "active", "manager": "systemd", "enabled": "yes"}):
            result = bt.service_action("enable", sysfs_root="/fake")
        self.assertTrue(result["ok"])
        self.assertIn("persistent", confirm.call_args[0][1])
        self.assertEqual(run.call_args[0][0], ["systemctl", "enable", "bluetooth"])



if __name__ == "__main__":
    unittest.main()
