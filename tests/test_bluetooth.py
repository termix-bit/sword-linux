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


if __name__ == "__main__":
    unittest.main()
