"""Time changes are simulated. These tests never set the host clock."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import clock
import leak_check
import privacy_guard


class ClockTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        state = patch.object(privacy_guard, "STATE", Path(folder.name) / "privacy.json")
        state.start()
        self.addCleanup(state.stop)

    def test_live_bias_changes_while_window_stays_open(self):
        def read(pointer):
            zone = pointer._obj
            zone.bias = -60
            zone.daylight_bias = -60
            return next(states)
        states = iter([1, 2, 2])
        with patch("leak_check.ctypes.windll.kernel32.GetTimeZoneInformation", side_effect=read):
            self.assertEqual(leak_check.zone_mismatch(7200), 1)
            self.assertEqual(leak_check.zone_mismatch(7200), 0)
            self.assertEqual(leak_check.zone_mismatch(9000), 0.5)

    def test_successful_command_without_actual_change_is_not_success(self):
        with patch("clock.current", return_value="W. Europe Standard Time"), patch("clock._tzutil"), \
                patch("clock.show_own") as show:
            with self.assertRaises(OSError):
                clock.match("Europe/London", pin=True)
            show.assert_not_called()
            self.assertFalse(clock.changed())
            self.assertFalse(clock.pinned())

    def test_manual_fix_is_verified_and_cannot_be_replaced_by_background(self):
        zones = ["W. Europe Standard Time", "GMT Standard Time", "GMT Standard Time", "GMT Standard Time"]
        with patch("clock.current", side_effect=zones), patch("clock._tzutil") as change, \
                patch("clock.auto_zone", return_value=False), patch("clock.show_own"):
            self.assertEqual(clock.match("Europe/London", pin=True), "GMT Standard Time")
            self.assertTrue(clock.pinned())
            self.assertEqual(privacy_guard.settings()["zone_backup"], "W. Europe Standard Time")
            clock.match("Europe/London", pin=True)
            with self.assertRaises(OSError):
                clock.match("Europe/Berlin")
            change.assert_called_once_with("/s", "GMT Standard Time")

    def test_single_click_updates_home_and_saved_warning_before_close(self):
        from PySide6.QtWidgets import QApplication, QPushButton
        import settings_app
        from unittest.mock import Mock

        app = QApplication.instance() or QApplication([])
        window = Mock()
        window.data = {}
        window.zone_choice = settings_app.Window.zone_choice.__get__(window)
        items = [("warn", "UTC +1", "offset", "zone:Europe/London"), ("warn", "WebRTC", "", "guard")]

        def press(*args, extra, **kwargs):
            buttons = extra.findChildren(QPushButton)
            next(button for button in buttons if "Windows" in button.text()).click()
            window.follow_leaks.assert_called_once()
            return "close"

        with patch("settings_app.show_dialog", side_effect=press), patch("ui.timecard.ask", return_value=True), \
                patch("clock.match", return_value="GMT Standard Time"), patch("privacy_audit.remember_leaks") as save:
            settings_app.Window.show_leaks(window, items)
        updated = save.call_args.args[0]
        self.assertEqual(updated[0][0], "ok")
        self.assertEqual(updated[1], items[1])
        window.follow_leaks.assert_called_once_with(updated)
        window.show_leak_results.assert_called_once()

    def test_preview_keeps_system_time_and_tracks_last_known_zone(self):
        import automatic
        with patch("clock._tzutil") as change:
            clock.enable_preview("Europe/London")
            self.assertTrue(clock.preview_enabled())
            self.assertFalse(privacy_guard.settings()["zone_pinned"])
            self.assertEqual(privacy_guard.settings()["zone_follow"], "off")
            self.assertTrue(clock.preview_available())
            self.assertTrue(clock.refresh_preview("Europe/Berlin"))
            self.assertEqual(automatic.read_json(privacy_guard.STATE.with_name("vpn-clock.json")),
                             {"windows": "W. Europe Standard Time", "iana": "Europe/Berlin"})
            with self.assertRaises(OSError):
                clock.match("Europe/London")
            self.assertTrue(clock.refresh_preview(""))
            self.assertFalse(clock.preview_available())
            change.assert_not_called()

    def test_preview_restores_home_once_after_a_manual_shift(self):
        privacy_guard.update(zone_backup="W. Europe Standard Time", zone_pinned=True)
        with patch("clock._tzutil", side_effect=["", "W. Europe Standard Time"]) as change:
            clock.enable_preview("Europe/London")
            clock.enable_preview("Europe/Berlin")
            self.assertEqual(change.call_count, 2)
            self.assertTrue(clock.preview_enabled())
            self.assertFalse(clock.changed())

    def test_cancel_preview_does_not_change_settings(self):
        from unittest.mock import Mock
        import settings_app
        with patch("settings_app.confirm", return_value=False), patch("clock._tzutil") as change:
            self.assertFalse(settings_app.Window.toggle_vpn_clock(Mock(), True, "Europe/London"))
            self.assertFalse(clock.preview_enabled())
            change.assert_not_called()

    def test_preview_recheck_discloses_difference_without_repeating_fix(self):
        def exit_info(port):
            return dict(country="UK", ip="192.0.2.1", zone="Europe/London", offset=0)
        with patch("leak_check.local_offset", return_value=3600), patch("leak_check.ipv6_direct", return_value=False), \
                patch("privacy_guard.guard_status", return_value={"Firefox": True}), \
                patch("privacy_guard.windows_status", return_value=True), patch("clock._tzutil") as changes:
            initial = leak_check.run(80, strict=True, fetch=exit_info)
            self.assertEqual(initial[1][3], "zone:Europe/London")
            clock.enable_preview("Europe/London")
            for _ in range(2):
                result = leak_check.run(80, strict=True, fetch=exit_info)
                self.assertIsNone(result[1][3])
                self.assertIn("1", result[1][1])
                self.assertTrue(clock.preview_available())
            changes.assert_not_called()

    def test_preview_button_can_be_used_without_changing_system_time(self):
        from PySide6.QtWidgets import QApplication, QPushButton
        from unittest.mock import Mock
        import settings_app

        app = QApplication.instance() or QApplication([])
        window = Mock()
        window.data = {}
        window.zone_choice = settings_app.Window.zone_choice.__get__(window)
        window.toggle_vpn_clock = settings_app.Window.toggle_vpn_clock.__get__(window)

        def press(*args, extra, **kwargs):
            next(button for button in extra.findChildren(QPushButton) if "VPN" in button.text()).click()
            return "close"

        with patch("settings_app.show_dialog", side_effect=press), patch("settings_app.confirm", return_value=True), \
                patch("clock._tzutil") as changes, patch("privacy_audit.remember_leaks"):
            settings_app.Window.show_leaks(window, [("warn", "UTC +1", "offset", "zone:Europe/London")])
            changes.assert_not_called()
            self.assertTrue(clock.preview_enabled())
            window.follow_leaks.assert_called_once()
