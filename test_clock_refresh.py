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
