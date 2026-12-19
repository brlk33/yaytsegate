"""Browser wizard checks. No package installation, registry changes or live scans."""
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from PySide6.QtWidgets import QApplication

import browser_plan as plan
import browser_roles as roles
import browser_setup
import browser_ui


class Plans(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        state = patch("privacy_guard.STATE", self.root / "settings.json")
        state.start()
        self.addCleanup(state.stop)

    def file(self, relative):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        return str(path)

    def dialog(self, paths=()):
        with patch("browser_plan.run_task"), patch("browser_roles.drives", return_value=[("Z:/", 15)]):
            window = plan.BrowserDialog(None, ["daily", "private", "stealth"], [])
            window.ready(paths, None)
            self.addCleanup(window.close)
            return window

    def test_no_selection_by_default_and_explicit_destination(self):
        window = self.dialog()
        self.assertTrue(all(row.action() is None for row in window.rows.values()))
        window.suggest()
        daily = window.rows["daily"]
        with self.assertRaises(ValueError):
            daily.action()
        daily.location.setCurrentIndex(1)
        daily.configure.setChecked(False)
        self.assertEqual(daily.action(), plan.Action("Firefox", folder=str(Path("Z:/Browsers/Firefox")), configure=False))
        self.assertEqual(window.rows["private"].action(), plan.Action("Brave"))
        self.assertFalse(window.rows["private"].location.isEnabled())
        self.assertIsNone(window.rows["stealth"].action())
        with patch("browser_plan.show_dialog", return_value="cancel"):
            window.review()
        self.assertFalse(window.plan)

    def test_non_recommended_and_portable_copies(self):
        files = [self.file(name) for name in ("deep/other/Zen.exe", "Tor Browser/Browser/firefox.exe",
                                              "one/firefox.exe", "two/firefox.exe")]
        hits = browser_setup.scan([self.root], Event())
        self.assertIn(("Tor Browser", files[1]), hits)
        window = self.dialog(hits)
        row = window.rows["daily"]
        row.select("Zen")
        self.assertEqual(row.action().exe, files[0])
        with patch.object(roles, "install") as install, patch.object(roles, "assign") as assign:
            browser_ui.place_all({"daily": row.action()})
            install.assert_not_called()
            assign.assert_called_once_with("daily", "Zen", files[0])
        self.assertEqual(browser_setup.saved_paths()["Zen"], Path(files[0]))
        self.assertEqual(sum((row.browser.itemData(i) or ("",))[0] == "Firefox"
                             for i in range(row.browser.count())), 2)

    def test_only_install_and_show_real_path(self):
        path = str(self.root / "new/firefox.exe")
        item = plan.Action("Firefox", folder=str(self.root / "new"), configure=False)
        with patch.object(roles, "install", side_effect=lambda *_: self.file("new/firefox.exe")) as install, \
                patch.object(roles, "installed", return_value=[]), \
                patch.object(roles, "assign") as assign:
            self.assertIn(str(Path(path).resolve()), browser_ui.place_all({"daily": item}))
            install.assert_called_once_with(roles.offer("Firefox"), item.folder)
            assign.assert_not_called()

    def test_changed_path_never_triggers_implicit_install_or_assignment(self):
        with patch.object(roles, "install") as install, patch.object(roles, "assign") as assign:
            with self.assertRaises(OSError):
                browser_ui.place_all({"daily": plan.Action("Firefox", str(self.root / "gone.exe"))})
            install.assert_not_called()
            with patch.object(roles, "installed", return_value=[("Firefox", self.file("unexpected/firefox.exe"))]):
                with self.assertRaisesRegex(OSError, "unexpected"):
                    browser_ui.place_all({"daily": plan.Action("Firefox", folder=str(self.root / "new"))})
            assign.assert_not_called()

    def test_icons_available_offline(self):
        for offer in roles.OFFERS:
            self.assertFalse(plan.logo(offer.name).pixmap(32, 32).isNull(), offer.name)
