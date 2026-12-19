"""The Privacy page builds, fills and renders offscreen (window.grab()); nothing real is scanned or changed."""
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

from PySide6.QtWidgets import QApplication, QWidget

import app_cleanup
import privacy_audit


def app():
    return QApplication.instance() or QApplication([])


class PageTests(unittest.TestCase):
    def test_sizes_refresh_in_place_after_cleanup(self):
        from ui.catalog import Catalog
        catalog = Catalog()
        item = app_cleanup.Item("Demo", Path(self.temp.name), "cache", 512)
        group = app_cleanup.Group("Demo", items=[item], size=512, system=True)
        with mock.patch.object(catalog, "load_icons") as icons:
            catalog.show_groups([group])
            first = catalog.rows[0]
            text = first.detail.text()
            report = app_cleanup.Report(reclaimed={id(item): 500})
            catalog.update_sizes([group], app_cleanup.update_totals([group], report))
            self.assertIs(first, catalog.rows[0])
            self.assertNotEqual(first.detail.text(), text)
            icons.assert_called_once()
        catalog.close()

    def setUp(self):
        app()
        from settings_app import apply_theme
        apply_theme(QApplication.instance())
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        for name in ("CHANGES", "BASELINE", "SETTINGS", "LAST", "LEAKS", "WATCH", "LOCK"):
            patch = mock.patch.object(privacy_audit, name, root / f"{name}.json")
            patch.start()
            self.addCleanup(patch.stop)
        for name, value in (("BACKUPS", root / "backups"), ("OPERATION", root / "operation.json")):
            patch = mock.patch.object(app_cleanup, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        data = root / "Editor"
        (data / "Cache").mkdir(parents=True)
        (data / "Cache" / "a.bin").write_bytes(b"x" * 2048)
        now = time.time()
        self.group = app_cleanup.Group("Editor", [data], [
            app_cleanup.Item("Editor", data / "Cache", "cache", 2048, (), 0, now, now, False, app_cleanup.CONFIRMED),
            app_cleanup.Item("Editor", data / "Cookies", "login", 10, (), 0, now, now, True, app_cleanup.PRESUMED)],
            size=2058)

    def test_opening_windows_and_clicking_check_share_one_job(self):
        import privacy_center
        window = QWidget()
        page = privacy_center.PrivacyCenter(window)
        self.addCleanup(page.close)
        callbacks = []
        with mock.patch.object(privacy_center, "run_task", side_effect=lambda _, work, done: callbacks.append(done)), \
                mock.patch.object(privacy_center, "alert") as popup, mock.patch.object(page, "isVisible", return_value=True):
            page.first_look()
            self.assertTrue(page.working)
            self.assertFalse(page.audit_button.isEnabled())
            page.run_audit()
            page.audit_button.click()
            popup.assert_not_called()
            self.assertEqual(len(callbacks), 1)
            callbacks.pop()(None, app_cleanup.Cancelled())
            self.assertFalse(page.working)
            self.assertTrue(page.audit_button.isEnabled())
            page.audit_button.click()
            self.assertEqual(len(callbacks), 1)
            callbacks.pop()(None, OSError("failure"))
            self.assertTrue(page.audit_button.isEnabled())
            popup.assert_called_once()

    def test_page_renders_with_findings_tree_and_changes(self):
        import privacy_center
        window = QWidget()
        window.resize(1100, 800)
        page = privacy_center.PrivacyCenter(window)
        page.setParent(window)
        page.resize(1100, 800)
        page.findings = [privacy_audit.Finding("t", "telemetry", "medium", "Ads", "details", "impact", "advice",
                                               entries=[privacy_audit.Entry("App", "detail", True, lambda on: None)])]
        page.summary = {"at": time.time(), "states": {"telemetry": privacy_audit.ATTENTION}}
        page.show_findings()
        page.groups, page.matcher = [self.group], None
        page.fill_tree()
        self.assertEqual(page.tree.topLevelItemCount(), 0)      # the detailed tree waits until needed
        page.ensure_tree()
        self.assertEqual(page.tree.topLevelItemCount(), 1)
        top = page.tree.topLevelItem(0)
        page.tree.setCurrentItem(top.child(0))
        page.show_details()
        self.assertIn("Cache", page.profile_path.text())
        ticked = page.ticked()
        self.assertEqual([item.kind for item in ticked], ["cache"])      # sign-in data is never ticked
        page.family_filter.setCurrentIndex(page.family_filter.findData("auth"))
        page.apply_filter("")
        self.assertEqual(sum(not top.child(row).isHidden() for row in range(top.childCount())), 1)
        for index in range(4):
            page.show_tab(index)
            window.show()
            image = window.grab()
            self.assertFalse(image.isNull())
            self.assertGreater(image.width(), 500)
        page.stop()
        window.close()

    def test_passport_erases_a_fact_and_forbids_writing_it_again(self):
        import app_passport
        import interface
        import privacy_center
        import write_lock
        root = Path(self.temp.name) / "Chat"
        (root / "logs").mkdir(parents=True)
        (root / "logs" / "app.log").write_text("user mike")
        self.addCleanup(lambda: [privacy_audit.undo(change) for change in write_lock.active().values()])
        group = app_cleanup.Group("Chat", [root], [], size=9)
        fact = app_passport.Fact("user", ("Имя пользователя", "User name"), ["mike"], "mi••", app_passport.FOUND,
                                 [str(root / "logs" / "app.log")])

        def now(_parent, work, done, *args, **kwargs):
            try:
                result = work()
            except Exception as error:        # the page shows errors; the test must see them too
                done(None, error)
                raise
            done(result, None)
        window = QWidget()
        page = privacy_center.PrivacyCenter(window)
        page.window = window
        opened = []

        def press(dialog):
            from PySide6.QtWidgets import QPushButton
            opened.append(dialog)
            dialog.show()
            buttons = {button.text(): button for button in dialog.findChildren(QPushButton)}
            buttons["Стереть"].click()
            dialog.show()
            buttons = {button.text(): button for button in dialog.findChildren(QPushButton) if button.isVisible()}
            self.assertIn("Разрешить", buttons)        # erased and closed for writing
            self.assertFalse((root / "logs" / "app.log").exists())
            self.assertTrue(write_lock.is_locked(root / "logs"))
            with self.assertRaises(PermissionError):
                (root / "logs" / "again.log").write_text("mike")
            buttons["Разрешить"].click()
            self.assertFalse(write_lock.is_locked(root / "logs"))
            (root / "logs" / "again.log").write_text("ok")
            return 0
        with mock.patch.object(privacy_center, "run_task", now),                 mock.patch.object(app_passport, "scan", lambda folders, *a, **k: ([fact], True)),                 mock.patch.object(privacy_center, "confirm", return_value=True),                 mock.patch.object(interface.Dialog, "exec", press):
            page.open_passport_card(group)
        self.assertEqual(len(opened), 1)
        window.close()

    def test_levels_fold_and_failed_checks_are_never_fine(self):
        import privacy_center
        from widgets import Disclosure
        page = privacy_center.PrivacyCenter(QWidget())
        page.findings = [privacy_audit.Finding("h", "background", "high", "Startup", "d", "impact", "advice"),
                         privacy_audit.Finding("l", "permissions", "low", "Mic", "d"),
                         privacy_audit.Finding("error.self", "self", "medium", "Failed", "boom")]
        page.summary = {"at": time.time(), "states": {"background": privacy_audit.PROBLEM,
                                                      "self": privacy_audit.ERROR}}
        page.show_findings()
        groups = {item.title.text(): item for item in page.findChildren(Disclosure)}
        self.assertFalse(groups["К сведению" if "К сведению" in groups else "For your information"].opened)
        failed = [name for name in groups if name in ("Проверено не полностью", "Not fully checked")]
        self.assertEqual(len(failed), 1)                       # an error is its own group, not "fine"
        self.assertEqual(page.counts()["medium"], 0)           # and is not counted as a found problem
        self.assertFalse(page.search_holder.isVisibleTo(page))  # few findings: no search box
        page.summary["at"] = time.time() - privacy_audit.STALE_AFTER - 60
        page.show_findings()
        from PySide6.QtWidgets import QLabel
        heads = [widget.text() for widget in page.findChildren(QLabel) if widget.objectName() == "heroTitle"]
        self.assertTrue(any("устарел" in text or "out of date" in text for text in heads))
        page.stop()

    def test_background_row_tells_whether_the_service_really_checks(self):
        import privacy_center
        page = privacy_center.PrivacyCenter(QWidget())
        privacy_audit.save_settings(interval_hours=24)
        self.assertIn("окно", page.background_note() + "window")  # not confirmed: only while the window is open
        privacy_audit.note_watch(seen=time.time(), ran=time.time(), result="ok", error="")
        self.assertTrue(privacy_audit.background_active())
        self.assertNotIn("пока не подтвердила", page.background_note())
        privacy_audit.note_watch(result="error", error="OSError: x")
        self.assertEqual(page.background_tone(), "warn")
        page.stop()


if __name__ == "__main__":
    unittest.main()
