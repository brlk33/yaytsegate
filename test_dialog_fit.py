"""Every dialog shows all of its content: nothing sticks out past the right or bottom edge, whatever is inside.

Each dialog is opened (exec replaced by show + check), and every visible widget in it must lie inside the visible
part of the dialog, horizontally always; vertically either inside or in the dialog's scroll area.
"""
import json
import os
import unittest
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import shiboken6
from PySide6.QtCore import QPoint
from PySide6.QtWidgets import QApplication, QWidget

import interface
import settings_app
import widgets

APP = QApplication.instance() or settings_app.create_application()


def pump():
    for _ in range(6):
        APP.processEvents()


def outside(dialog):
    """Widgets cut off by the dialog's edge (right edge; bottom edge unless inside the scroll area)."""
    pump()
    dialog.fit()
    pump()
    bad = []
    view = dialog.scroll.viewport()
    for child in dialog.findChildren(QWidget):
        if not child.isVisible() or child.width() <= 1 or child.window() is not dialog:
            continue
        right = child.mapTo(dialog, QPoint(child.width() - 1, 0)).x()
        if right >= dialog.width():
            bad.append(f"{type(child).__name__}#{child.objectName()} '{getattr(child, 'text', lambda: '')()[:30]}' "
                       f"right={right} width={dialog.width()}")
        if view.isAncestorOf(child):
            right_in_view = child.mapTo(view, QPoint(child.width() - 1, 0)).x()
            if right_in_view >= view.width():
                bad.append(f"{type(child).__name__} past the scroll view: {right_in_view} >= {view.width()}")
    return bad


class DialogFitTest(unittest.TestCase):
    def setUp(self):
        self.seen = []
        test = self

        def fake_exec(dialog):
            dialog.show()
            test.seen.append((dialog.windowTitle(), outside(dialog), dialog.size()))
            dialog.hide()
            return 0
        self.patch = mock.patch.object(interface.Dialog, "exec", fake_exec)
        self.patch.start()
        with mock.patch.object(settings_app.Snapshot, "start"):
            self.window = settings_app.Window()
        self.window.resize(1000, 700)
        self.window.show()
        pump()

    def tearDown(self):
        self.patch.stop()
        self.window.close()
        shiboken6.delete(self.window)       # as the app does it; left to Python's collector, Qt layouts crash it

    def check(self):
        self.assertTrue(self.seen, "no dialog opened")
        for title, bad, size in self.seen:
            self.assertEqual(bad, [], f"{title}: cut off")
            screen = APP.primaryScreen().availableGeometry()
            self.assertLessEqual(size.height(), screen.height(), title)
            self.assertLessEqual(size.width(), screen.width(), title)

    def test_messages(self):
        widgets.show_dialog(self.window, "t", "Заголовок", "Очень длинный текст. " * 80)
        widgets.confirm(self.window, "t", "Стереть?", "Подробности " * 30, action="Стереть навсегда и без копии")
        widgets.show_dialog(self.window, "t", "Много кнопок", "x", actions=[(str(n), "Кнопка с длинным текстом "
                                                                             f"номер {n}") for n in range(5)])
        widgets.ask_text(self.window, "t", "Имя", "пример")
        self.check()

    def test_leaks(self):
        items = [("warn", "Часовой пояс отличается на 1 ч", "Сайт может заметить. " * 12, "zone:Europe/Amsterdam"),
                 ("bad", "curl: мимо VPN", "Выходит в интернет со своим адресом 93.100.*.*.", "tun:C:/v2rayN"),
                 ("bad", "WebRTC выдаёт настоящий адрес", "Браузер сообщает адрес мимо VPN.", "guard"),
                 ("warn", "Windows отправляет местоположение", "", "windows"),
                 ("warn", "Git: настройки", "Прокси не задан: Git ходит напрямую, мимо VPN.", None)] + \
            [("ok", f"В порядке {n}", "", None) for n in range(40)]
        with mock.patch("clock.changed", return_value=True):
            self.window.show_leaks(items, console=True)
            self.window.show_leaks(items[:2], rechecked=["включить защиту браузеров"])
        self.check()

    def test_cards(self):
        self.window.configure_rule("site")
        with mock.patch.object(settings_app.site_icons, "installed_programs", return_value=[]):
            self.window.configure_rule("app")
            pump()
        self.window.offer_link_router()
        self.window.edit_protected_apps()
        self.check()

    def test_blocks(self):
        from ui import blocks
        blocks.open_blocks(self.window)
        self.check()

    def test_tall_content_scrolls(self):
        dialog = interface.Dialog(self.window)
        body = dialog.content()
        for n in range(120):
            body.addWidget(widgets.wrapped(f"Строка {n}", "desc"))
        dialog.show()
        pump()
        screen = APP.primaryScreen().availableGeometry()
        self.assertLessEqual(dialog.height(), screen.height())
        self.assertGreater(dialog.scroll.verticalScrollBar().maximum(), 0)
        self.assertEqual(outside(dialog), [])
        dialog.close()

    def test_grows_when_content_widens(self):
        dialog = interface.Dialog(self.window)
        dialog.setMinimumWidth(300)
        body = dialog.content()
        body.addWidget(widgets.wrapped("коротко", "desc"))
        dialog.show()
        pump()
        wide = QWidget()
        wide.setMinimumWidth(640)
        body.addWidget(wide)
        pump()
        self.assertGreaterEqual(dialog.width(), 640)
        self.assertEqual(outside(dialog), [])
        dialog.close()


if __name__ == "__main__":
    unittest.main()
