"""The soft surfaces and the simpler structure (1.20.0)."""
from dataclasses import replace
import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QEvent
from PySide6.QtWidgets import QApplication, QWidget

import routing_rules
import settings_app
from interface import Dialog, fonts
from ui import motion, records, settings_area, soft

qt = settings_app.create_application() if QApplication.instance() is None else QApplication.instance()


def spin():
    for _ in range(6):
        qt.processEvents()
        qt.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)


def entry(name):
    return records.Entry(rule=routing_rules.Rule(id=name, name=name, kind="site", target=name, route="vpn"))


class Records(unittest.TestCase):
    def setUp(self):
        self.catalog = records.Catalog()
        self.catalog.resize(700, 900)
        self.catalog.show()
        self.catalog.show_entries([entry("a.example"), entry("b.example")])

    def test_a_record_opens_in_its_own_card(self):
        height = self.catalog.records["a.example"].height()
        self.catalog.open_card("a.example")
        spin()
        first = self.catalog.card
        self.assertTrue(first.isVisible())
        self.assertEqual(self.catalog.records["a.example"].height(), height)        # the list stays as it was
        changed = entry("a.example")
        changed.rule = replace(changed.rule, route="direct")
        self.catalog.show_entries([changed, entry("b.example")])
        self.assertIs(self.catalog.card, first)                  # a change keeps the same card
        self.assertEqual(first.entry.rule.route, "direct")
        self.catalog.open_card("b.example")
        spin()
        self.assertEqual(self.catalog.card.entry.rule.id, "b.example")
        self.catalog.card.veil.press()                           # a press beside it
        spin()
        self.assertIsNone(self.catalog.card)
        self.catalog.open_card("a.example")
        self.catalog.show_entries([entry("b.example")])          # the record is gone, so is the card
        self.assertIsNone(self.catalog.card)
        spin()

    def test_one_list_without_filters(self):
        self.assertFalse(hasattr(self.catalog, "filters"))
        self.assertEqual(self.catalog.list.count(), 2)
        self.catalog.search.setText("b.")
        self.assertEqual(self.catalog.list.count(), 1)


class Structure(unittest.TestCase):
    def test_every_section_says_what_it_is_for(self):
        groups = {key for key, *_rest in settings_area.GROUPS}
        self.assertEqual(groups, set(settings_area.ABOUT))
        places = [place for _caption, part in settings_app.sections() for place, *_rest in part]
        self.assertEqual(len(places), len(set(places)))
        self.assertTrue(groups <= set(places))
        for place in settings_app.MOVED.values():
            self.assertTrue(isinstance(place, int) or place.partition("/")[0] in groups, place)

    def test_rare_setting_is_seen_only_by_the_one_who_uses_it(self):
        from PySide6.QtWidgets import QVBoxLayout
        host = QWidget()
        box = QVBoxLayout(host)
        shown, hidden = QWidget(), QWidget()
        settings_app.Window.spare(None, box, shown, True)
        settings_app.Window.spare(None, box, hidden, False)
        self.assertEqual((box.count(), hidden.isHidden(), hidden.window() is host), (1, True, True))


class Surfaces(unittest.TestCase):
    def test_font_is_loaded(self):
        from ui import tokens       # the test platform names variable fonts in its own way, Windows does not
        self.assertEqual(tokens.FONT, "Segoe UI Variable Display")
        self.assertIn(fonts()["FONT_FAMILY"], (tokens.FONT, "Segoe UI"))

    def test_dialog_keeps_its_width_when_fitted_again(self):
        from PySide6.QtWidgets import QLabel
        dialog = Dialog()
        dialog.setMinimumWidth(420)
        label = QLabel("слово " * 60)
        label.setWordWrap(True)
        dialog.content().addWidget(label)
        dialog.show()
        spin()
        size = dialog.size()
        for _ in range(3):
            dialog.fit()
        self.assertEqual(dialog.size(), size)
        self.assertGreaterEqual(size.width() - 2 * dialog.room, 420)
        dialog.close()

    def test_island_waits_and_then_says(self):
        host = QWidget()
        host.resize(600, 400)
        host.show()
        island = soft.Island(host)
        island.wait("Проверяю…")
        self.assertTrue(island.isVisible())
        self.assertFalse(island.timer.isActive())
        island.say("Готово")
        self.assertTrue(island.timer.isActive())
        self.assertFalse(island.turn.isActive())
        island.leave()
        self.assertFalse(island.isVisible())

    def test_scroll_fade_goes_away_when_everything_fits(self):
        from PySide6.QtWidgets import QScrollArea
        area = QScrollArea()
        mark = motion._Indicator(area)
        bar = area.verticalScrollBar()
        bar.setRange(0, 50)
        self.assertEqual(mark.goal, 1.0)
        bar.setRange(0, 0)
        self.assertEqual(mark.goal, 0.0)


if __name__ == "__main__":
    unittest.main()
