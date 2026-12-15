"""Настройки (docs/design/v2/HANDOFF.md, sections 4 and 8): nine groups on the left with a moving plate, the
group's rows on the right, a search over every row on top. A row may open a page of its own with «Назад».

The window fills each group (settings_app.Window.settings_page); this module only lays them out and finds rows.
"""
from PySide6.QtCore import QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QPainter
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QPushButton, QScrollArea, QStackedWidget, QVBoxLayout,
                               QWidget)

from i18n import tr
from interface import C, FadeStack, SearchField, px
from ui import icons, motion
from ui.shell import Plate

GROUPS = (
    ("conn", ("Подключение", "Connection"), "globe", "#2F7FE0"),
    ("protect", ("Защита", "Protection"), "shield16", "#566270"),
    ("check", ("Проверка утечек", "Leak check"), "magnifier", "#1F7F47"),
    ("browsers", ("Браузеры", "Browsers"), "tab", "#D9772B"),
    ("mydata", ("Мои данные", "My data"), "dot", "#E0A325"),
    ("windows", ("Приватность", "Privacy"), "win", "#3E7CB1"),
    ("history", ("История", "History"), "clock", "#8A6FC4"),
    ("app", ("Программа", "App"), "app", "#7A7F88"),
    ("help", ("Помощь", "Help"), "question", "#C8372D"),
)


def tile_pixmap(symbol, color, size, radius):
    from PySide6.QtGui import QPixmap
    image = QPixmap(size * 2, size * 2)
    image.fill(Qt.GlobalColor.transparent)
    p = QPainter(image)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(color))
    p.drawRoundedRect(QRectF(0, 0, size * 2, size * 2), radius * 2, radius * 2)
    inset = size * .45
    icons.paint(p, symbol, QRectF(inset, inset, size * 2 - 2 * inset, size * 2 - 2 * inset), "#FFFFFF", 1.8)
    p.end()
    image.setDevicePixelRatio(2)
    return image


class GroupButton(QPushButton):
    def __init__(self, key, title, symbol, color):
        super().__init__()
        self.key, self.title, self.symbol, self.color = key, title, symbol, color
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedHeight(px(36))
        self.setAccessibleName(title)
        self.setStyleSheet("QPushButton { border: none; background: transparent; }")
        self.hover = motion.Hover(self)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect())
        if self.hover.amount and not self.isChecked():
            back = QColor(0, 0, 0, round(11 * self.hover.amount)) if C["name"] == "light" else \
                QColor(255, 255, 255, round(15 * self.hover.amount))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(back)
            p.drawRoundedRect(r, px(8), px(8))
        side = px(20)
        p.drawPixmap(int(px(8)), int((self.height() - side) / 2), tile_pixmap(self.symbol, self.color, side, px(5)))
        f = QFont(self.font())
        f.setPixelSize(px(14))
        if self.isChecked():
            f.setWeight(QFont.Weight(600))
        p.setFont(f)
        p.setPen(QColor(C["text"]))
        p.drawText(QRectF(px(38), 0, self.width() - px(40), self.height()), Qt.AlignmentFlag.AlignVCenter, self.title)


class SettingsNav(QWidget):
    chosen = Signal(str)

    def __init__(self):
        super().__init__()
        self.setFixedWidth(px(190))
        column = QVBoxLayout(self)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(px(2))
        self.plate = Plate(self)
        self.plate.hide()
        self.buttons = {}
        for key, words, symbol, color in GROUPS:
            button = GroupButton(key, tr(*words), symbol, color)
            button.clicked.connect(lambda _c=False, key=key: self.chosen.emit(key))
            self.buttons[key] = button
            column.addWidget(button)
        column.addStretch()
        self.current = None
        self.opacity = 1.0

    def set_current(self, key, animate=True):
        for name, button in self.buttons.items():
            button.setChecked(name == key)
        first = self.current is None or not self.plate.isVisible()
        self.current = key
        target = self.buttons[key].geometry()
        if target.height() <= 1:
            return            # placed by resizeEvent / showEvent after the first layout
        self.plate.show()
        self.plate.lower()
        if first or not animate:
            self.plate.setGeometry(target)
        else:
            motion.slide(self.plate, target, 340)

    def set_searching(self, on):
        """While searching, the selection plate fades out."""
        if on:
            for button in self.buttons.values():
                button.setChecked(False)
            self.plate.hide()
        elif self.current:
            self.set_current(self.current, False)

    def place_plate(self):
        import shiboken6
        if self.current and not shiboken6.isValid(self.buttons[self.current]):
            return
        if self.current and self.buttons[self.current].isChecked() and \
                self.buttons[self.current].geometry().height() > 1:
            self.plate.setGeometry(self.buttons[self.current].geometry())
            self.plate.show()
            self.plate.lower()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        QTimer.singleShot(0, self, self.place_plate)

    def showEvent(self, event):
        super().showEvent(event)
        QTimer.singleShot(0, self, self.place_plate)


def scroller(widget):
    area = QScrollArea(widgetResizable=True)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    area.setFrameShape(QFrame.Shape.NoFrame)
    area.setWidget(widget)
    return area


class GroupPage(QStackedWidget):
    """A group: its main page (title with the tile, rows) and pages opened from a row (with «Назад»)."""

    def __init__(self, key, title, symbol, color, scroll=True):
        super().__init__()
        self.key, self.title = key, title
        self.subpages = {}
        main = QWidget(objectName="list")
        column = QVBoxLayout(main)
        column.setContentsMargins(0, 0, px(6), px(24))
        column.setSpacing(px(6))
        head = QHBoxLayout()
        head.setSpacing(px(10))
        mark = QLabel()
        mark.setPixmap(tile_pixmap(symbol, color, px(28), px(7)))
        head.addWidget(mark)
        head.addWidget(QLabel(title, objectName="groupTitle"))
        head.addStretch()
        column.addLayout(head)
        column.addSpacing(px(4))
        self.box = column
        self.addWidget(scroller(main) if scroll else main)

    def subpage(self, name, title, scroll=True):
        """A page of its own inside the group; returns its layout."""
        page = QWidget(objectName="list")
        column = QVBoxLayout(page)
        column.setContentsMargins(0, 0, px(6), px(18) if scroll else 0)
        column.setSpacing(px(6))
        top = QHBoxLayout()
        back = QPushButton("‹ " + self.title, objectName="back")
        back.setCursor(Qt.CursorShape.PointingHandCursor)
        back.clicked.connect(self.back)
        top.addWidget(back)
        top.addStretch()
        column.addLayout(top)
        column.addWidget(QLabel(title, objectName="groupTitle"))
        column.addSpacing(px(4))
        holder = scroller(page) if scroll else page
        self.subpages[name] = holder
        self.addWidget(holder)
        return column

    def open(self, name=None):
        target = self.subpages.get(name, self.widget(0)) if name else self.widget(0)
        if target is not self.currentWidget():
            self.setCurrentWidget(target)
            motion.fade_in(target, duration=260)

    def back(self):
        self.open(None)


class SettingsArea(QWidget):
    """Header with the search, the groups on the left and the current group on the right."""
    opened = Signal(str)          # "group" or "group/subpage"

    def __init__(self):
        super().__init__()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        head = QHBoxLayout()
        head.setSpacing(px(12))
        words = QVBoxLayout()
        words.setSpacing(px(2))
        words.addWidget(QLabel(tr("Настройки", "Settings"), objectName="pageTitle"))
        words.addWidget(QLabel(tr("Всё ручное управление — здесь.", "All manual control is here."),
                               objectName="pageSub"))
        head.addLayout(words, 1)
        self.search = SearchField(tr("Найти настройку", "Find a setting"))
        self.search.setMaximumWidth(px(300))
        self.search.setMinimumWidth(px(200))
        self.search.textChanged.connect(self.find)
        head.addWidget(self.search, 0, Qt.AlignmentFlag.AlignBottom)
        outer.addLayout(head)
        outer.addSpacing(px(18))
        body = QHBoxLayout()
        body.setSpacing(px(22))
        self.nav = SettingsNav()
        self.nav.chosen.connect(lambda key: (self.search.clear(), self.show_group(key)))
        body.addWidget(self.nav, 0)
        self.stack = FadeStack()
        self.groups = {}
        for key, words_, symbol, color in GROUPS:
            page = GroupPage(key, tr(*words_), symbol, color, scroll=key != "history")
            self.groups[key] = page
            self.stack.addWidget(page)
        results = QWidget(objectName="list")
        self.results = QVBoxLayout(results)
        self.results.setContentsMargins(0, 0, px(6), px(18))
        self.results.setSpacing(px(6))
        self.results_page = scroller(results)
        self.stack.addWidget(self.results_page)
        body.addWidget(self.stack, 1)
        outer.addLayout(body, 1)
        self.current = "conn"
        self.nav.set_current("conn", False)

    def group(self, key):
        return self.groups[key]

    def show_group(self, key, sub=None):
        self.current = key
        self.nav.set_current(key)
        page = self.groups[key]
        self.stack.show_page(self.stack.indexOf(page))
        page.open(sub)
        self.opened.emit(key + (f"/{sub}" if sub else ""))

    # -- search

    def rows(self):
        """[(group key, path, title, note, row widget)] for every settings row of every group."""
        found = []
        for key, words, _symbol, _color in GROUPS:
            page = self.groups[key]
            container = page.widget(0)
            for row in container.findChildren(QFrame, "setRow"):
                titles = row.findChildren(QLabel, "setLabel")
                if not titles:
                    continue
                note = getattr(row, "note", None)
                note_text = note.text() if isinstance(note, QLabel) else ""
                section = getattr(row, "section_title", "") or _section_of(row)
                path = tr(*words) + (f" → {section}" if section else "")
                found.append((key, path, titles[0].text(), note_text, row))
        return found

    def find(self, text):
        query = text.strip().casefold()
        self.nav.set_searching(bool(query))
        if not query:
            self.show_group(self.current)
            return
        while self.results.count():
            item = self.results.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        hits = [hit for hit in self.rows() if query in (hit[1] + " " + hit[2] + " " + hit[3]).casefold()]
        self.results.addWidget(QLabel(tr(f"Найдено: {len(hits)}", f"Found: {len(hits)}"), objectName="groupTitle"))
        if not hits:
            self.results.addWidget(QLabel(tr("Такой настройки нет. Попробуй другое слово.",
                                             "No such setting. Try another word."), objectName="desc"))
        else:
            from ui.home import LinkRow
            from widgets import regroup
            for key, path, title, note, row in hits[:60]:
                link = LinkRow(title, note, "")
                link.set_text(note=(note + "\n" if note else "") + path)
                link.clicked.connect(lambda key=key, row=row: self.jump(key, row))
                self.results.addWidget(link)
            regroup(self.results)
        self.results.addStretch()
        self.stack.show_page(self.stack.indexOf(self.results_page))

    def jump(self, key, row):
        self.search.blockSignals(True)
        self.search.clear()
        self.search.blockSignals(False)
        self.nav.set_searching(False)
        self.show_group(key)
        page = self.groups[key]
        area = page.widget(0)
        if isinstance(area, QScrollArea):
            QTimer.singleShot(280, row, lambda: area.ensureWidgetVisible(row, px(40), px(140)))
        title = row.findChildren(QLabel, "setLabel")
        if title:
            label = title[0]
            label.setStyleSheet(f"color: {C['blue']};")
            QTimer.singleShot(1800, label, lambda: label.setStyleSheet(""))


def _section_of(row):
    """The caption above the group of rows that holds `row` (the «Группа → Подгруппа» path of a search hit)."""
    widget = row
    while widget is not None:
        parent = widget.parentWidget()
        if parent is None:
            return ""
        layout = parent.layout()
        if layout is not None:
            index = layout.indexOf(widget)
            for i in range(index - 1, -1, -1):
                item = layout.itemAt(i).widget()
                if isinstance(item, QLabel) and item.objectName() == "section":
                    return item.text()
                if item is not None and item.objectName() in ("groupTitle",):
                    return ""
        widget = parent
        if isinstance(widget, GroupPage):
            return ""
    return ""
