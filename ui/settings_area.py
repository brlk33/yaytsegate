"""Settings sections and the search over them. The sidebar lists the sections; a row may open a page of its own
with «Назад». The window fills each section (settings_app.Window); this module lays them out and finds rows.
"""
from PySide6.QtCore import QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QPainter
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QPushButton, QScrollArea, QStackedWidget, QVBoxLayout,
                               QWidget)

from i18n import tr
from interface import C, FadeStack, SearchField, px
from ui import icons, motion
from ui.tokens import NAV_TILES

GROUPS = tuple((key, words, symbol, NAV_TILES[key]) for key, words, symbol in (
    ("conn", ("Подключение", "Connection"), "globe"),
    ("protect", ("Защита", "Protection"), "shield16"),
    ("check", ("Проверка утечек", "Leak check"), "magnifier"),
    ("browsers", ("Браузеры", "Browsers"), "tab"),
    ("mydata", ("Мои данные", "My data"), "lock"),
    ("windows", ("Windows", "Windows"), "win"),
    ("history", ("История", "History"), "clock"),
    ("app", ("Основные", "General"), "sliders"),
    ("help", ("Помощь", "Help"), "question"),
))


def scroller(widget):
    area = QScrollArea(widgetResizable=True)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    area.setFrameShape(QFrame.Shape.NoFrame)
    area.setWidget(widget)
    return area


class GroupPage(FadeStack):
    """A group: its main page (title with the tile, rows) and pages opened from a row (with «Назад»)."""

    def __init__(self, key, title, symbol, color, scroll=True):
        super().__init__()
        self.key, self.title = key, title
        self.subpages = {}
        main = QWidget(objectName="list")
        column = QVBoxLayout(main)
        column.setContentsMargins(0, 0, 0, px(24))
        column.setSpacing(px(6))
        column.addWidget(QLabel(title, objectName="pageTitle"))
        column.addSpacing(px(4))
        self.box = column
        self.addWidget(scroller(main) if scroll else main)

    def subpage(self, name, title, scroll=True):
        """A page of its own inside the group; returns its layout."""
        page = QWidget(objectName="list")
        column = QVBoxLayout(page)
        column.setContentsMargins(0, 0, 0, px(18) if scroll else 0)
        column.setSpacing(px(6))
        top = QHBoxLayout()
        back = QPushButton("‹ " + self.title, objectName="back")
        back.setCursor(Qt.CursorShape.PointingHandCursor)
        back.clicked.connect(self.back)
        top.addWidget(back)
        top.addStretch()
        column.addLayout(top)
        column.addWidget(QLabel(title, objectName="pageTitle"))
        column.addSpacing(px(4))
        holder = scroller(page) if scroll else page
        self.subpages[name] = holder
        self.addWidget(holder)
        return column

    def open(self, name=None):
        target = self.subpages.get(name, self.widget(0)) if name else self.widget(0)
        if target is not self.currentWidget():
            self.show_page(self.indexOf(target))

    def back(self):
        self.open(None)


class SettingsArea(QWidget):
    """The settings sections, one at a time; the sidebar (ui.shell.Sidebar) chooses. Also shows search results."""
    opened = Signal(str)          # "group" or "group/subpage"
    jumped = Signal(object)          # a search result was chosen: the window opens its section

    def __init__(self):
        super().__init__()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self.stack = FadeStack()
        self.groups = {}
        for key, words_, symbol, color in GROUPS:
            page = GroupPage(key, tr(*words_), symbol, color, scroll=key != "history")
            self.groups[key] = page
            self.stack.addWidget(page)
        results = QWidget(objectName="list")
        self.results = QVBoxLayout(results)
        self.results.setContentsMargins(0, 0, 0, px(18))
        self.results.setSpacing(px(6))
        self.results_page = scroller(results)
        self.stack.addWidget(self.results_page)
        outer.addWidget(self.stack)
        self.current = GROUPS[0][0]

    def group(self, key):
        return self.groups[key]

    def show_group(self, key, sub=None):
        self.current = key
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

    def find(self, text, places=()):
        """places: [(place, title)] of the sidebar: a section is found by its name too."""
        query = text.strip().casefold()
        if not query:
            return
        while self.results.count():
            item = self.results.takeAt(0)
            if item.widget():
                item.widget().hide()
                item.widget().deleteLater()
        rows = self.rows()
        hits = [hit for hit in rows if matches(query, " ".join(hit[1:4]))]
        # named so first, then by the section's name, then only mentioned in the note
        hits.sort(key=lambda hit: 0 if matches(query, hit[2]) else 1 if matches(query, hit[1] + " " + hit[2]) else 2)
        named = [(place, title) for place, title in places if matches(query, title)]
        count = len(hits) + len(named)
        self.results.addWidget(QLabel(tr(f"Найдено: {count}", f"Found: {count}") if count else
                                      tr("Ничего не нашлось", "Nothing found"), objectName="pageTitle"))
        if not count:
            empty = QLabel(tr("Напиши одно слово: «тема», «cookies», «брандмауэр».",
                              "Type one word: “theme”, “cookies”, “firewall”."), objectName="pageSub")
            empty.setWordWrap(True)
            self.results.addWidget(empty)
        else:
            from ui.home import LinkRow
            from widgets import regroup
            for place, title in named:
                link = LinkRow(title, tr("Раздел", "Section"))
                link.clicked.connect(lambda place=place: self.jumped.emit(place))
                self.results.addWidget(link)
            for key, path, title, note, row in hits[:60]:
                link = LinkRow(title, path)
                link.clicked.connect(lambda key=key, row=row: self.jump(key, row))
                self.results.addWidget(link)
            regroup(self.results)
        self.results.addStretch()
        self.stack.show_page(self.stack.indexOf(self.results_page))

    def jump(self, key, row):
        self.jumped.emit(key)
        page = self.groups[key]
        area = page.widget(0)
        if isinstance(area, QScrollArea):
            QTimer.singleShot(280, row, lambda: area.ensureWidgetVisible(row, px(40), px(140)))
        title = row.findChildren(QLabel, "setLabel")
        if title:
            label = title[0]
            label.setStyleSheet(f"color: {C['blue']};")
            QTimer.singleShot(1800, label, lambda: label.setStyleSheet(""))


# What people type, in either language -> how it may be written in the window. A word of a group finds all of it.
SAME = (("location", "локаци", "геолокац", "геопозиц", "местополож", "gps", "координат", "geo"),
        ("spoof", "спуф", "подмен", "подмён", "fake", "фейк", "change the", "pretend"),
        ("kill", "килл", "килсв", "свич", "свитч", "switch", "аварийн", "kill switch"),
        ("firewall", "брандмауэр", "фаервол", "файрвол"),
        ("cookie", "куки", "кук"),
        ("theme", "тема", "тему", "тёмн", "темн", "dark"),
        ("language", "язык"),
        ("autostart", "автозапуск", "автозагруз", "вместе с windows", "with windows"),
        ("tracker", "трекер", "реклам", "tracking"),
        ("leak", "утечк", "webrtc"),
        ("tab", "вкладк"),
        ("update", "обновлен"),
        ("browser", "браузер", "brave", "chrome", "firefox"),
        ("server", "сервер"),
        ("history", "истори"),
        ("report", "отчёт", "отчет"))


def _stem(word):
    """Without the ending: «локацию», «локации» and «локация» are the same word."""
    return word[:-2] if len(word) > 6 else word[:-1] if len(word) > 4 else word


def matches(query, text):
    """Every word of the query is in the text: itself, in another form, or as a word of the same meaning."""
    text = text.casefold()
    query = query.strip().casefold()
    if query in text:
        return True
    words = [word for word in query.replace("-", " ").split() if len(word) > 2]
    for word in words:
        stem = _stem(word)
        forms = {stem}
        for group in SAME:
            if any(word.startswith(item) or (len(stem) > 2 and item.startswith(stem)) for item in group):
                forms.update(group)
        if not any(form in text for form in forms):
            return False
    return bool(words)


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
                if item is not None and item.objectName() == "pageTitle":
                    return ""
        widget = parent
        if isinstance(widget, GroupPage):
            return ""
    return ""
