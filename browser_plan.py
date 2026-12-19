"""Review browser discovery and build an explicit, per-role installation plan."""
from dataclasses import dataclass
from pathlib import Path
from threading import Event

from PySide6.QtCore import QSize
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QComboBox, QHBoxLayout, QPushButton, QWidget, QVBoxLayout

import browser_roles as roles
import browser_setup
import privacy_guard
from i18n import tr
from interface import C, Dialog, Switch, px
from widgets import alert, label, run_task, set_row, show_dialog, wrapped


def logo(name):
    file = {"Tor Browser": "tor.png", "Mullvad Browser": "mullvad.png",
            "LibreWolf": "librewolf.svg"}.get(name, name.lower() + ".png")
    return QIcon(str(Path(__file__).parent / "assets" / "browsers" / file)) if roles.offer(name) or name == "Edge" else QIcon()


def browser_icon(name, path):
    bundled = logo(name)
    if path and bundled.isNull():
        from PySide6.QtCore import QFileInfo
        from PySide6.QtWidgets import QFileIconProvider
        return QFileIconProvider().icon(QFileInfo(path))
    return bundled


@dataclass(frozen=True)
class Action:
    name: str
    exe: str = ""
    folder: str = ""
    configure: bool = True

    def summary(self, key):
        if not self.name:
            return tr("Снять назначение", "Clear assignment")
        source = self.exe or tr("Установить → ", "Install → ") + (self.folder or default_location())
        detail = effect(key, self.name) if self.configure else tr("Только установка", "Install only")
        return self.name + " · " + source + "\n" + detail


def default_location():
    import os
    return tr("Папка установщика, обычно ", "Installer default, usually ") + os.environ.get("SystemDrive", "C:")


def effect(key, name):
    if key == "daily":
        return tr("Открывать обычные ссылки Яйцегейта", "Open regular Yaytsegate links") + (
            " + uBlock Origin Lite" if name == "Chrome" else "")
    if key == "private":
        if not roles.policy_name(name):
            return tr("Открывать приватные ссылки без изменения настроек", "Open private links without changing settings")
        options = roles.DEFAULT_OPTIONS | (privacy_guard.settings()["private_options"] or {})
        enabled = [title for option, title, _ in roles.options() if options.get(option) and roles.supports(name, option)]
        return tr("Приватные ссылки. Для всех профилей браузера — ", "Private links. For all profiles — ") + (
            ", ".join(enabled) or tr("без дополнительных ограничений", "no additional restrictions"))
    return tr("Назначить для максимальной приватности", "Assign for maximum privacy")


def combo():
    box = QComboBox()
    box.setIconSize(QSize(px(22), px(22)))
    box.setMinimumHeight(px(36))
    box.setStyleSheet(f"QComboBox {{background: {C['input']}; border-radius: {px(8)}px; padding: 0 {px(8)}px;}}"
                      f"QComboBox:focus {{border: 1px solid {C['blue']};}}"
                      f"QComboBox QAbstractItemView {{background: {C['menu']}; color: {C['text']};}}")
    box.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
    return box


class Role(QWidget):
    def __init__(self, key, drives):
        super().__init__()
        self.key, self.drives = key, drives
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, px(4), 0, px(4))
        layout.setSpacing(px(6))
        layout.addWidget(label(roles.tier_text(key)[0], "section"))
        self.browser, self.location = combo(), combo()
        self.configure = Switch()
        self.configure.setChecked(True)
        self.toggle = set_row(tr("Настроить после установки", "Set up after installation"), "", self.configure)
        self.note = wrapped("", "desc")
        for widget in (self.browser, self.location, self.toggle, self.note):
            layout.addWidget(widget)
        self.browser.currentIndexChanged.connect(self.update_options)
        self.configure.toggled.connect(self.describe)
        self.location.currentIndexChanged.connect(self.describe)

    def populate(self, found, current):
        self.browser.blockSignals(True)
        self.browser.clear()
        self.browser.addItem(tr("Пропустить", "Skip"), None)
        if current:
            self.browser.addItem(tr("Снять назначение", "Clear assignment"), ("", ""))
        self.missing = set()
        for name, recommended, _ in roles.choices(self.key, list(dict(found))):
            paths = [path for title, path in found if title == name]
            if not paths:
                self.missing.add(name)
            for path in paths or [""]:
                title = name + (" · " + path if path else tr(" · установить", " · install"))
                if recommended:
                    title += tr(" · рекомендуем", " · recommended")
                self.browser.addItem(browser_icon(name, path), title, (name, path))
        self.browser.blockSignals(False)
        self.update_options()

    def select(self, name):
        for index in range(self.browser.count()):
            if (self.browser.itemData(index) or (None,))[0] == name:
                self.browser.setCurrentIndex(index)
                return

    def update_options(self):
        name, path = self.browser.currentData() or ("", "")
        offer = roles.offer(name)
        installing = bool(offer and not path)
        self.location.clear()
        self.location.setVisible(installing)
        self.toggle.setVisible(installing)
        self.configure.setChecked(True)
        if installing:
            if offer.any_folder:
                self.location.addItem(tr("Выберите диск", "Choose drive"), None)
                for drive, free in self.drives:
                    folder = roles.folder_for(name, drive)
                    self.location.addItem(folder + tr(f" · свободно {free} ГБ", f" · {free} GB free"), folder)
            self.location.addItem(default_location(), "")
            self.location.setEnabled(offer.any_folder)
        self.describe()

    def describe(self):
        name, path = self.browser.currentData() or ("", "")
        text = ""
        if name:
            text = path or self.location.currentData() or ""
            if not path and not roles.offer(name).any_folder:
                text = tr("Установщик сам выбирает папку. Другой диск недоступен.",
                          "The installer controls the folder. Another drive cannot be selected.")
            if self.configure.isChecked():
                text += "\n" + effect(self.key, name)
        self.note.setText(text.strip())
        self.note.setVisible(bool(text))

    def action(self):
        if self.browser.currentData() is None:
            return None
        name, path = self.browser.currentData()
        if name and not path and self.location.currentData() is None:
            raise ValueError(tr("Выберите диск для ", "Choose a drive for ") + name)
        return Action(name, path, self.location.currentData() or "", self.configure.isChecked())


class BrowserDialog(Dialog):
    def __init__(self, owner, keys, found):
        super().__init__(owner)
        self.resize(px(660), 0)
        self.setWindowTitle(tr("Браузеры", "Browsers"))
        self.plan = {}
        self.stop = Event()
        self.closed = False
        self.finished.connect(self.finish_search)
        body = self.content()
        body.setContentsMargins(px(28), 0, px(28), px(8))
        body.setSpacing(px(10))
        body.addWidget(label(tr("Браузеры на компьютере", "Browsers on this PC"), "sheetTitle"))
        self.status = wrapped("", "desc")
        body.addWidget(self.status)
        self.halt = QPushButton(tr("Завершить поиск сейчас", "Finish search now"))
        self.halt.clicked.connect(self.stop.set)
        body.addWidget(self.halt)
        self.listing = QVBoxLayout()
        body.addLayout(self.listing)
        body.addWidget(wrapped(tr("Выберите только нужные роли. Пропуск сохранит прежние назначения. "
                                  "Проверяйте пути к найденным файлам перед выбором.",
                                  "Choose only the roles you need. Skip keeps existing assignments. "
                                  "Check the paths of discovered files before choosing."), "desc"))
        offers = QHBoxLayout()
        offers.addWidget(label(tr("Для установки", "Available to install"), "desc"))
        self.marks = {}
        for offer in roles.OFFERS:
            mark = label()
            mark.setPixmap(logo(offer.name).pixmap(px(24), px(24)))
            mark.setToolTip(offer.name)
            mark.setAccessibleName(offer.name)
            self.marks[offer.name] = mark
            offers.addWidget(mark)
        offers.addStretch()
        self.offers = QWidget()
        self.offers.setLayout(offers)
        body.addWidget(self.offers)
        self.offers.hide()
        self.preset = QPushButton(tr("Выбрать набор Firefox и Brave", "Select Firefox and Brave"))
        if "daily" in keys and "private" in keys:
            body.addWidget(self.preset)
            self.preset.clicked.connect(self.suggest)
        else:
            self.preset.hide()
        self.data = privacy_guard.settings()
        drives = roles.drives()
        self.rows = {key: Role(key, drives) for key in keys}
        for row in self.rows.values():
            body.addWidget(row)
        footer = QHBoxLayout()
        footer.setContentsMargins(px(24), px(12), px(24), px(22))
        self.skip = QPushButton(tr("Пропустить всё", "Skip all"))
        self.skip.clicked.connect(self.accept)
        footer.addWidget(self.skip)
        footer.addStretch()
        self.go = QPushButton(tr("Проверить выбор", "Review choices"), objectName="primary")
        self.go.clicked.connect(self.review)
        footer.addWidget(self.go)
        self.footer(footer)
        self.found = list(dict.fromkeys((name, str(Path(path).resolve())) for name, path in found))
        for name, path in self.found:
            self.add_item(name, path)
        roots = list(browser_setup.local_roots())
        self.status.setText(tr("Ищем на дисках ", "Searching drives ") + ", ".join(r.drive for r in roots))
        self.go.setEnabled(False)
        self.preset.setEnabled(False)
        for row in self.rows.values():
            row.setEnabled(False)
        run_task(self, lambda: browser_setup.scan(roots, self.stop), self.ready)

    def finish_search(self, _result):
        self.closed = True
        self.stop.set()

    def add_item(self, name, path):
        line = QHBoxLayout()
        mark = label()
        mark.setPixmap(browser_icon(name, path).pixmap(px(26), px(26)))
        line.addWidget(mark)
        line.addWidget(wrapped(name + "\n" + path, "desc"), 1)
        self.listing.addLayout(line)

    def ready(self, hits, error):
        if self.closed:
            return
        self.halt.hide()
        seen = {Path(path) for _, path in self.found}
        for name, path in sorted(hits or []):
            if Path(path) not in seen:
                self.found.append((name, path))
                self.add_item(name, path)
                seen.add(Path(path))
        count = len(seen)
        self.status.setText(tr(f"Найдено копий — {count}", f"Copies found — {count}") if not error else
                            tr("Поиск завершился с ошибкой", "Search failed"))
        if self.stop.is_set():
            self.status.setText(tr(f"Поиск остановлен. Найдено копий — {count}", f"Search stopped. Copies found — {count}"))
        for key, row in self.rows.items():
            current = self.data.get(key + "_browser")
            row.populate(self.found, current)
            if current:
                row.browser.setItemText(0, tr("Оставить · ", "Keep · ") + current)
            row.setEnabled(True)
        available = set().union(*(row.missing for row in self.rows.values()))
        for name, mark in self.marks.items():
            mark.setVisible(name in available)
        self.offers.setVisible(bool(available))
        self.go.setEnabled(True)
        self.preset.setEnabled(not error)

    def suggest(self):
        for key in ("daily", "private"):
            self.rows[key].select(roles.tier(key).browser)

    def review(self):
        plan, lines = {}, []
        assigned = {key.key: self.data.get(key.key + "_browser") for key in roles.TIERS}
        try:
            for key, row in self.rows.items():
                item = row.action()
                if item:
                    plan[key] = item
                    if item.configure:
                        assigned[key] = item.name
                lines.append(roles.tier_text(key)[0] + "\n" + (item.summary(key) if item else
                             tr("Без изменений", "Unchanged")))
        except ValueError as error:
            alert(self, self.windowTitle(), str(error))
            return
        names = [a.name for a in plan.values() if a.name]
        if len(names) != len(set(names)) or any(list(assigned.values()).count(n) > 1 for n in names):
            alert(self, self.windowTitle(), tr("Выберите разные браузеры для разных ролей.",
                                               "Choose different browsers for different roles."))
            return
        if plan and show_dialog(self, self.windowTitle(), tr("Что изменится", "Planned changes"),
                                "\n\n".join(lines), actions=(("cancel", tr("Назад", "Back")),
                                ("yes", tr("Подтвердить", "Confirm"))), default="cancel") != "yes":
            return
        self.plan = plan
        self.accept()
