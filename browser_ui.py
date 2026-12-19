"""Browsers in the window: one card per job, a choice of browsers for it, fine-tuning of the private one."""
from pathlib import Path
from threading import Event
from subprocess import TimeoutExpired

import browser_setup
from browser_plan import BrowserDialog, browser_icon

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (QBoxLayout, QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout,
                               QWidget)

import browser_roles
import privacy_guard
import product
from i18n import tr
from interface import Switch, icon, px, tile
from widgets import Grouped, alert, label, run_task, set_row, show_dialog, wrapped

TIER_ICONS = {"daily": "globe", "private": "lock", "stealth": "eye"}


def badge(exe, symbol, name, size=36):
    mark = QLabel()
    mark.setFixedSize(px(size), px(size))
    mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
    mark.setPixmap(tile(browser_icon(name, exe), px(size)) if exe or browser_roles.offer(name) else
                   icon(symbol).pixmap(px(22), px(22)))
    mark.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
    return mark


# ------------------------------------------------------------------ the choice

def pick_dialog(window, tiers, found):
    dialog = BrowserDialog(window, tiers, found)
    return dialog.plan if dialog.exec() else None


# ------------------------------------------------------------------ the cards

class TierCard(QFrame):
    changed = Signal()

    def __init__(self, owner, tier, found):
        super().__init__(objectName="card")
        self.owner, self.tier, self.found = owner, tier, found
        self.busy = ""
        self.row = QBoxLayout(QBoxLayout.Direction.LeftToRight, self)
        self.row.setContentsMargins(px(20), px(18), px(20), px(18))
        self.row.setSpacing(px(16))
        self.fill(found)

    def fill(self, found):
        self.found = found
        while self.row.count():
            item = self.row.takeAt(0)
            if item.widget():
                item.widget().hide()
                item.widget().deleteLater()
        names = dict(found)
        chosen = privacy_guard.settings().get(f"{self.tier.key}_browser") or ""
        exe = names.get(chosen)
        title, line = browser_roles.tier_text(self.tier.key)
        left = QWidget()
        head = QHBoxLayout(left)
        head.setContentsMargins(0, 0, 0, 0)
        head.setSpacing(px(14))
        head.addWidget(badge(exe, TIER_ICONS[self.tier.key], chosen or self.tier.browser), 0, Qt.AlignmentFlag.AlignTop)
        words = QVBoxLayout()
        words.setSpacing(px(4))
        words.addWidget(label(title, "setLabel"))
        words.addWidget(wrapped(self.busy or (f"{chosen}. {line}\n{exe}" if exe else line), "desc"))
        if exe and not self.busy:
            from ui.home import CheckList
            steps = browser_roles.configured(self.tier.key, chosen, exe)
            if steps:
                words.addWidget(CheckList(steps))
        words.addStretch()
        head.addLayout(words, 1)
        self.row.addWidget(left, 1)
        right = QWidget()
        buttons = QHBoxLayout(right)
        buttons.setContentsMargins(0, 0, 0, 0)
        buttons.setSpacing(px(8))
        if exe and self.tier.key == "private" and browser_roles.policy_name(chosen):
            tune = QPushButton(tr("Настроить", "Set up"), objectName="quiet")
            tune.clicked.connect(lambda: (options_dialog(self.owner), self.fill(self.found)))
            buttons.addWidget(tune)
        change = QPushButton(tr("Сменить", "Change") if exe else tr("Выбрать", "Choose"))
        change.clicked.connect(self.choose)
        change.setEnabled(not self.busy)
        buttons.addWidget(change)
        for button in right.findChildren(QPushButton):
            button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.right = right
        self.row.addWidget(right, 0, Qt.AlignmentFlag.AlignVCenter)

    def minimumSizeHint(self):
        return QSize(0, super().minimumSizeHint().height())

    def resizeEvent(self, event):
        """Buttons move under the text when the row is too narrow for both."""
        narrow = event.size().width() < px(300) + self.right.sizeHint().width()
        direction = QBoxLayout.Direction.TopToBottom if narrow else QBoxLayout.Direction.LeftToRight
        if self.row.direction() != direction:
            self.row.setDirection(direction)
            self.row.setAlignment(self.right, Qt.AlignmentFlag.AlignLeft if narrow else Qt.AlignmentFlag.AlignVCenter)
        super().resizeEvent(event)

    def choose(self):
        answer = pick_dialog(self.owner, (self.tier.key,), self.found)
        if not answer:
            return
        self.busy = tr("Применяем выбор…", "Applying choices…")
        self.fill(self.found)

        def finished(result, error):
            self.busy = ""
            self.fill(browser_roles.installed())
            self.changed.emit()
            report(self.owner, result, error)
        run_task(self.owner, lambda: place_all(answer), finished)


class TierPanel(QWidget):
    changed = Signal()

    def __init__(self, owner, found=None):
        super().__init__()
        column = QVBoxLayout(self)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(px(12))
        found = browser_roles.installed() if found is None else found
        self.cards = []
        for tier in browser_roles.TIERS:
            card = TierCard(owner, tier, found)
            card.changed.connect(self.refresh)
            column.addWidget(card)
            self.cards.append(card)

    def refresh(self):
        found = browser_roles.installed()
        for card in self.cards:
            card.fill(found)
        self.changed.emit()


def tiers_dialog(window):
    """The choice of every browser at once, with the installation going on in the background."""
    found = browser_roles.installed()
    answer = pick_dialog(window, ("daily", "private", "stealth"), found)
    if answer:
        from ui.soft import Island
        wait = Island(window)
        wait.wait(tr("Настраиваем браузеры…", "Setting up the browsers…"))

        def done(_result, error):
            wait.leave()
            report(window, _result, error)
            getattr(window, "refresh_browsers", lambda: None)()
        run_task(window, lambda: place_all(answer), done)


def report(window, result, error):
    show_dialog(window, tr("Браузеры", "Browsers"),
                tr("Итоги настройки", "Setup results"), str(error) if error else result)


def install_browser(item):
    offer = browser_roles.offer(item.name)
    if not offer:
        raise OSError(tr("Нет установщика", "No installer"))
    if item.folder and browser_setup.scan([Path(item.folder)], Event()):
        raise OSError(tr("В папке уже есть браузер. Повторите поиск. ",
                         "Browser already present. Search again. ") + item.folder)
    browser_roles.install(offer, item.folder or None)
    exe = dict(browser_roles.installed(fresh=True)).get(item.name)
    if item.folder:
        folder = Path(item.folder)
        paths = browser_setup.scan([folder], Event())
        expected = next((path for name, path in paths if name == item.name), None)
        if expected:
            return expected
        if exe and not Path(exe).is_relative_to(folder):
            raise OSError(tr("Установщик выбрал другую папку. Настройка пропущена. Найдено ",
                             "Installer used another folder. Setup skipped. Found ") + exe)
    if not exe:
        raise OSError(tr("После установки файл не найден. Настройка пропущена.",
                         "Executable not found after installation. Setup skipped."))
    return exe


def place_all(answer):
    lines, failed = [], False
    for key, item in answer.items():
        try:
            path = item.exe
            if item.name:
                if path and not Path(path).is_file():
                    raise OSError(tr("Файл больше не доступен ", "File no longer available ") + path)
                if not path:
                    path = str(Path(install_browser(item)).resolve())
                lines.append(item.name + (" · " + tr("Найден", "Found") if item.exe else
                                          " · " + tr("После установки", "After installation")) + "\n" + path)
                browser_setup.remember(item.name, path)
            if item.configure:
                browser_roles.assign(key, item.name, path)
                lines.append(browser_roles.tier_text(key)[0] + " · " + (
                    tr("Назначен", "Assigned") if item.name else tr("Назначение снято", "Assignment cleared")))
            else:
                lines.append(tr("Без настройки", "No setup"))
        except (OSError, TimeoutExpired) as error:
            failed = True
            lines.append(item.name + " · " + str(error))
    if failed:
        raise OSError("\n".join(lines))
    return "\n".join(lines)


def options_dialog(window):
    data = privacy_guard.settings()
    name = data["private_browser"]
    if not name or not browser_roles.policy_name(name):
        alert(window, tr("Приватный браузер", "Private browser"),
              tr(f"{name} приватный сам по себе." if name else "Сначала выберите приватный браузер.",
                 f"{name} is private by design." if name else "Pick a private browser first."))
        return
    chosen = browser_roles.DEFAULT_OPTIONS | (data["private_options"] or {})
    holder = Grouped()
    switches = {}
    fresh = None
    if name == "Brave":
        fresh = Switch()
        fresh.setChecked(bool(data.get("brave_new_tab")))
        holder.add(set_row(tr("Закрывать все вкладки", "Close every tab"),
                           tr("Закроете Brave — закроются и вкладки. Откроется он с одной новой.",
                              "Close Brave and its tabs close too. It opens with one new tab."), fresh))
    for key, title, description in browser_roles.options():
        if not browser_roles.supports(name, key):
            continue
        switch = Switch()
        switch.setChecked(bool(chosen.get(key)))
        switches[key] = switch
        holder.add(set_row(title, description, switch))
    choice = show_dialog(window, name, tr(f"Как настроить {name}", f"How to set up {name}"),
                         tr("Закройте браузер и откройте снова, тогда настройки заработают.",
                            "Close the browser and open it again for the settings to work."), extra=holder,
                         actions=(("cancel", tr("Отмена", "Cancel")), ("yes", tr("Сохранить", "Save"))),
                         default="yes")
    if choice != "yes":
        return
    options = dict(chosen) | {key: switch.isChecked() for key, switch in switches.items()}
    try:
        if fresh is not None and fresh.isChecked() != bool(data.get("brave_new_tab")):
            import brave_start
            privacy_guard.update(brave_new_tab=fresh.isChecked())
            if fresh.isChecked():      # an open Brave is left alone: the background finishes once it is closed
                run_task(window, brave_start.apply, lambda _ready, _error: None)
        if options != chosen:
            privacy_guard.set_roles(private_options=options)
    except (OSError, ValueError) as error:
        alert(window, name, str(error))
