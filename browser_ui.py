"""Browsers in the window: one card per job, a choice of browsers for it, fine-tuning of the private one."""
import os

from PySide6.QtCore import QFileInfo, QSize, Qt, Signal
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (QBoxLayout, QFileIconProvider, QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout,
                               QWidget)

import browser_roles
import privacy_guard
import product
from i18n import tr
from interface import C, Switch, icon, px, tile
from widgets import Grouped, alert, label, run_task, set_row, show_dialog, wrapped

TIER_ICONS = {"daily": "globe", "private": "lock", "stealth": "eye"}


def browser_icon(exe, size=18):
    return QIcon(tile(QFileIconProvider().icon(QFileInfo(exe)), size)) if exe else QIcon()


def best_drive(found_drives):
    """The system drive when it has room, else the drive with the most free space."""
    if not found_drives:
        return None
    system = next((item for item in found_drives if item[0].upper().startswith(
        (os.environ.get("SystemDrive", "C:")).upper())), None)
    if system and system[1] >= 3:
        return system[0]
    return max(found_drives, key=lambda item: item[1])[0]


def place_browser(name):
    """Install a browser from its developer (winget), on the drive with room. Slow: call off the interface thread."""
    offer = browser_roles.offer(name)
    if offer is None:
        raise OSError(tr(f"{name} не установлен.", f"{name} isn't installed."))
    folder = browser_roles.folder_for(name, best_drive(browser_roles.drives())) if offer.any_folder else None
    browser_roles.install(offer, folder)
    return browser_roles.installed(fresh=True)


def badge(exe, symbol, size=36):
    mark = QLabel()
    mark.setFixedSize(px(size), px(size))
    mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
    mark.setPixmap(tile(QFileIconProvider().icon(QFileInfo(exe)), px(size)) if exe else
                   icon(symbol).pixmap(px(22), px(22)))
    mark.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
    return mark


# ------------------------------------------------------------------ the choice

class Option(QFrame):
    """One browser in the list: a round tick, the name with what is said about it, the reason under it."""
    picked = Signal(str)

    def __init__(self, name, exe, recommended, reason):
        super().__init__(objectName="setRow")
        from ui.setup_sheet import Tick
        self.name = name
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        line = QHBoxLayout(self)
        line.setContentsMargins(0, px(14), 0, px(14))
        line.setSpacing(px(14))
        self.tick = Tick()
        self.tick.setAccessibleName(name or tr("Не выбирать", "None"))
        self.tick.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        line.addWidget(self.tick, 0, Qt.AlignmentFlag.AlignVCenter)
        line.addWidget(badge(exe, "globe" if name else "dot", 28), 0, Qt.AlignmentFlag.AlignVCenter)
        words = QVBoxLayout()
        words.setSpacing(px(4))
        words.addWidget(label(name or tr("Не выбирать", "None"), "setLabel"))
        if reason:
            words.addWidget(wrapped(reason, "desc"))
        line.addLayout(words, 1)
        note = tr("Советуем", "Recommended") if recommended else tr("Установлен", "Installed") if exe else ""
        if note:
            mark = label(note, "desc")
            if recommended:
                mark.setStyleSheet(f"color: {C['green']};")
            line.addWidget(mark, 0, Qt.AlignmentFlag.AlignVCenter)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.picked.emit(self.name)


class RolePicker(Grouped):
    """The browsers that fit one job; exactly one is ticked."""

    def __init__(self, tier, found, chosen=None, optional=False):
        super().__init__()
        self.tier = tier
        self.rows = {}
        names = dict(found)
        for name, recommended, reason in browser_roles.choices(tier, [item for item, _exe in found]):
            self.add_row(Option(name, names.get(name), recommended, reason))
        if optional:
            self.add_row(Option("", None, False, tr("Выбрать можно потом, в разделе «Браузеры».",
                                                    "You can choose later, in “Browsers”.")))
        start = chosen if chosen in self.rows else "" if optional else next(iter(self.rows), "")
        self.value = None
        self.choose(start, settle=True)

    def add_row(self, row):
        row.picked.connect(self.choose)
        self.rows[row.name] = row
        self.add(row)

    def choose(self, name, settle=False):
        self.value = name
        for key, row in self.rows.items():
            row.tick.settle(key == name) if settle else row.tick.setChecked(key == name)


def pick_dialog(window, tiers, found, start=None):
    """Ask which browsers to use. {tier: name} or None for «Отмена»."""
    data = privacy_guard.settings()
    holder = QWidget()
    column = QVBoxLayout(holder)
    column.setContentsMargins(0, 0, 0, 0)
    column.setSpacing(px(10))
    pickers = {}
    for key in tiers:
        if len(tiers) > 1:
            column.addWidget(label(browser_roles.tier_text(key)[0], "section"))
        current = (start or {}).get(key) or data.get(f"{key}_browser") or \
            (browser_roles.tier(key).browser if key != "stealth" else "")
        pickers[key] = RolePicker(key, found, current, optional=key == "stealth")
        column.addWidget(pickers[key])
    single = tiers[0] if len(tiers) == 1 else None
    title = browser_roles.tier_text(single)[0] if single else tr("Выберите браузеры", "Choose your browsers")
    text = browser_roles.tier_text(single)[1] + "." if single else tr(
        "Один для почты и соцсетей, второй для того, что не хочется связывать с собой. Так сайтам сложнее понять, "
        "что это вы.",
        "One for mail and social networks, another for what you'd rather not tie to yourself. Sites find it harder to "
        "tell it's you.")
    answer = show_dialog(window, tr("Браузеры", "Browsers"), title, text + " " + tr(
        "Если браузера нет, Яйцегейт скачает его у разработчика.",
        "If a browser is missing, Yaytsegate downloads it from its developer."), extra=holder,
        actions=(("cancel", tr("Отмена", "Cancel")), ("yes", tr("Выбрать", "Choose"))), default="yes")
    return {key: picker.value for key, picker in pickers.items()} if answer == "yes" else None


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
        head.addWidget(badge(exe, TIER_ICONS[self.tier.key]), 0, Qt.AlignmentFlag.AlignTop)
        words = QVBoxLayout()
        words.setSpacing(px(4))
        words.addWidget(label(title, "setLabel"))
        words.addWidget(wrapped(self.busy or (f"{chosen}. {line}" if exe else line), "desc"))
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
        if answer is None:
            return
        name = answer[self.tier.key]
        if not name or name in dict(self.found):
            self.assign(name)
            return
        self.busy = tr(f"Скачиваем и ставим {name}. Это займёт пару минут.",
                       f"Downloading and installing {name}. It takes a couple of minutes.")
        self.fill(self.found)

        def finished(found, error):
            self.busy = ""
            if error:
                self.fill(self.found)
                alert(self.owner, name, str(error))
                return
            self.found = found
            self.assign(name)
        run_task(self.owner, lambda: place_browser(name), finished)

    def assign(self, name):
        try:
            browser_roles.assign(self.tier.key, name or "", dict(self.found).get(name))
        except OSError as error:
            alert(self.owner, product.NAME, str(error))
        self.fill(self.found)
        self.changed.emit()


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
    if answer is not None:
        from ui.soft import Island
        wait = Island(window)
        wait.wait(tr("Настраиваем браузеры…", "Setting up the browsers…"))

        def done(_result, error):
            wait.leave()
            if error:
                alert(window, tr("Браузеры", "Browsers"), str(error))
            getattr(window, "refresh_browsers", lambda: None)()
        run_task(window, lambda: place_all(answer), done)


def place_all(answer, say=lambda text: None):
    """Install what is missing and give every browser its job. Slow; raises OSError with what didn't work."""
    failed = []
    for key, name in answer.items():
        found = dict(browser_roles.installed())
        try:
            if name and name not in found:
                say(tr(f"Ставим {name}", f"Installing {name}"))
                found = dict(place_browser(name))
            browser_roles.assign(key, name, found.get(name))
        except OSError as error:
            failed.append(str(error))
    if failed:
        raise OSError("\n".join(failed))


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
