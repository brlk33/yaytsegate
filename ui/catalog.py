"""Apps: a catalogue of programs with their real icons and a one-line summary, and a passport page per program
(spec items 24, 99): what it keeps → how much → what that means → actions. Paths and dates stay in the expert view.

Built over the privacy center's scan results (app_cleanup.Group); it never scans by itself."""
from PySide6.QtCore import QFileInfo, Qt, Signal
from PySide6.QtWidgets import (QFileIconProvider, QFrame, QHBoxLayout, QLabel, QPushButton, QScrollArea,
                               QVBoxLayout, QWidget)

from pathlib import Path
import re

import app_cleanup
from i18n import tr
from ui import icons, motion, tokens
from widgets import Grouped, label, wrapped

FAMILY_TINTS = {"cache": "sky", "temp": "sky", "logs": "stone", "diagnostic": "butter", "config": "lavender",
                "settings": "lavender", "auth": "rose", "project": "mint", "service": "stone", "unknown": "stone"}
FAMILY_SYMBOLS = {"cache": "drive", "temp": "drive", "logs": "history", "diagnostic": "tracker", "config": "settings",
                  "settings": "settings", "auth": "lock", "project": "apps", "service": "server", "unknown": "search"}
FAMILY_MEANING = {
    "cache": ("Картинки и страницы, которые программа уже скачала. Понадобятся — скачает снова.",
              "Pictures and pages the program already downloaded. If needed, it downloads them again."),
    "temp": ("Временные файлы, которые программа за собой не убрала.", "Temporary files the program didn't clean up."),
    "logs": ("Записи о том, что и когда программа делала.", "Records of what the program did and when."),
    "diagnostic": ("Сведения об ошибках и вашем компьютере для разработчика.",
                   "Information about errors and your computer for the developer."),
    "config": ("Как программа настроена.", "How the app is configured."),
    "settings": ("Ваши настройки и история в программе.", "Your settings and history in the app."),
    "auth": ("Вход в аккаунт и ключи. Прежде чем удалить, Яйцегейт спросит отдельно.",
             "Account sign-in and keys. Yaytsegate asks separately before deleting."),
    "project": ("Ваши файлы и проекты. Яйцегейт их не удаляет.", "Your files and projects. Yaytsegate doesn't delete "
                                                              "them."),
    "service": ("Служебные данные самой программы.", "The app's own service data."),
    "unknown": ("Непонятно, что это. Яйцегейт такое не удаляет.", "It's unclear what this is. Yaytsegate doesn't "
                                                                  "delete it."),
}


def scaled(value):
    from interface import px
    return px(value)


NOT_THE_APP = re.compile(r"unins|uninstall|setup|install|update|crash|helper|maintenance|elevat|report|squirrel|"
                         r"bootstrap|notif|agent|service|host|proxy|pwa", re.I)
_PACKAGES = {}
_SHORTCUTS = {}


def store_locations():
    """Store app family name -> install folder (one PowerShell call per session, run off the interface)."""
    if not _PACKAGES:
        import subprocess
        try:
            import integration
            text = integration.ps("Get-AppxPackage | ForEach-Object { $_.PackageFamilyName + '|' + "
                                  "$_.InstallLocation }", "Store apps")
        except (OSError, subprocess.SubprocessError):
            text = ""
        for line in text.splitlines():
            family, _sep, folder = line.partition("|")
            if family and folder:
                _PACKAGES[family.strip().casefold()] = Path(folder.strip())
        _PACKAGES.setdefault("", Path())
    return _PACKAGES


def shortcut_index():
    """Start menu shortcuts by a comparable name."""
    if not _SHORTCUTS:
        import site_icons
        try:
            for link in site_icons.start_menu():
                _SHORTCUTS.setdefault(site_icons.skeleton(link.stem), link)
        except OSError:
            pass
        _SHORTCUTS.setdefault("", None)
    return _SHORTCUTS


def icon_source(group):
    """Where the program's picture is: ("exe" | "logo" | "link", path) or None. Files only; safe off the
    interface thread. The main executable is preferred over uninstallers, updaters and helpers."""
    import site_icons
    from privacy_center import PrivacyCenter
    key = site_icons.skeleton(group.name)
    exes = [Path(exe) for exe in PrivacyCenter.executables(group) if not NOT_THE_APP.search(Path(exe).stem)]

    def rank(exe):
        stem = site_icons.skeleton(exe.stem)
        named = bool(stem) and (stem in key or key in stem)
        try:
            size = exe.stat().st_size
        except OSError:
            size = 0
        return (not named, -size)
    if exes:
        return ("exe", min(exes, key=rank))
    for path in [*group.folders, *(item.path for item in group.items)]:
        parts = Path(path).parts
        lowered = [part.casefold() for part in parts]
        if "packages" in lowered:
            family = parts[lowered.index("packages") + 1] if lowered.index("packages") + 1 < len(parts) else ""
            folder = store_locations().get(family.casefold())
            if folder:
                logo = site_icons.package_logo(folder / "AppxManifest.xml")
                if logo:
                    return ("logo", Path(logo))
            break
    index = shortcut_index()
    link = index.get(key) if key else None
    if link is None and len(key) >= 4:     # "Telegram Desktop" and its shortcut "Telegram"
        near = [(len(name), path) for name, path in index.items()
                if path is not None and len(name) >= 4 and (name in key or key in name)]
        link = min(near, key=lambda pair: abs(pair[0] - len(key)))[1] if near else None
    if link is not None:
        try:
            import windows_shortcuts
            target, arguments = windows_shortcuts.read(link)
            if Path(target).name.casefold() in site_icons.BROWSERS and arguments:
                return None     # a web app shortcut would show the browser's icon
        except OSError:
            pass
        return ("link", link)
    return None


def icon_picture(source, side=32):
    """A pixmap for icon_source's answer (interface thread)."""
    from PySide6.QtGui import QPixmap
    if source:
        kind, path = source
        if kind == "logo":
            picture = QPixmap(str(path))
            if not picture.isNull():
                return picture.scaled(scaled(side), scaled(side), Qt.AspectRatioMode.KeepAspectRatio,
                                      Qt.TransformationMode.SmoothTransformation)
        else:
            picture = QFileIconProvider().icon(QFileInfo(str(path))).pixmap(scaled(side), scaled(side))
            if not picture.isNull():
                return picture
    return icons.pixmap("apps", tokens.color("text3"), scaled(side))


def icon_hint(group):
    """A Store package folder among the group's: a program even without a matched install entry."""
    return any("packages" in [part.casefold() for part in Path(path).parts] for path in group.folders)


def app_icon(group, side=32):
    """The program's own icon; a neutral plate when there is none."""
    return icon_picture(icon_source(group), side)


def summary(group):
    size = app_cleanup.size_text
    parts = [size(group.size)]
    if group.cleanable:
        parts.append(tr(f"можно освободить {size(group.cleanable)}", f"{size(group.cleanable)} to free"))
    if any(item.category.family == "auth" for item in group.items):
        parts.append(tr("хранит вход", "keeps sign-in"))
    if not group.installed:
        parts.append(tr("не установлена", "not installed"))
    return " · ".join(parts)


class AppRow(QFrame):
    chosen = Signal(object)

    def __init__(self, group):
        super().__init__(objectName="setRow")
        self.group = group
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        line = QHBoxLayout(self)
        line.setContentsMargins(0, scaled(13), 0, scaled(13))
        line.setSpacing(scaled(12))
        picture = QLabel()
        picture.setPixmap(icons.pixmap("apps", tokens.color("text3"), scaled(32)))   # the real one comes later
        picture.setFixedSize(scaled(32), scaled(32))
        self.picture = picture
        line.addWidget(picture)
        words = QVBoxLayout()
        words.setSpacing(scaled(4))
        words.addWidget(label(group.name, "setLabel"))
        self.detail = label(summary(group), "desc")
        words.addWidget(self.detail)
        line.addLayout(words, 1)
        chevron = QLabel()
        chevron.setPixmap(icons.pixmap("chevron", tokens.color("text3"), scaled(14)))
        line.addWidget(chevron)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self.chosen.emit(self.group)


class Catalog(QWidget):
    """All programs with data, largest first, filtered by the search text."""
    chosen = Signal(object)
    expert = Signal()
    accounts = Signal()

    def __init__(self):
        super().__init__(objectName="list")
        column = QVBoxLayout(self)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(scaled(8))
        from interface import SearchField
        head = QHBoxLayout()
        self.search = SearchField(tr("Найти программу", "Find an app"))
        self.search.textChanged.connect(self.filter)
        head.addWidget(self.search, 1)
        files = QPushButton(tr("Все файлы и папки", "All files and folders"), objectName="quiet")
        files.setCursor(Qt.CursorShape.PointingHandCursor)
        files.setToolTip(tr("Посмотреть каждую папку и выбрать, что удалить",
                            "See each folder and choose what to delete"))
        files.clicked.connect(self.expert.emit)
        head.addWidget(files)
        self.files_button = files
        linked = QPushButton(tr("Привязанные аккаунты", "Linked accounts"), objectName="quiet")
        linked.setCursor(Qt.CursorShape.PointingHandCursor)
        linked.setToolTip(tr("Какие программы связаны с какими сайтами и аккаунтами",
                             "Which apps are tied to which sites and accounts"))
        linked.clicked.connect(self.accounts.emit)
        head.addWidget(linked)
        column.addLayout(head)
        self.status = wrapped("", "desc")
        column.addWidget(self.status)
        scroll = QScrollArea(widgetResizable=True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        holder = QWidget(objectName="list")
        self.rows_box = QVBoxLayout(holder)
        self.rows_box.setContentsMargins(0, 0, scaled(6), scaled(12))
        self.rows_box.setSpacing(scaled(8))
        self.rows_box.addStretch()
        scroll.setWidget(holder)
        column.addWidget(scroll, 1)
        self.rows = []
        self.programs_count = 0

    def apply_mode(self):
        from ui import view_mode as glossary
        self.files_button.setVisible(glossary.advanced())

    def update_sizes(self, groups, affected):
        """Keep search, scroll position, icon work and existing rows when cleanup finishes."""
        for row in self.rows:
            if id(row.group) in affected:
                row.detail.setText(summary(row.group))
        self.show_total(groups)

    def show_total(self, groups):
        freeable = sum(group.cleanable for group in groups)
        self.status.setText(tr(f"Программ: {self.programs_count} · можно освободить: "
                               f"{app_cleanup.size_text(freeable)}",
                               f"Programs: {self.programs_count} · can be freed: {app_cleanup.size_text(freeable)}"))

    def show_groups(self, groups):
        self.icon_round = getattr(self, "icon_round", 0) + 1
        self.apply_mode()
        while self.rows_box.count() > 1:
            widget = self.rows_box.takeAt(0).widget()
            if widget is not None:
                widget.hide()
                widget.deleteLater()
        self.rows = []
        ordered = sorted(groups or [], key=lambda group: -group.size)
        # Programs first; folders no installed program was found for (tool caches like .gradle, libraries)
        # wait folded at the end, so the list reads as a list of apps.
        program = lambda g: bool(g.apps) or bool(icon_hint(g))
        sections = ((tr("Установленные", "Installed"),
                     [g for g in ordered if g.installed and not g.system and program(g)]),
                    (tr("Программы удалены, а данные остались", "The programs are gone, the data stayed"),
                     [g for g in ordered if not g.installed]),
                    (tr("Системные", "System"), [g for g in ordered if g.installed and g.system]),
                    (tr("Папки без программы", "Folders without an app"),
                     [g for g in ordered if g.installed and not g.system and not program(g)]))
        position = 0
        pending = []      # rows are made a portion per frame: hundreds at once would hold the window
        for number, (title, members) in enumerate(sections):
            if not members:
                continue
            folded = number == 3
            if folded:
                toggle = QPushButton(tr(f"Папки без программы: {len(members)}  ▸",
                                        f"Folders without an app: {len(members)}  ▸"), objectName="quiet")
                toggle.setToolTip(tr("Яйцегейт не понял, какой программе принадлежат эти папки.",
                                     "Yaytsegate couldn't tell which program these folders belong to."))
                toggle.setStyleSheet("text-align: left;")
                self.rows_box.insertWidget(position, toggle, 0, Qt.AlignmentFlag.AlignLeft)
            else:
                self.rows_box.insertWidget(position, label(title, "section"))
            position += 1
            block = Grouped()
            if folded:
                block.hide()
                toggle.clicked.connect(lambda _c=False, b=block, button=toggle, n=len(members): (
                    b.setVisible(not b.isVisible()),
                    button.setText(tr(f"Папки без программы: {n}  ", f"Folders without an app: {n}  ") +
                                   ("▾" if b.isVisible() else "▸"))))
            pending.extend((block, group) for group in members)
            self.rows_box.insertWidget(position, block)
            position += 1
        self.programs_count = len(ordered) - len(sections[3][1])
        self.show_total(ordered)
        self.build_round = getattr(self, "build_round", 0) + 1
        current = self.build_round
        from PySide6.QtCore import QTimer

        def build(count):
            if current != self.build_round:
                return
            made = []
            for block, group in pending[:count]:
                row = AppRow(group)
                row.chosen.connect(self.chosen.emit)
                block.add(row)
                self.rows.append(row)
                made.append(row)
            del pending[:count]
            text = self.search.text().casefold().strip()
            for row in made:
                row.setVisible(not text or text in row.group.name.casefold())
            if pending:
                QTimer.singleShot(0, self, lambda: build(16))
            else:
                self.load_icons()
            return made
        motion.stagger(build(12) or [])

    def load_icons(self):
        """Icons are looked up off the interface (files, Store, Start menu) and drawn a few per frame, so a list
        of hundreds of programs never freezes the window."""
        import queue
        import threading
        from PySide6.QtCore import QTimer
        rows = list(self.rows)
        if not rows:
            return
        self.icon_round = getattr(self, "icon_round", 0) + 1
        current = self.icon_round
        found = queue.SimpleQueue()
        finished = threading.Event()

        def work():
            for row in rows:
                if current != self.icon_round:
                    return
                try:
                    found.put((row, icon_source(row.group)))
                except Exception:
                    continue
            finished.set()

        threading.Thread(target=work, daemon=True, name="catalog-icons").start()
        timer = QTimer(self, interval=30)

        def apply():
            if current != self.icon_round:
                timer.stop()
                timer.deleteLater()
                return
            for _ in range(8):
                try:
                    row, source = found.get_nowait()
                except queue.Empty:
                    if finished.is_set() and found.empty():
                        timer.stop()
                        timer.deleteLater()
                    return
                try:
                    if source is not None:
                        row.picture.setPixmap(icon_picture(source))
                except RuntimeError:      # the row was replaced meanwhile
                    pass
        timer.timeout.connect(apply)
        timer.start()

    def filter(self, text):
        text = text.casefold().strip()
        for row in self.rows:
            row.setVisible(not text or text in row.group.name.casefold())


class Passport(QWidget):
    """One program: who it is, what it keeps (by kind, with what that means), facts about this computer and the
    actions. Technical details only on request."""
    back = Signal()
    accounts = Signal()

    def __init__(self, center):
        super().__init__(objectName="list")
        self.center = center
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        back = QPushButton(icons.qicon("back", tokens.color("accent"), 16), tr("Все программы", "All apps"),
                           objectName="quiet")
        back.setCursor(Qt.CursorShape.PointingHandCursor)
        back.clicked.connect(self.back.emit)
        outer.addWidget(back, 0, Qt.AlignmentFlag.AlignLeft)
        scroll = QScrollArea(widgetResizable=True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        holder = QWidget(objectName="list")
        self.column = QVBoxLayout(holder)
        self.column.setContentsMargins(0, scaled(4), scaled(6), scaled(16))
        self.column.setSpacing(scaled(10))
        scroll.setWidget(holder)
        outer.addWidget(scroll, 1)
        self.scroll = scroll

    def show_group(self, group):
        from privacy_center import clear
        clear(self.column)
        size = app_cleanup.size_text
        # who
        head = QFrame(objectName="card")
        head.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        line = QHBoxLayout(head)
        line.setContentsMargins(scaled(22), scaled(18), scaled(20), scaled(18))
        line.setSpacing(scaled(16))
        picture = QLabel()
        picture.setPixmap(app_icon(group, 48))
        line.addWidget(picture, 0, Qt.AlignmentFlag.AlignTop)
        words = QVBoxLayout()
        words.setSpacing(scaled(4))
        title = label(group.name, "heroTitle")
        title.setWordWrap(True)
        words.addWidget(title)
        words.addWidget(wrapped(summary(group), "desc"))
        actions = QHBoxLayout()
        actions.setContentsMargins(0, scaled(8), 0, 0)
        actions.setSpacing(scaled(8))
        if group.cleanable:
            clean = QPushButton(tr(f"Освободить {size(group.cleanable)}", f"Free {size(group.cleanable)}"),
                                objectName="primary")
            clean.setCursor(Qt.CursorShape.PointingHandCursor)
            clean.setToolTip(tr("Удалятся только кэш и временные файлы. Настройки и вход останутся", "Only cache and temporary files are "
                                                                               "deleted. Settings and sign-in stay"))
            clean.clicked.connect(self.center.clean_safe)
            actions.addWidget(clean)
        watch = QPushButton(tr("Наблюдать", "Watch"))
        watch.setCursor(Qt.CursorShape.PointingHandCursor)
        watch.setToolTip(tr("Увидеть, какие файлы она меняет и с кем связывается",
                            "See which files it changes and whom it contacts"))
        watch.clicked.connect(self.center.watch_chosen)
        actions.addWidget(watch)
        from widgets import more_button
        actions.addWidget(more_button(self.center.app_menu, tr("Действия с программой", "App actions")))
        actions.addStretch()
        words.addLayout(actions)
        line.addLayout(words, 1)
        self.column.addWidget(head)
        # what it keeps, by kind
        self.column.addWidget(label(tr("Что программа хранит", "What the app keeps"), "section"))
        kinds = {}
        for item in group.items:
            kinds.setdefault(item.category.family, []).append(item)
        block = Grouped()
        from overview import Plate
        for family, items in sorted(kinds.items(), key=lambda pair: -sum(item.size for item in pair[1])):
            row = QFrame(objectName="setRow")
            row_line = QHBoxLayout(row)
            row_line.setContentsMargins(0, scaled(14), 0, scaled(14))
            row_line.setSpacing(scaled(12))
            row_line.addWidget(Plate(FAMILY_SYMBOLS.get(family, "search"), FAMILY_TINTS.get(family, "stone")))
            text = QVBoxLayout()
            text.setSpacing(scaled(4))
            text.addWidget(label(tr(*app_cleanup.FAMILIES[family]), "setLabel"))
            text.addWidget(wrapped(tr(*FAMILY_MEANING.get(family, ("", ""))), "desc"))
            row_line.addLayout(text, 1)
            amount = label(size(sum(item.size for item in items)), "desc")
            row_line.addWidget(amount)
            if any(item.protected for item in items):
                lock = QLabel()
                lock.setPixmap(icons.pixmap("lock", tokens.color("text3"), scaled(14)))
                lock.setToolTip(tr("Защищено от случайного удаления", "Protected from accidental deletion"))
                row_line.addWidget(lock)
            block.add(row)
        self.column.addWidget(block)
        # facts about this computer
        self.column.addWidget(label(tr("Что программа знает о вас", "What the app knows about you"), "section"))
        facts = self.center.passport_entry(group)
        self.column.addWidget(facts)
        # sites and accounts it is tied to
        from ui import accounts as linked
        import linked_accounts
        self.column.addWidget(label(tr("Привязанные аккаунты", "Linked accounts"), "section"))
        if linked.CACHE["links"] is None:
            ask = Grouped()
            row = QFrame(objectName="setRow")
            row_line = QHBoxLayout(row)
            row_line.setContentsMargins(0, scaled(14), 0, scaled(14))
            row_line.addWidget(wrapped(tr("На каких сайтах вы вошли из этой программы",
                                          "Which sites you signed in to from this program"),
                                       "desc"), 1)
            find = QPushButton(tr("Найти", "Find"), objectName="quiet")
            find.setCursor(Qt.CursorShape.PointingHandCursor)
            find.clicked.connect(self.accounts.emit)
            row_line.addWidget(find)
            ask.add(row)
            self.column.addWidget(ask)
        else:
            mine = linked_accounts.for_program(linked.CACHE["links"], group.name)
            if mine:
                self.column.addWidget(linked.link_block(mine, lambda link, ok, group=group: (
                    linked.CACHE.__setitem__("links", [item for item in linked.CACHE["links"] if item.id != link.id])
                    if ok else None, self.show_group(group))))
            else:
                self.column.addWidget(wrapped(tr("Входов на сайты не нашлось.", "No site sign-ins found."),
                                              "desc"))
        # where (level three)
        from widgets import Disclosure

        def fill(body, group=group):
            for folder in group.folders:
                text = wrapped(str(folder), "desc")
                text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                body.addWidget(text)
        from ui import view_mode as glossary
        if glossary.advanced():      # full paths only in the detailed view (spec item 106)
            more = Grouped()
            more.add(Disclosure(tr("Где лежат данные", "Where the data is"), str(len(group.folders)), fill=fill))
            self.column.addWidget(more)
        self.column.addStretch()
        self.scroll.verticalScrollBar().setValue(0)
        motion.stagger([head, block, facts], step=50)
