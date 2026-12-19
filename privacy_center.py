"""The Privacy page: one audit of Windows, apps and Yaytsegate itself; app data with cleanup; live watching of an
app's files, registry and network; and every change made from here with a way to undo it.

Nothing runs until a button is pressed (background rounds only when the user picks a frequency). Long jobs run
off the interface thread, show progress and can be cancelled. Destructive steps always show what will happen first.

Layout follows progressive disclosure: level one is the state and the main action; level two (details, results
of each area, settings) opens on request; level three (paths, PIDs, mechanisms and limits) sits behind "Details",
tooltips and the "⋯" menus. Warnings and consequences of destructive steps always stay visible.
"""
import os
import subprocess
from pathlib import Path
import threading
import time

import shiboken6
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (QButtonGroup, QCheckBox, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QHeaderView, QLabel,
                               QProgressBar, QPushButton, QScrollArea, QSplitter, QStackedWidget, QTreeWidget,
                               QTreeWidgetItem, QVBoxLayout, QWidget)

import app_cleanup
import app_monitor
from i18n import tr
from interface import C, SearchField, Select, Switch, icon, px
import privacy_audit
from widgets import (Disclosure, Grouped, alert, confirm, describe, empty_state, label, more_button, run_task, show_dialog,
                     status_row, wrapped)

LEVEL_WORDS = {"high": ("Важно", "Important"), "medium": ("Стоит исправить", "Worth fixing"),
               "low": ("К сведению", "For your information"), "ok": ("В порядке", "Fine")}
# Colour only where a state asks for something; a normal state stays neutral.
TONES = {privacy_audit.PROBLEM: "red", privacy_audit.ATTENTION: "orange", privacy_audit.ERROR: "orange",
         privacy_audit.STALE: "orange"}
STATE_ORDER = (privacy_audit.PROBLEM, privacy_audit.ATTENTION, privacy_audit.ERROR, privacy_audit.UNAVAILABLE,
               privacy_audit.PARTIAL, privacy_audit.CHECKED, privacy_audit.NOT_RUN)
HEADLINES = {privacy_audit.PROBLEM: ("Есть что исправить", "Some things need fixing"),
             privacy_audit.ATTENTION: ("Есть что улучшить", "Some things could be better"),
             privacy_audit.UNAVAILABLE: ("Часть проверок недоступна", "Some checks are unavailable"),
             privacy_audit.ERROR: ("Проверилось не всё", "Not everything was checked"),
             privacy_audit.PARTIAL: ("Проблем не нашлось, но проверилось не всё", "No problems found, but not "
                                                                                "everything was checked"),
             privacy_audit.STALE: ("Результат проверки устарел", "The check result is out of date"),
             privacy_audit.CHECKED: ("Всё проверено, проблем нет", "Everything checked, no problems"),
             privacy_audit.NOT_RUN: ("Проверка ещё не проводилась", "Not checked yet")}
ROLE = Qt.ItemDataRole.UserRole
SORT = Qt.ItemDataRole.UserRole + 1
INTERVALS = ((0, ("Только вручную", "Manual only")), (6, ("Каждые 6 часов", "Every 6 hours")),
             (24, ("Раз в день", "Once a day")), (168, ("Раз в неделю", "Once a week")))
EVENT_KINDS = (("", ("Все события", "All events")), ("file", ("Файлы", "Files")), ("open", ("Открытые файлы", "Open files")),
               ("process", ("Процессы", "Processes")), ("registry", ("Реестр", "Registry")),
               ("autostart", ("Автозагрузка", "Startup")), ("service", ("Службы", "Services")),
               ("network", ("Сеть", "Network")))


def when(stamp):
    return time.strftime("%d.%m.%Y %H:%M", time.localtime(stamp)) if stamp else ""


def day(stamp):
    return time.strftime("%d.%m.%Y", time.localtime(stamp)) if stamp else ""


def clear(layout):
    while layout.count():
        item = layout.takeAt(0)
        if item.widget() is not None:
            item.widget().hide()
            item.widget().deleteLater()
        elif item.layout() is not None:
            clear(item.layout())


class Row(QTreeWidgetItem):
    """A tree row that sorts by the raw value stored under SORT (sizes and times sort as numbers)."""

    def __lt__(self, other):
        column = self.treeWidget().sortColumn() if self.treeWidget() else 0
        mine, theirs = self.data(column, SORT), other.data(column, SORT)
        if mine is not None and theirs is not None:
            return mine < theirs
        return self.text(column).casefold() < other.text(column).casefold()


def tree(columns, stretch=0):
    widget = QTreeWidget(objectName="appTree")
    widget.setColumnCount(len(columns))
    widget.setHeaderLabels(columns)
    widget.setUniformRowHeights(True)
    widget.setSortingEnabled(True)
    widget.setFrameShape(QFrame.Shape.NoFrame)
    header = widget.header()
    header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    for index in range(len(columns)):
        header.setSectionResizeMode(index, QHeaderView.ResizeMode.Stretch if index == stretch
                                    else QHeaderView.ResizeMode.ResizeToContents)
    return widget


def scroll_list(spacing=8):
    scroll = QScrollArea(widgetResizable=True)
    scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    listing = QWidget(objectName="list")
    rows = QVBoxLayout(listing)
    rows.setContentsMargins(0, 0, px(6), px(12))
    rows.setSpacing(px(spacing))
    scroll.setWidget(listing)
    return scroll, rows


def card(name="group", margins=(16, 14, 16, 14), spacing=6):
    frame = QFrame(objectName=name)
    column = QVBoxLayout(frame)
    column.setContentsMargins(*(px(value) for value in margins))
    column.setSpacing(px(spacing))
    return frame, column


def heading(text):
    """A section heading, spaced from what is above it by the stylesheet."""
    row = QHBoxLayout()
    row.setContentsMargins(0, 0, 0, 0)
    row.addWidget(label(text, "section"))
    row.addStretch()
    return row


def line():
    return QFrame(objectName="groupLine")


def properties(pairs):
    """Label / value pairs in two aligned columns."""
    grid = QGridLayout()
    grid.setHorizontalSpacing(px(14))
    grid.setVerticalSpacing(px(4))
    for index, (name, value) in enumerate(pairs):
        grid.addWidget(label(name, "desc"), index, 0, Qt.AlignmentFlag.AlignTop)
        text = wrapped(value, "")
        text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        grid.addWidget(text, index, 1)
    grid.setColumnStretch(1, 1)
    return grid


def overall(states):
    """The worst state among the areas that were checked."""
    ran = [state for state in states.values() if state != privacy_audit.NOT_RUN]
    if not ran:
        return privacy_audit.NOT_RUN
    return min(ran, key=STATE_ORDER.index)


def note(text):
    widget = wrapped(text, "desc")
    widget.setContentsMargins(px(4), px(4), px(4), 0)
    return widget


class PrivacyCenter(QWidget):
    def __init__(self, window):
        super().__init__(objectName="list")
        self.window = window
        self.groups = None
        self.matcher = None
        self.findings = []
        self.summary = privacy_audit.last_summary()
        self.monitor = None
        self.sampling = False
        self.working = False
        self.cancel = threading.Event()
        self.logged = 0
        self.automation_open = False
        self.filter_text, self.filter_level = "", ""
        box = QVBoxLayout(self)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(px(10))
        tabs = QHBoxLayout()
        tabs.setSpacing(px(18))
        self.stack = QStackedWidget()
        group = QButtonGroup(self)
        self.tabs = []
        for index, (ru, en) in enumerate((("Сводка", "Overview"), ("Приложения", "Apps"), ("Наблюдение", "Watching"),
                                          ("Изменения", "Changes"))):
            button = QPushButton(tr(ru, en), objectName="tab")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            group.addButton(button)
            button.clicked.connect(lambda _checked=False, index=index: self.show_tab(index))
            tabs.addWidget(button)
            self.tabs.append(button)
        tabs.addStretch()
        self.status_line = label("", "desc")
        if hasattr(window, "open_privacy"):   # the window's navigation shows the parts as pages
            for button in self.tabs:
                button.hide()
        tabs.addWidget(self.status_line)
        self.cancel_button = QPushButton(tr("Отменить", "Cancel"), objectName="quiet")
        self.cancel_button.clicked.connect(self.cancel.set)
        self.cancel_button.hide()
        tabs.addWidget(self.cancel_button)
        box.addLayout(tabs)
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.hide()
        box.addWidget(self.progress)
        for builder in (self.overview_tab, self.apps_tab, self.watch_tab, self.changes_tab):
            page = QWidget(objectName="list")
            builder(page)
            self.stack.addWidget(page)
        box.addWidget(self.stack, 1)
        self.timer = QTimer(self, interval=2000)
        self.timer.timeout.connect(self.sample)
        self.background = QTimer(self, interval=10 * 60 * 1000)
        self.background.timeout.connect(self.background_round)
        if privacy_audit.settings()["interval_hours"]:
            self.background.start()
        self.show_part(0)
        self.show_findings()

    def show_tab(self, index):
        """Open a part. In the main window each part lives on its own page, so ask the window to go there."""
        go = getattr(self.window, "open_privacy", None)
        if go is not None:
            go(index)
        else:
            self.show_part(index)

    def show_part(self, index):
        self.tabs[index].setChecked(True)
        self.stack.setCurrentIndex(index)
        if index == 3:
            self.refresh_changes()

    # ------------------------------------------------------------ shared job runner

    def busy(self):
        if self.working:
            alert(self.window, tr("Приватность", "Privacy"), tr("Яйцегейт ещё занят прошлым делом. Подождите немного.",
                                                                 "Yaytsegate is still busy with the previous task. "
                                                                 "Wait a little."))
        return self.working

    def sync_audit_button(self):
        button = getattr(self, "audit_button", None)
        if button is None or not shiboken6.isValid(button):
            return
        button.setEnabled(not self.working)
        if self.working:
            button.setText(self.job_text)
        else:
            button.setText(tr("Проверить снова", "Check again") if self.findings else tr("Проверить", "Check"))

    def start(self, work, finished, text, cancellable=True):
        """Run a long job with the shared progress bar and Cancel button."""
        if self.working:
            return
        self.working = True
        self.job_text = text
        self.sync_audit_button()
        self.progress_at = 0
        self.cancel.clear()
        self.progress.setRange(0, 0)
        self.progress.show()
        self.cancel_button.setVisible(cancellable)
        self.status_line.setText(text)

        def done(result, error):
            self.working = False
            self.sync_audit_button()
            self.progress.hide()
            self.cancel_button.hide()
            self.status_line.setText("")
            if isinstance(error, app_cleanup.Cancelled) or (error and "Cancelled" in type(error).__name__):
                self.status_line.setText(tr("Отменено.", "Cancelled."))
                return
            finished(result, error)
        try:
            run_task(self, work, done)
        except RuntimeError as error:
            if self.working:
                done(None, error)
            else:
                raise

    def report_progress(self, step, total, text=""):
        now = time.monotonic()
        if total != step and now - getattr(self, "progress_at", 0) < .05:
            return
        self.progress_at = now
        def show():
            if not self.working or self.cancel.is_set():
                return
            if total:
                self.progress.setRange(0, int(total))
                self.progress.setValue(min(int(step), int(total)))
            if text:
                self.status_line.setText(str(text)[:90])
        QTimer.singleShot(0, self, show)

    # ------------------------------------------------------------ overview

    def overview_tab(self, page):
        box = QVBoxLayout(page)
        box.setContentsMargins(0, 0, 0, 0)
        scroll, self.overview_rows = scroll_list(spacing=0)
        box.addWidget(scroll, 1)

    def summary_head(self):
        """Level one: the result of the last check, when it ran and the one main action. Nothing else."""
        holder = QWidget(objectName="list")
        holder.setObjectName("card")
        holder.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        top = QHBoxLayout(holder)
        top.setContentsMargins(px(28), px(26), px(28), px(26))
        top.setSpacing(px(24))
        states = (self.summary or {}).get("states", {})
        state = overall(states)
        if self.summary and privacy_audit.stale(self.summary):
            state = privacy_audit.STALE
        from ui.components import EggArt
        mood = "worried" if state == privacy_audit.PROBLEM else "happy" if state == privacy_audit.CHECKED else "calm"
        top.addWidget(EggArt(mood, px(72)), 0, Qt.AlignmentFlag.AlignTop)
        text = QVBoxLayout()
        text.setSpacing(px(6))
        title = label(tr(*HEADLINES[state]), "heroTitle")
        title.setWordWrap(True)
        text.addWidget(title)
        text.addWidget(wrapped(self.summary_line(state), "desc"))
        actions = QHBoxLayout()
        actions.setContentsMargins(0, px(12), 0, 0)
        actions.setSpacing(px(10))
        quick = self.quick_fixes()
        if quick:
            fix = QPushButton(tr("Исправить всё", "Fix everything"), objectName="primary")
            fix.setCursor(Qt.CursorShape.PointingHandCursor)
            fix.clicked.connect(self.fix_everything)
            actions.addWidget(fix)
        button = QPushButton(tr("Проверить снова", "Check again") if self.findings else tr("Проверить", "Check"),
                             objectName="" if quick else "primary")
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.audit_button = button
        self.sync_audit_button()
        button.clicked.connect(lambda: self.run_audit())
        actions.addWidget(button)
        actions.addWidget(more_button(self.summary_menu, tr("Другие действия", "More actions")))
        actions.addStretch()
        text.addLayout(actions)
        top.addLayout(text, 1)
        return holder

    def summary_line(self, state):
        if not self.summary:
            return tr("Яйцегейт посмотрит, что отправляет Windows, кому доступны камера и микрофон и что запускается "
                      "вместе с ней. Пять секунд. Менять ничего не будет.",
                      "Yaytsegate looks at what Windows sends, who can use the camera and microphone and what starts "
                      "with it. Five seconds. It changes nothing.")
        counts = self.counts()
        parts = [tr(f"Проверено {when(self.summary.get('at'))}", f"Checked {when(self.summary.get('at'))}")]
        if counts.get("high"):
            parts.append(tr(f"важных: {counts['high']}", f"important: {counts['high']}"))
        if counts.get("medium"):
            parts.append(tr(f"стоит исправить: {counts['medium']}", f"worth fixing: {counts['medium']}"))
        partial = sum(value in (privacy_audit.PARTIAL, privacy_audit.UNAVAILABLE, privacy_audit.ERROR)
                      for value in (self.summary.get("states") or {}).values())
        if partial:
            parts.append(tr(f"не полностью проверено: {partial}", f"not fully checked: {partial}"))
        if state == privacy_audit.STALE:
            parts.append(tr("проверьте заново", "check again"))
        return " · ".join(parts)

    def quick_fixes(self):
        """Findings closed with one press: ordinary settings of this user, each can be undone in «История»."""
        return [item for item in self.findings if item.fix is not None and item.level != "ok"
                and item.id.startswith(("telemetry.", "network.change.", "screen.clipboard"))
                and item.id not in ("network.change.roots", "network.change.firewall")]

    def fix_everything(self):
        fixes = self.quick_fixes()

        def work():
            for finding in fixes:
                finding.fix()

        def done(_result, error):
            if error:
                alert(self.window, tr("Исправлено не всё", "Not everything is fixed"), str(error))
            self.run_audit()
        run_task(self, work, done)

    def counts(self):
        if self.findings:
            return {level: sum(item.level == level and not privacy_audit.failed(item) for item in self.findings)
                    for level in privacy_audit.LEVELS}
        return (self.summary or {}).get("counts", {})

    def summary_menu(self):
        return [(tr("Проверить вместе с данными программ (около минуты)",
                    "Check including app data (about a minute)"), lambda: self.run_audit(deep=True)),
                (tr("Сохранить отчёт…", "Save report…"), self.export_audit, bool(self.findings))]

    def protection_line(self):
        """Yaytsegate's own protection in one calm row, with a way to its settings on the Protection page."""
        try:
            import protection_status
            items = [item for item in protection_status.collect(getattr(self.window, "data", {}) or {})
                     if item.group in ("vpn", "guard")]
        except Exception:  # the window snapshot may not be ready yet
            return None
        if not items:
            return None
        doubtful = [item for item in items if item.state not in (protection_status.ON, protection_status.OFF)]
        off = [item for item in items if item.state == protection_status.OFF]
        on = len(items) - len(doubtful) - len(off)
        if doubtful:
            text, tone = tr("Не удалось подтвердить: ", "Could not confirm: ") + ", ".join(
                item.title for item in doubtful), "warn"
        elif off:
            text, tone = tr(f"Включено {on} из {len(items)}. Выключено: ", f"{on} of {len(items)} on. Off: ") + \
                ", ".join(item.title for item in off), None
        else:
            text, tone = tr("Всё, что вы выбрали, включено", "Everything you chose is on"), None
        go = QPushButton(tr("Открыть", "Open"), objectName="quiet")
        go.setCursor(Qt.CursorShape.PointingHandCursor)
        go.clicked.connect(lambda: self.open_window_page((1, 2)))
        return status_row(tr("Защита Яйцегейта", "Yaytsegate protection"), text, go, tone=tone)

    def open_window_page(self, index):
        select = getattr(self.window, "select_page", None)
        if select is not None:
            select(index)

    def show_findings(self):
        clear(self.overview_rows)
        rows = self.overview_rows
        rows.addWidget(self.summary_head())
        holder = QWidget(objectName="list")
        self.findings_box = QVBoxLayout(holder)
        self.findings_box.setContentsMargins(0, 0, 0, 0)
        self.findings_box.setSpacing(0)
        self.search_holder = QWidget(objectName="list")
        search = QHBoxLayout(self.search_holder)
        search.setContentsMargins(0, px(20), 0, 0)
        self.finding_filter = SearchField(tr("Поиск по замечаниям", "Search findings"))
        self.finding_filter.setText(self.filter_text)
        self.finding_filter.textChanged.connect(self.filter_changed)
        search.addWidget(self.finding_filter, 1)
        # Search only helps a long list: with a few findings it would just take space.
        self.search_holder.setVisible(len([item for item in self.findings if item.level != "ok"]) > 8)
        rows.addWidget(self.search_holder)
        rows.addWidget(holder)
        if self.summary and not self.findings:
            rows.addWidget(note(tr(
                "Прошлые замечания Яйцегейт не хранит: в них бывают личные названия. Нажмите «Проверить», чтобы увидеть "
                "нынешние.",
                "Yaytsegate doesn't keep past findings: they may have personal names in them. Press Check to see the "
                "current ones.")))
        self.show_list()
        rows.addWidget(label(tr("Подробнее", "More"), "section"))
        more = Grouped()
        more.add(Disclosure(tr("Что проверено", "What was checked"), self.checked_note(), fill=self.fill_areas))
        protection = self.protection_line()
        if protection is not None:
            more.add(protection)
        more.add(self.background_row())
        restore = Disclosure(tr("Что возвращать без вопросов", "What to put back without asking"),
                             str(len(privacy_audit.settings()["auto_restore"])), fill=self.fill_restore,
                             opened=self.automation_open)
        restore.toggled.connect(lambda opened: setattr(self, "automation_open", opened))
        more.add(restore)
        rows.addWidget(more)
        rows.addStretch()

    def checked_note(self):
        states = (self.summary or {}).get("states", {})
        if not states:
            return tr("ещё не проверялось", "not checked yet")
        good = sum(value == privacy_audit.CHECKED for value in states.values())
        return tr(f"без замечаний {good} из {len(states)}", f"{good} of {len(states)} without findings")

    def fill_areas(self, body):
        """Level two: each area with its honest state; only states that ask for something are coloured."""
        states = (self.summary or {}).get("states", {})
        for index, (area, words) in enumerate(privacy_audit.AREAS.items()):
            value = states.get(area, privacy_audit.NOT_RUN)
            row = QWidget(objectName="list")
            line_box = QHBoxLayout(row)
            line_box.setContentsMargins(px(2), px(10), px(6), px(10))
            line_box.setSpacing(px(12))
            line_box.addWidget(wrapped(tr(*words), ""), 1)
            word = label(tr(*privacy_audit.STATES[value]), "desc")
            if value in TONES:
                word.setStyleSheet(f"color: {C[TONES[value]]};")
            line_box.addWidget(word, 0, Qt.AlignmentFlag.AlignTop)
            if index:
                body.addWidget(line())
            body.addWidget(row)

    def background_row(self):
        """Background checks as an ordinary setting, with the honest answer whether they really run."""
        options = privacy_audit.settings()
        interval = Select()
        for hours, words in INTERVALS:
            interval.addItem(tr(*words), hours)
        interval.setCurrentIndex(max(0, interval.findData(options["interval_hours"])))
        row = status_row(tr("Проверка в фоне", "Background checks"), self.background_note(), interval,
                         tone=self.background_tone())

        def chosen(_index):
            hours = interval.currentData()
            privacy_audit.save_settings(interval_hours=hours)
            self.background.start() if hours else self.background.stop()
            describe(row, self.background_note())
        interval.activated.connect(chosen)
        return row

    def background_tone(self):
        status = privacy_audit.watch_status()
        return "warn" if privacy_audit.settings()["interval_hours"] and status.get("result") == "error" else None

    def background_note(self):
        options = privacy_audit.settings()
        if not options["interval_hours"]:
            return tr("Выключена. Яйцегейт проверяет, только когда вы нажимаете «Проверить».",
                      "Off. Yaytsegate checks only when you press Check.")
        status = privacy_audit.watch_status()
        if status.get("result") == "error":
            return tr(f"Проверка {when(status.get('ran'))} не удалась: {status.get('error')}",
                      f"The check {when(status.get('ran'))} failed: {status.get('error')}")
        if privacy_audit.background_active():
            ran = status.get("ran")
            tail = tr(f" Последняя: {when(ran)}.", f" Last one: {when(ran)}.") if ran else ""
            return tr("Яйцегейт проверяет и с закрытым окном. О важном сообщит, сам ничего не удалит.",
                      "Yaytsegate checks with the window closed too. It tells you what matters and deletes nothing "
                      "itself.") + tail
        return tr("Фоновая часть Яйцегейта пока не отвечает. Проверки идут, только пока открыто это окно.",
                  "Yaytsegate's background part doesn't answer yet. Checks run only while this window is open.")

    def fill_restore(self, body):
        body.addWidget(wrapped(tr("Обновления Windows иногда включают настройки обратно. Отмеченные Яйцегейт "
                                  "выключит сам, об остальных только сообщит.",
                                  "Windows updates sometimes turn settings back on. Yaytsegate turns off the ticked "
                                  "ones itself and only tells you about the rest."), "desc"))
        body.addSpacing(px(8))
        options = privacy_audit.settings()
        for ident, title, *_rest in privacy_audit.telemetry_rows():
            tick = QCheckBox(title)
            tick.setChecked(ident in options["auto_restore"])

            def toggled(on, ident=ident):
                wanted = set(privacy_audit.settings()["auto_restore"])
                wanted = wanted | {ident} if on else wanted - {ident}
                privacy_audit.save_settings(auto_restore=sorted(wanted))
            tick.toggled.connect(toggled)
            body.addWidget(tick)
            body.addSpacing(px(6))

    def filter_changed(self, *_):
        self.filter_text = self.finding_filter.text()
        self.show_list()

    def show_list(self):
        """Findings grouped by importance. Important and worth-fixing groups are open; "for information" and
        "fine" are folded, and checks that could not run get their own group, never mixed with "fine"."""
        clear(self.findings_box)
        text = self.filter_text.casefold().strip()
        groups = [("failed", (tr("Проверено не полностью", "Not fully checked")),
                   [item for item in self.findings if privacy_audit.failed(item)])]
        for level in privacy_audit.LEVELS:
            groups.append((level, tr(*LEVEL_WORDS[level]),
                           [item for item in self.findings if item.level == level and not privacy_audit.failed(item)]))
        order = ["high", "medium", "failed", "low", "ok"]
        groups.sort(key=lambda group: order.index(group[0]))
        shown, appeared, folded = 0, [], None
        for level, title, items in groups:
            items = [item for item in items if not text or any(
                text in part.casefold() for part in (item.title, item.details, *[entry.name for entry in item.entries]))]
            if not items:
                continue
            shown += len(items)
            if level in ("high", "medium"):
                self.findings_box.addLayout(heading(title))
                block = Grouped()
                made = [self.finding_row(finding) for finding in items]
                for row in made:
                    block.add(row)
                self.findings_box.addWidget(block)
                self.findings_box.addSpacing(px(14))
                appeared.extend(made)
            else:
                def fill(body, items=items):
                    for index, finding in enumerate(items):
                        if index:
                            body.addWidget(line())
                        body.addWidget(self.finding_row(finding))
                if folded is None:
                    folded = Grouped()
                    self.findings_box.addSpacing(px(8))
                    self.findings_box.addWidget(folded)
                folded.add(Disclosure(title, str(len(items)), fill=fill, opened=bool(text), indent=0))
        from ui import motion
        motion.stagger(appeared)      # results arrive one after another, in their real order of importance
        if self.findings and not shown:
            self.findings_box.addWidget(note(tr("Ничего не нашлось.", "Nothing found.")))
        elif self.findings and not any(item.level in ("high", "medium") and not privacy_audit.failed(item)
                                       for item in self.findings):
            self.findings_box.insertWidget(0, note(tr("Ничего важного не найдено.", "Nothing important found.")))

    def finding_row(self, finding):
        """A compact row: title, one-line explanation and the main action. Impact, advice and the full list of
        objects open under "Подробнее"."""
        row = QWidget(objectName="setRow")
        column = QVBoxLayout(row)
        column.setContentsMargins(0, px(16), 0, px(16))
        column.setSpacing(px(2))
        top = QHBoxLayout()
        top.setSpacing(px(12))
        text = QVBoxLayout()
        text.setSpacing(px(4))
        text.addWidget(wrapped(finding.title, "setLabel"))
        area = tr(*privacy_audit.AREAS.get(finding.area, (finding.area, finding.area)))
        summary = finding.details if finding.details and finding.details != finding.title else ""
        brief = wrapped(f"{area} · {summary}" if summary else area, "desc")
        text.addWidget(brief)
        top.addLayout(text, 1)
        if finding.fix is not None:
            fix = QPushButton(finding.fix_label or tr("Исправить", "Fix"),
                              objectName="primary" if finding.level == "high" else "action")
            fix.setCursor(Qt.CursorShape.PointingHandCursor)
            fix.clicked.connect(lambda: self.apply_fix(finding, fix))
            top.addWidget(fix, 0, Qt.AlignmentFlag.AlignTop)
        elif finding.open_uri:
            opener = QPushButton(tr("Открыть настройку", "Open setting"), objectName="action")
            opener.setCursor(Qt.CursorShape.PointingHandCursor)
            opener.clicked.connect(lambda: os.startfile(finding.open_uri))
            top.addWidget(opener, 0, Qt.AlignmentFlag.AlignTop)
        column.addLayout(top)
        extra = finding.impact or finding.advice or finding.entries or (finding.fix is not None and finding.open_uri)
        if extra:
            closed = tr("Подробнее", "Details") + (f" · {len(finding.entries)}" if finding.entries else "")
            toggle = QPushButton(closed, objectName="link")
            toggle.setCursor(Qt.CursorShape.PointingHandCursor)
            holder = QWidget(objectName="list")
            body = QVBoxLayout(holder)
            body.setContentsMargins(0, px(4), 0, 0)
            body.setSpacing(px(9))
            holder.hide()

            def expand():
                if not body.count():
                    for name, value in ((tr("Чем грозит", "Impact"), finding.impact),
                                        (tr("Что сделать", "What to do"), finding.advice)):
                        if value:
                            body.addWidget(wrapped(f"{name}: {value}", "desc"))
                    if finding.fix is not None and finding.open_uri:
                        opener = QPushButton(tr("Открыть настройку Windows", "Open the Windows setting"),
                                             objectName="quiet")
                        opener.clicked.connect(lambda: os.startfile(finding.open_uri))
                        body.addWidget(opener, 0, Qt.AlignmentFlag.AlignLeft)
                    for index, entry in enumerate(finding.entries[:400]):
                        body.addWidget(line() if index else QWidget())
                        body.addWidget(self.entry_row(entry))
                    if len(finding.entries) > 400:
                        body.addWidget(note(tr(f"И ещё {len(finding.entries) - 400}", f"And {len(finding.entries) - 400} more")))
                holder.setVisible(not holder.isVisible())
                toggle.setText(tr("Скрыть", "Hide") if holder.isVisible() else closed)
            toggle.clicked.connect(expand)
            column.addSpacing(px(4))
            column.addWidget(toggle, 0, Qt.AlignmentFlag.AlignLeft)
            column.addWidget(holder)
        return row

    def entry_row(self, entry):
        row = QWidget(objectName="list")
        box = QHBoxLayout(row)
        box.setContentsMargins(px(14), px(9), px(4), px(9))
        box.setSpacing(px(10))
        text = QVBoxLayout()
        text.setSpacing(px(4))
        text.addWidget(wrapped(entry.name, ""))
        if entry.detail:
            detail = wrapped(entry.detail, "desc")
            detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            text.addWidget(detail)
        box.addLayout(text, 1)
        if entry.on is not None:
            switch = Switch()
            switch.setChecked(bool(entry.on))
            switch.setEnabled(entry.toggle is not None)
            switch.setToolTip(entry.note)

            def flip(checked, switch=switch):
                def done(_result, error):
                    if error:
                        switch.setChecked(not checked)
                        alert(self.window, entry.name, str(error))
                    else:
                        entry.on = bool(checked)
                run_task(self, lambda: entry.toggle(bool(checked)), done)
            switch.clicked.connect(flip)
            box.addWidget(switch, 0, Qt.AlignmentFlag.AlignVCenter)
        elif entry.note:
            hint = wrapped(entry.note, "desc")
            hint.setStyleSheet(f"color: {C['text3']};")
            text.addWidget(hint)
        return row

    def apply_fix(self, finding, button):
        button.setEnabled(False)

        def done(_result, error):
            if error:
                button.setEnabled(True)
                alert(self.window, finding.title, str(error))
                return
            button.setText(tr("Готово", "Done"))
        run_task(self, finding.fix, done)

    def run_audit(self, deep=False):
        if self.working:
            return
        cancel = self.cancel

        def work():
            groups, matcher = self.groups, self.matcher
            if deep and groups is None:
                groups, matcher = app_cleanup.scan(self.report_progress, cancel=cancel)
            if matcher is None:
                matcher = app_cleanup.Matcher(app_cleanup.installed_apps(app_cleanup.default_places()))
            return groups, matcher, privacy_audit.run(self.report_progress, groups, matcher, cancel)

        def finished(result, error):
            if isinstance(error, privacy_audit.Busy):
                alert(self.window, tr("Аудит", "Audit"), str(error))
                return
            if error:  # the page shows what really happened, not the old result as if it were new
                alert(self.window, tr("Аудит", "Audit"), tr("Проверка завершилась ошибкой: ", "The check failed: ") +
                      str(error))
                return
            groups, self.matcher, (findings, summary) = result
            if summary.get("cancelled"):
                self.status_line.setText(tr("Вы остановили проверку. Здесь прошлый результат.",
                                            "You stopped the check. This is the previous result."))
                return
            self.findings, self.summary = findings, summary
            if groups is not None and self.groups is None:
                self.groups = groups
                self.fill_tree()
            self.show_findings()
        self.start(work, finished, tr("Проверяю Windows…", "Checking Windows…"))

    def first_look(self):
        if shiboken6.isValid(self) and self.isVisible() and self.stack.currentIndex() == 0 and not self.working and not self.findings:
            self.run_audit()

    def background_round(self):
        """The window's own timer, only while the background service has not confirmed it runs the checks
        (core_tasks.privacy-watch). The audit lock and the interval keep the two from ever doubling up."""
        options = privacy_audit.settings()
        last = (privacy_audit.last_summary() or {}).get("at", 0)
        if (self.working or privacy_audit.background_active() or not options["interval_hours"]
                or time.time() - last < options["interval_hours"] * 3600):
            return
        notes = []

        def done(result, error):
            if not error:
                self.findings, self.summary = result
                self.show_findings()
            import core_tasks
            for title, text in notes:
                core_tasks.tray_notice(title, text)
        self.start(lambda: privacy_audit.watch_tick(lambda title, text: notes.append((title, text))), done,
                   tr("Проверяю Windows…", "Checking Windows…"), cancellable=False)

    def export_audit(self):
        if not self.findings:
            alert(self.window, tr("Экспорт", "Export"), tr("Сначала нажмите «Проверить».", "Press Check first."))
            return
        path, _ = QFileDialog.getSaveFileName(self, tr("Сохранить отчёт", "Save report"), "privacy-report.txt",
                                              "Text (*.txt)")
        if path:
            privacy_audit.export(path, self.findings, self.summary)

    # ------------------------------------------------------------ apps

    def apps_tab(self, page):
        box = QVBoxLayout(page)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(px(8))
        self.apps_stack = QStackedWidget()
        scan = QPushButton(tr("Найти данные программ", "Find app data"), objectName="primary")
        scan.setCursor(Qt.CursorShape.PointingHandCursor)
        scan.clicked.connect(self.run_scan)
        self.apps_stack.addWidget(empty_state(
            tr("Яйцегейт ещё не искал данные программ", "Yaytsegate hasn't looked for program data yet"),
            tr("Поиск займёт около минуты. Перед удалением Яйцегейт покажет список. Ваши проекты, входы и ключи он "
               "не тронет.",
               "The search takes about a minute. Yaytsegate shows the list before deleting. It won't touch your "
               "projects, sign-ins and keys."), scan))
        from ui.catalog import Catalog, Passport
        self.catalog = Catalog()
        self.catalog.chosen.connect(self.open_passport)
        self.catalog.expert.connect(lambda: (self.ensure_tree(), self.apps_stack.setCurrentIndex(3)))
        self.apps_stack.addWidget(self.catalog)
        self.passport = Passport(self)
        self.passport.back.connect(lambda: self.apps_stack.setCurrentIndex(1))
        self.apps_stack.addWidget(self.passport)
        from ui.accounts import AccountsView
        self.accounts_view = AccountsView()
        self.accounts_view.back.connect(lambda: self.apps_stack.setCurrentIndex(1))
        self.catalog.accounts.connect(lambda: self.apps_stack.setCurrentIndex(4))
        self.passport.accounts.connect(lambda: self.apps_stack.setCurrentIndex(4))
        found = QWidget(objectName="list")
        column = QVBoxLayout(found)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(px(8))
        head = QHBoxLayout()
        head.setSpacing(px(8))
        from ui import icons as line_icons
        to_catalog = QPushButton(line_icons.qicon("back", C["blue"], 16), tr("Каталог", "Catalogue"), objectName="quiet")
        to_catalog.setCursor(Qt.CursorShape.PointingHandCursor)
        to_catalog.clicked.connect(lambda: self.apps_stack.setCurrentIndex(1))
        head.addWidget(to_catalog)
        self.filter = SearchField(tr("Программа, папка или файл", "App, folder or file"))
        self.filter.textChanged.connect(self.apply_filter)
        head.addWidget(self.filter, 1)
        self.family_filter = Select()
        self.family_filter.addItem(tr("Все виды данных", "All kinds"), "")
        for family, words in app_cleanup.FAMILIES.items():
            self.family_filter.addItem(tr(*words), family)
        self.family_filter.activated.connect(lambda _index: self.apply_filter(self.filter.text()))
        head.addWidget(self.family_filter)
        head.addWidget(more_button(lambda: [(tr("Найти заново", "Search again"), self.run_scan)]))
        column.addLayout(head)
        self.apps_status = wrapped("", "desc")
        self.apps_status.setContentsMargins(px(2), 0, 0, 0)
        column.addWidget(self.apps_status)
        self.apps_split = QSplitter(Qt.Orientation.Vertical)
        self.split_sized = False
        self.apps_split.setChildrenCollapsible(False)
        self.tree = tree([tr("Название", "Name"), tr("Вид", "Kind"), tr("Размер", "Size"),
                          tr("Очистка", "Cleanup")])
        self.tree.setMinimumWidth(px(320))
        self.tree.setMinimumHeight(px(150))
        self.tree.setTextElideMode(Qt.TextElideMode.ElideMiddle)  # both the start and the end of a name stay readable
        header = self.tree.header()
        for section, width in ((1, 150), (3, 128)):  # the name keeps the room; kind and cleanup are short words
            header.setSectionResizeMode(section, QHeaderView.ResizeMode.Interactive)
            header.resizeSection(section, px(width))
        self.tree.currentItemChanged.connect(lambda *_: self.show_details())
        self.apps_split.addWidget(self.tree)
        self.apps_split.addWidget(self.details_panel())
        self.apps_split.setStretchFactor(0, 3)
        self.apps_split.setStretchFactor(1, 2)
        column.addWidget(self.apps_split, 1)
        actions = QHBoxLayout()
        actions.setSpacing(px(6))
        safe = QPushButton(tr("Безопасная очистка", "Safe cleanup"), objectName="primary")
        safe.setToolTip(tr("Удалить кэш и временные файлы выбранной программы или всех",
                           "Delete the cache and temporary files of the chosen program or of all"))
        safe.clicked.connect(self.clean_safe)
        chosen = QPushButton(tr("Очистить отмеченное…", "Clean ticked…"), objectName="action")
        chosen.clicked.connect(self.clean_ticked)
        for button in (safe, chosen):
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            actions.addWidget(button)
        actions.addStretch()
        column.addLayout(actions)
        self.apps_stack.addWidget(found)
        self.apps_stack.addWidget(self.accounts_view)   # index 4
        box.addWidget(self.apps_stack, 1)

    def details_panel(self):
        """Everything about the chosen row in one scrolling column: what it is, the app's actions, the object's own
        action, properties and what deleting it changes. It reflows with the panel's width, never clips."""
        scroll = QScrollArea(widgetResizable=True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setMinimumWidth(px(260))
        scroll.setMinimumHeight(px(170))
        panel = QWidget(objectName="list")
        column = QVBoxLayout(panel)
        column.setContentsMargins(px(16), px(4), px(8), px(12))
        column.setSpacing(px(4))
        top = QHBoxLayout()
        top.setSpacing(px(6))
        self.profile_title = wrapped(tr("Выберите программу или строку", "Pick an app or a row"), "cardTitle")
        top.addWidget(self.profile_title, 1)
        self.watch_button = QPushButton(tr("Наблюдать", "Watch"), objectName="action")
        self.watch_button.setToolTip(tr("Увидеть, какие файлы она меняет и с кем связывается",
                                        "See which files it changes and whom it contacts"))
        self.watch_button.clicked.connect(self.watch_chosen)
        self.app_more = more_button(self.app_menu, tr("Действия с программой", "App actions"))
        for button in (self.watch_button, self.app_more):
            button.setEnabled(False)
            top.addWidget(button, 0, Qt.AlignmentFlag.AlignTop)
        column.addLayout(top)
        self.profile_path = wrapped(tr("Выберите программу: увидите, что она хранит, сколько это занимает и что будет, "
                                       "если удалить.", "Choose a program: you'll see what it keeps, how much space it "
                                                    "takes and what happens if you delete it."), "desc")
        self.profile_path.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        column.addWidget(self.profile_path)
        self.profile_rows = QVBoxLayout()
        self.profile_rows.setContentsMargins(0, px(10), 0, 0)
        self.profile_rows.setSpacing(px(8))
        column.addLayout(self.profile_rows)
        column.addStretch()
        scroll.setWidget(panel)
        self.app_tools = [self.watch_button, self.app_more]
        self.blocked_now = False
        return scroll

    def app_menu(self):
        group = self.chosen_group()
        exes = self.executables(group) if group else []
        return [(tr("Вернуть программе сеть", "Allow the app network") if self.blocked_now else
                 tr("Запретить программе сеть", "Keep the app off the network"), self.toggle_network, bool(exes)),
                (tr("Искать её данные на всех дисках", "Search all drives for its data"), self.search_drives),
                None,
                (tr("Сбросить программу…", "Reset the app…"), self.reset_app, bool(group and group.can_reset))]

    def showEvent(self, event):
        super().showEvent(event)
        self.adapt_apps()

    def adapt_apps(self):
        """Side panel on a wide page, a panel below the list on a narrow one."""
        if not hasattr(self, "apps_split") or not self.isVisible():
            return
        # The page column is capped near 900 px, where a side panel would squeeze the names; it is used only
        # on a page wide enough for both.
        wide = self.width() >= px(1100)
        wanted = Qt.Orientation.Horizontal if wide else Qt.Orientation.Vertical
        if self.apps_split.orientation() != wanted or not self.split_sized:
            self.apps_split.setOrientation(wanted)
            total = self.apps_split.width() if wide else self.apps_split.height()
            if total > px(200):
                self.split_sized = True
                self.apps_split.setSizes([total * 11 // 20, total * 9 // 20])

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.adapt_apps()

    def run_scan(self):
        if self.busy():
            return
        cancel = self.cancel

        def finished(result, error):
            if error:
                alert(self.window, tr("Приложения", "Apps"), str(error))
                return
            self.groups, self.matcher = result
            self.fill_tree()
        self.start(lambda: app_cleanup.scan(self.report_progress, cancel=cancel), finished,
                   tr("Ищу программы и их данные…", "Looking for apps and their data…"))

    @staticmethod
    def cleanup_word(item):
        if not item.deletable:
            return tr("не удаляется", "kept")
        if item.protected:
            return tr("защищено", "protected")
        return tr("безопасно", "safe") if item.safe else tr("с подтверждением", "ask first")

    def item_row(self, item):
        size = app_cleanup.size_text
        text = item.path.name or str(item.path)
        row = Row([text, item.family, size(item.size),
                   self.cleanup_word(item)])
        row.setData(2, SORT, item.size)
        row.setToolTip(0, f"{item.category.label}\n{item.path}")
        row.setToolTip(1, item.family + (tr(" · скрытый", " · hidden") if item.hidden else ""))
        row.setData(0, ROLE, item)
        for column in (1, 3):
            row.setForeground(column, Qt.GlobalColor.gray)
        if item.deletable:
            row.setFlags(row.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            row.setCheckState(0, Qt.CheckState.Checked if item.checked else Qt.CheckState.Unchecked)
        if item.protected or not item.deletable:
            row.setIcon(0, icon("lock", C["text3"]))
            row.setForeground(0, Qt.GlobalColor.gray)
        return row

    def open_passport(self, group):
        # A passport needs one group, not a tree of thousands of Qt rows.
        self.passport_group = group
        self.passport.show_group(group)
        self.apps_stack.setCurrentIndex(2)

    def fill_tree(self):
        """The catalogue now; the detailed tree (thousands of rows, rarely opened) when it is first needed."""
        if self.apps_stack.currentIndex() in (0, 2):
            self.apps_stack.setCurrentIndex(1)
        self.catalog.show_groups(self.groups)
        self.tree_dirty = True
        if self.apps_stack.currentIndex() == 3:
            self.ensure_tree()

    def ensure_tree(self):
        if not getattr(self, "tree_dirty", False):
            return
        self.tree_dirty = False
        self.tree.setSortingEnabled(False)
        self.tree.clear()
        size = app_cleanup.size_text
        total = 0
        bold = QFont(self.tree.font())
        bold.setWeight(QFont.Weight.DemiBold)
        for group in self.groups or []:
            top = Row([group.name, "" if group.installed else tr("не установлена", "not installed"), size(group.size),
                       size(group.cleanable) if group.cleanable else ""])
            top.setFont(0, bold)
            for column in (1, 3):
                top.setForeground(column, Qt.GlobalColor.gray)
            top.setData(2, SORT, group.size)
            top.setToolTip(0, "\n".join(map(str, group.folders)))
            top.setToolTip(3, tr("Можно безопасно освободить", "Safe to free"))
            top.setData(0, ROLE, group)
            top.setFlags(top.flags() | Qt.ItemFlag.ItemIsAutoTristate | Qt.ItemFlag.ItemIsUserCheckable)
            for item in group.items:
                top.addChild(self.item_row(item))
            total += group.cleanable
            self.tree.addTopLevelItem(top)
        self.tree.setSortingEnabled(True)
        self.tree.sortByColumn(2, Qt.SortOrder.DescendingOrder)
        items = sum(len(group.items) for group in self.groups or [])
        self.apps_status.setText(tr(f"Программ: {len(self.groups or [])} · папок с данными: {items} · можно "
                                    f"освободить: {size(total)}. То, что с замком, Яйцегейт не удалит.",
                                    f"Programs: {len(self.groups or [])} · data folders: {items} · can be freed: "
                                    f"{size(total)}. Yaytsegate won't delete what has a lock."))
        self.apply_filter(self.filter.text())
        self.adapt_apps()

    def apply_filter(self, text):
        text = text.casefold().strip()
        family = self.family_filter.currentData()
        for index in range(self.tree.topLevelItemCount()):
            top = self.tree.topLevelItem(index)
            group = top.data(0, ROLE)
            name_hit = not text or text in group.name.casefold() or any(text in str(folder).casefold()
                                                                         for folder in group.folders)
            visible = 0
            for row in range(top.childCount()):
                child = top.child(row)
                item = child.data(0, ROLE)
                hit = (name_hit or text in str(item.path).casefold()) and \
                    (not family or item.category.family == family)
                child.setHidden(not hit)
                visible += hit
            top.setHidden(not visible and not (name_hit and not family))

    def chosen_group(self):
        if self.apps_stack.currentIndex() == 2:
            return getattr(self, "passport_group", None)
        item = self.tree.currentItem()
        while item is not None and item.parent() is not None:
            item = item.parent()
        return item.data(0, ROLE) if item is not None else None

    def ticked(self):
        self.ensure_tree()
        found = []
        for index in range(self.tree.topLevelItemCount()):
            top = self.tree.topLevelItem(index)
            for row in range(top.childCount()):
                child = top.child(row)
                if not child.isHidden() and child.checkState(0) == Qt.CheckState.Checked:
                    found.append(child.data(0, ROLE))
        return found

    def show_details(self):
        current = self.tree.currentItem()
        if current is None:
            return
        data = current.data(0, ROLE)
        group = self.chosen_group()
        clear(self.profile_rows)
        if isinstance(data, app_cleanup.Item):
            category = data.category
            self.profile_title.setText(f"{group.name} — {category.label}")
            self.profile_path.setText(str(data.path))
            after = category.consequence
            if not data.deletable:
                after = tr("Яйцегейт это не удаляет: здесь могут быть ваши проекты.",
                           "Yaytsegate doesn't delete this: your projects may be here.")
            self.profile_rows.addWidget(wrapped(tr("После удаления: ", "After deleting: ") + after, ""))
            if data.deletable:
                remove = QPushButton(tr("Удалить этот объект…", "Delete this item…"),
                                     objectName="danger" if data.protected else "action")
                remove.setCursor(Qt.CursorShape.PointingHandCursor)
                remove.clicked.connect(lambda: self.clean_items([data], allow_protected=data.protected))
                self.profile_rows.addWidget(remove, 0, Qt.AlignmentFlag.AlignLeft)
            self.profile_rows.addSpacing(px(6))
            self.profile_rows.addLayout(properties([
                (tr("Вид данных", "Kind"), data.family + (tr(" · скрытый", " · hidden") if data.hidden else "")),
                (tr("Размер", "Size"), app_cleanup.size_text(data.size)),
                (tr("Очистка", "Cleanup"), self.cleanup_word(data)),
                (tr("Риск удаления", "Deletion risk"), tr(*app_cleanup.RISKS[category.risk])),
                (tr("Создано", "Created"), when(data.created) or "—"),
                (tr("Изменено", "Changed"), when(data.modified) or "—"),
                (tr("Принадлежность", "Ownership"), tr(*app_cleanup.CONFIDENCE[data.confidence]))]))
            if data.files:
                def fill(body, files=data.files):
                    text = wrapped("\n".join(files[:40]) + (f"\n… +{len(files) - 40}" if len(files) > 40 else ""),
                                   "desc")
                    text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                    body.addWidget(text)
                self.profile_rows.addWidget(Disclosure(tr("Файлы", "Files"), str(len(data.files)), fill=fill))
        elif group is not None:
            self.profile_title.setText(group.name)
            self.profile_path.setText("\n".join(map(str, group.folders)))
            self.profile_rows.addLayout(properties([
                (tr("Размер", "Size"), app_cleanup.size_text(group.size)),
                (tr("Безопасно освободить", "Safe to free"), app_cleanup.size_text(group.cleanable)),
                (tr("Мест с данными", "Data places"), str(len(group.items))),
                (tr("Принадлежность", "Ownership"), "—" if group.confidence == app_cleanup.UNKNOWN else
                 tr(*app_cleanup.CONFIDENCE[group.confidence])),
                (tr("Движки", "Engines"), ", ".join(sorted(group.engines)) or "—")]))
            sentences = app_monitor.profile(group)
            if sentences:
                def fill(body, sentences=sentences):
                    for sentence in sentences:
                        body.addWidget(wrapped("• " + sentence, "desc"))
                self.profile_rows.addWidget(Disclosure(tr("Что о ней известно", "What is known about it"),
                                                       str(len(sentences)), fill=fill))
            self.profile_rows.addWidget(self.passport_entry(group))
        for button in self.app_tools:
            button.setEnabled(group is not None)
        exes = self.executables(group) if group else []
        import firewall
        self.blocked_now = bool(exes) and all(firewall.is_blocked(exe) for exe in exes)
        if self.blocked_now:
            self.profile_rows.insertWidget(0, status_row(tr("Сеть запрещена", "Network blocked"), tr(
                "Вы закрыли этой программе интернет. Вернуть можно в меню «⋯».",
                "You closed the internet to this program. Bring it back in the “⋯” menu."), tone="warn"))

    def passport_entry(self, group):
        """The row that opens the passport card: a short promise and one button."""
        row = QFrame(objectName="card")
        row.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        line = QHBoxLayout(row)
        line.setContentsMargins(px(18), px(18), px(14), px(18))
        line.setSpacing(px(12))
        mark = QLabel()
        from ui import icons
        mark.setPixmap(icons.pixmap("eye", C["blue"], px(24)))
        line.addWidget(mark, 0, Qt.AlignmentFlag.AlignVCenter)
        words = QVBoxLayout()
        words.setSpacing(px(4))
        words.addWidget(label(tr("Паспорт программы", "App passport"), "setLabel"))
        words.addWidget(wrapped(tr("Посмотреть, что она записала о вас, и стереть",
                                   "See what it wrote about you and erase it"),
                                "desc"))
        line.addLayout(words, 1)
        open_it = QPushButton(tr("Открыть паспорт", "Open passport"), objectName="primary")
        open_it.setCursor(Qt.CursorShape.PointingHandCursor)
        open_it.clicked.connect(lambda: self.open_passport_card(group))
        line.addWidget(open_it, 0, Qt.AlignmentFlag.AlignVCenter)
        return row

    def open_passport_card(self, group):
        """The passport as its own card over the app; the search starts at once."""
        from interface import Dialog
        dialog = Dialog(self.window)
        dialog.setWindowTitle(tr("Паспорт программы", "App passport"))
        dialog.setMinimumWidth(px(620))
        dialog.resize(px(660), px(560))
        body = dialog.content()
        body.setContentsMargins(px(28), 0, px(28), px(24))
        body.addWidget(self.passport_block(group, dialog=dialog))
        dialog.exec()

    def passport_block(self, group, dialog=None):
        """The app's passport, laid out like a document: what it wrote about this computer and the person, one line
        per fact with a plain state, and what can be done about each: show it, erase it, forbid writing it."""
        import app_passport
        import write_lock
        from ui import catalog, icons, view_mode as glossary
        parent = dialog or self.window
        card = QWidget() if dialog else QFrame(objectName="card")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, dialog is None)
        column = QVBoxLayout(card)
        column.setContentsMargins(*((0, 0, 0, 0) if dialog else (px(20), px(16), px(20), px(16))))
        column.setSpacing(px(10))
        head = QHBoxLayout()
        head.setSpacing(px(12))
        picture = QLabel()
        picture.setPixmap(catalog.app_icon(group, 40))
        head.addWidget(picture, 0, Qt.AlignmentFlag.AlignTop)
        names = QVBoxLayout()
        names.setSpacing(0)
        kicker = label(tr("ПАСПОРТ ПРОГРАММЫ", "APP PASSPORT"), "caption")
        kicker.setStyleSheet(f"letter-spacing: 1.5px; color: {C['text3']};")
        names.addWidget(kicker)
        names.addWidget(wrapped(group.name, "heroTitle"))
        head.addLayout(names, 1)
        start = QPushButton(tr("Составить паспорт", "Make the passport"), objectName="primary")
        start.setCursor(Qt.CursorShape.PointingHandCursor)
        head.addWidget(start, 0, Qt.AlignmentFlag.AlignVCenter)
        column.addLayout(head)
        note = wrapped(tr("Яйцегейт поищет в папках программы ваше имя, имя компьютера, видеокарту и номера, по "
                          "которым вас можно узнать. Ничего не отправит.",
                          "Yaytsegate looks in the program's folders for your name, the computer's name, the "
                          "graphics card and numbers that identify you. It sends nothing."), "desc")
        column.addWidget(note)
        folders = list(group.folders)
        chips = {app_passport.FOUND: (tr("записано у программы", "kept by the app"), C["orange"]),
                 app_passport.NOT_FOUND: (tr("не записано", "not kept"), C["green"]),
                 app_passport.UNCHECKED: (tr("проверено не всё", "not fully checked"), C["text3"]),
                 "locked": (tr("запись запрещена", "writing forbidden"), C["green"])}

        def chip(state):
            text, ink = chips[state]
            tag = QLabel(text)
            tag.setStyleSheet(f"color: {ink}; font-size: 12px; font-weight: 600;")
            return tag

        def show_in_folder(path):
            subprocess.Popen(["explorer.exe", "/select,", str(path)])

        rules = app_cleanup.load_rules()

        def removable(fact):
            found = []
            for path in fact.files:
                kind = app_cleanup.classify(path, rules)
                if kind and app_cleanup.CATEGORIES[kind].deletable and not app_cleanup.CATEGORIES[kind].protected:
                    try:
                        size = Path(path).stat().st_size
                    except OSError:
                        continue
                    found.append(app_cleanup.Item(group.name, Path(path), kind, size, confidence=app_cleanup.CONFIRMED))
            return found

        def lockable(fact):
            return sorted({str(folder) for folder in (write_lock.lockable(path, rules) for path in fact.files)
                           if folder is not None})

        def erase_fact(fact, refresh):
            items = removable(fact)
            places = lockable(fact)
            kept = len(fact.files) - len(items)
            forbid = QCheckBox(tr("И не дать программе записать это снова", "And keep the program from writing "
                                                                                "it again"))
            forbid.setChecked(bool(places))
            details = tr(f"Удалятся журналы, кэш и отчёты, где это записано. Файлов: {len(items)}. Программа создаст "
                         f"их заново.", f"Logs, cache and reports that hold this are deleted. Files: "
                                                    f"{len(items)}. The program creates them again.")
            if kept:
                details += tr(f"Это есть ещё и в её настройках, файлов: {kept}. Без них программа сломается, поэтому "
                              f"Яйцегейт их оставит. Удалить и их можно кнопкой «Стереть всё».",
                              f"Its settings have this too, files: {kept}. The program breaks without them, so "
                              f"Yaytsegate keeps them. “Erase everything” deletes them as well.")
            if places:
                details += tr("\n\nПрограмма больше не сможет писать журналы и отчёты в эти папки: ",
                              "\n\nThe program can no longer write logs and reports to these folders: ") + \
                    ", ".join(Path(place).name for place in places) + tr(
                    ". Станет работать хуже — нажмите «Разрешить» здесь или верните всё в «Истории».",
                    ". If it works worse, press Allow here or bring it back in History.")
            if not confirm(parent, fact.title, tr(f"Стереть «{fact.title.lower()}» из {group.name}?",
                                                  f"Erase “{fact.title}” from {group.name}?"), details,
                           action=tr("Стереть", "Erase"), danger=True, extra=forbid if places else None):
                return
            lock = forbid.isChecked() and bool(places)

            def work():
                report = app_cleanup.clean(items) if items else None
                locked = [write_lock.lock(place, group.name) for place in places] if lock else []
                return report, locked

            def done(_result, error):
                if error:
                    alert(parent, fact.title, str(error))
                refresh(erased=not error)
            run_task(self, work, done)

        def allow(fact, refresh):
            import privacy_audit
            now = write_lock.active()

            def done(_result, error):
                if error:
                    alert(parent, fact.title, str(error))
                refresh()
            run_task(self, lambda: [privacy_audit.undo(now[place]) for place in lockable(fact) if place in now], done)

        def fact_row(fact):
            holder = QWidget()
            line = QHBoxLayout(holder)
            line.setContentsMargins(0, px(10), 0, px(10))
            line.setSpacing(px(8))
            words = QVBoxLayout()
            words.setSpacing(px(4))
            words.addWidget(wrapped(fact.title, "setLabel"))
            value = QHBoxLayout()
            value.setSpacing(px(6))
            shown = wrapped(fact.shown, "desc")
            shown.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            value.addWidget(shown)
            if fact.values:
                eye = QPushButton(objectName="icon")
                eye.setIcon(icons.qicon("eye", C["text2"], 14))
                eye.setToolTip(tr("Показать значение (только на экране)", "Show the value (on screen only)"))
                eye.setCheckable(True)
                eye.toggled.connect(lambda on, f=fact, s=shown: s.setText(
                    "\n".join(list({value.lower(): value for value in reversed(f.values[:3])}.values())[::-1]) if on
                    else f.shown))
                value.addWidget(eye, 0, Qt.AlignmentFlag.AlignTop)
            value.addStretch(1)
            words.addLayout(value)
            places = lockable(fact) if fact.files else []
            locked = bool(places) and all(write_lock.is_locked(place) for place in places)
            erased = getattr(fact, "erased", False)
            words.addWidget(chip("locked" if locked else fact.state))
            line.addLayout(words, 1)

            def refresh(erased=False):
                fact.erased = getattr(fact, "erased", False) or erased
                fresh = fact_row(fact)
                rows.replaceWidget(holder, fresh)
                holder.hide()
                holder.deleteLater()
                fresh.show()
            if fact.state == app_passport.FOUND and fact.files:
                where = QPushButton(tr("Показать", "Show"), objectName="quiet")
                where.setToolTip(tr(f"Открыть папку с файлом · файлов: {len(fact.files)}",
                                    f"Open the file's folder · files: {len(fact.files)}"))
                where.clicked.connect(lambda _c=False, f=fact: show_in_folder(f.files[0]))
                line.addWidget(where, 0, Qt.AlignmentFlag.AlignVCenter)
                if locked:
                    lift = QPushButton(tr("Разрешить", "Allow"))
                    lift.setToolTip(tr("Снять запрет записи", "Lift the writing ban"))
                    lift.clicked.connect(lambda _c=False, f=fact: allow(f, refresh))
                    line.addWidget(lift, 0, Qt.AlignmentFlag.AlignVCenter)
                else:
                    erase = QPushButton(tr("Стёрто", "Erased") if erased else tr("Стереть", "Erase"))
                    erase.setEnabled(not erased or bool(places))
                    if erased and places:
                        erase.setText(tr("Запретить", "Forbid"))
                    erase.clicked.connect(lambda _c=False, f=fact: erase_fact(f, refresh))
                    line.addWidget(erase, 0, Qt.AlignmentFlag.AlignVCenter)
            return holder

        sheet = QFrame(objectName="group")
        rows = QVBoxLayout(sheet)
        rows.setContentsMargins(px(14), px(4), px(10), px(4))
        rows.setSpacing(0)
        sheet.hide()
        column.addWidget(sheet)

        def show(result, error):
            start.setEnabled(True)
            if error:
                note.setText(str(error))
                return
            facts, complete = result
            start.hide()
            note.setText(app_passport.summary(facts) + ("" if complete else " " + tr(
                "Данных слишком много, поэтому Яйцегейт проверил не всё.", "There's too much data, so Yaytsegate didn't check "
                                                           "everything.")))
            for number, fact in enumerate(facts):
                if number:
                    rows.addWidget(QFrame(objectName="groupLine"))
                rows.addWidget(fact_row(fact))
            sheet.show()
            column.addWidget(wrapped(tr("Нажмите на глаз, чтобы увидеть значение. «Не записано»: в файлах программы "
                                        "этого не нашлось. «Запретить»: программа не сможет писать журналы и отчёты. "
                                        "Настройки закрыть нельзя, без них она сломается.",
                                        "Press the eye to see the value. “Not written”: it wasn't found in the "
                                        "program's files. “Forbid”: the program can't write logs and reports. "
                                        "Settings can't be closed, the program breaks without them."), "desc"))
            found = [fact for fact in facts if fact.files]
            if found and glossary.advanced():
                def fill(body, found=found):
                    for fact in found:
                        more = f"\n… +{len(fact.files) - 8}" if len(fact.files) > 8 else ""
                        text = wrapped(fact.title + ":\n" + "\n".join(fact.files[:8]) + more, "desc")
                        text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                        body.addWidget(text)
                column.addWidget(Disclosure(tr("Файлы", "Files"), str(sum(len(fact.files) for fact in found)),
                                            fill=fill))
            if group.can_reset:
                wipe = QPushButton(tr("Стереть всё, что программа знает обо мне", "Erase everything the app knows"),
                                   objectName="danger")
                wipe.setToolTip(tr("Удалятся все данные программы и вход в неё. Сначала Яйцегейт сделает копию.",
                                   "All the program's data and its sign-in are deleted. Yaytsegate makes a copy "
                                   "first."))

                def wipe_all():
                    if dialog is not None:
                        dialog.accept()
                    self.open_passport(group)
                    self.reset_app(forget=True)
                wipe.clicked.connect(wipe_all)
                column.addWidget(wipe, 0, Qt.AlignmentFlag.AlignLeft)

        def go():
            if not folders:
                note.setText(tr("У программы нет папок с данными.", "The app has no data folders."))
                return
            start.setEnabled(False)
            note.setText(tr("Ищу в её папках…", "Searching its folders…"))
            run_task(self, lambda: app_passport.scan(folders), show)
        start.clicked.connect(go)
        if dialog is not None:
            go()
        return card

    @staticmethod
    def executables(group):
        found = []
        for app in group.apps:
            for exe in app.exes:
                path = (app.folder / exe) if app.folder else None
                if path is not None and path.is_file():
                    found.append(str(path))
        return sorted(set(found))

    def describe_plan(self, chosen):
        size = app_cleanup.size_text
        lines = [f"• {family}: {size(amount)}" for family, amount in sorted(chosen.by_family.items(),
                                                                         key=lambda pair: -pair[1])]
        if chosen.refused:
            lines.append(tr(f"Яйцегейт не тронет: {len(chosen.refused)}. Это важные или чужие папки.",
                            f"Yaytsegate leaves alone: {len(chosen.refused)}. These folders are important or belong "
                            f"to others."))
        consequences = sorted({item.category.consequence for item in chosen.items})
        return "\n".join(lines + [""] + consequences[:6])

    def clean_items(self, items, allow_protected=False, title=None):
        if not items or self.busy():
            return
        chosen = app_cleanup.plan(items, allow_protected=allow_protected)
        if not chosen.items:
            alert(self.window, tr("Очистка", "Cleanup"), tr("Отмечено только то, что Яйцегейт не удаляет.",
                                                            "Only things Yaytsegate doesn't delete are ticked."))
            return
        protected = [item for item in chosen.items if item.protected]
        details = self.describe_plan(chosen) + "\n\n" + tr(
            "Закройте программы, чтобы удалилось всё: открытые файлы останутся. Остановить можно в любой момент.",
            "Close the programs to delete everything: open files stay. You can stop at any moment.")
        if not confirm(self.window, tr("Очистка", "Cleanup"),
                       title or tr(f"Удалить {app_cleanup.size_text(chosen.size)}?",
                                   f"Delete {app_cleanup.size_text(chosen.size)}?"), details,
                       action=tr("Удалить", "Delete"), danger=True, hold=3 if protected else 0):
            return
        cancel = self.cancel

        def finished(report, error):
            if error:
                alert(self.window, tr("Очистка", "Cleanup"), str(error))
                return
            text = tr(f"Освобождено {app_cleanup.size_text(report.freed)}, удалено файлов: {report.removed}.",
                      f"Freed {app_cleanup.size_text(report.freed)}, {report.removed} files deleted.")
            if report.locked:
                text += tr(f"\nНе удалилось, потому что открыто: {len(report.locked)}. Закройте программы и повторите.",
                           f"\nNot deleted because open: {len(report.locked)}. Close the programs and try again.")
            if report.denied:
                text += tr(f"\nWindows не дала удалить: {len(report.denied)}.", f"\nWindows didn't let it delete: "
                                                                 f"{len(report.denied)}.")
            if report.cancelled:
                text += tr("\nВы остановил удаление. Остальное на месте.", "\nYou stopped it. The rest is in place.")
            alert(self.window, tr("Очистка", "Cleanup"), text)
            affected = app_cleanup.update_totals(self.groups, report)
            self.tree_dirty = True
            self.catalog.update_sizes(self.groups or [], affected)
            if self.apps_stack.currentIndex() == 2:
                self.passport.show_group(self.passport_group)
            elif self.apps_stack.currentIndex() == 3:
                self.ensure_tree()
        self.start(lambda: app_cleanup.clean(chosen.items, self.report_progress, allow_protected=allow_protected,
                                             cancel=cancel), finished, tr("Очищаю…", "Cleaning…"))

    def clean_ticked(self):
        items = self.ticked()
        self.clean_items(items, allow_protected=any(item.protected for item in items))

    def clean_safe(self):
        if not self.groups:
            alert(self.window, tr("Очистка", "Cleanup"), tr("Сначала нажмите «Найти данные».", "Press Find data first."))
            return
        group = self.chosen_group()
        groups = [group] if group is not None else self.groups
        items = [item for group in groups for item in group.items if item.safe and item.checked]
        self.clean_items(items, title=tr("Удалить кэш и временные файлы", "Delete cache and temporary files") +
                         (f" «{group.name}»" if group else "") + "?")

    def search_drives(self):
        group = self.chosen_group()
        if group is None or self.matcher is None:
            alert(self.window, tr("Поиск", "Search"), tr("Сначала найдите программы и выберите одну.",
                                                        "Scan first and pick an app."))
            return
        if self.busy():
            return
        cancel = self.cancel

        def finished(result, error):
            if error:
                alert(self.window, tr("Поиск", "Search"), str(error))
                return
            folders, items = result
            known = {str(item.path) for item in group.items}
            group.items.extend(item for item in items if str(item.path) not in known)
            group.size = sum(item.size for item in group.items)
            self.fill_tree()
            alert(self.window, group.name,
                  tr(f"Нашлись папки в необычных местах: {len(folders)}. Они помечены «предположительно». Проверьте "
                     f"путь, прежде чем удалять.",
                     f"Folders found in unusual places: {len(folders)}. They're marked “probably”. Check the path "
                     f"before deleting.") + ("\n\n" + "\n".join(map(str, folders[:20])) if folders else ""))
        self.start(lambda: app_cleanup.search_everywhere(group, self.matcher, cancel=cancel,
                                                         progress=self.report_progress), finished,
                   tr("Ищу на всех дисках…", "Searching every drive…"))

    def reset_app(self, forget=False):
        group = self.chosen_group()
        if group is None or self.busy():
            return
        if not group.can_reset:
            alert(self.window, group.name, tr("Это данные самой Windows, сбросить их нельзя.",
                                              "This is Windows' own data, it can't be reset."))
            return
        keep = QCheckBox(tr("Сохранить вход, ключи и идентификаторы", "Keep sign-in, keys and identifiers"))
        keep.setChecked(not forget)
        folders = "\n".join(map(str, group.folders))
        if not confirm(self.window, tr("Сброс программы", "Reset app"),
                       tr(f"Сбросить «{group.name}» к начальному состоянию?", f"Reset “{group.name}” to a fresh state?"),
                       tr("Удалятся настройки и данные программы из папок:\n", "The program's settings and data "
                                                                                    "are deleted from these "
                                                                                    "folders:\n") +
                       folders + tr("\n\nСначала Яйцегейт сделает копию. Вернуть её можно в «Истории». Ваши проекты "
                                    "останутся.",
                                    "\n\nYaytsegate makes a copy first. You can bring it back in History. Your "
                                    "projects stay."),
                       action=tr("Сбросить", "Reset"), danger=True, hold=3, extra=keep):
            return
        keep_protected = keep.isChecked()
        cancel = self.cancel

        def finished(result, error):
            if error:
                alert(self.window, tr("Сброс программы", "Reset app"), str(error))
                return
            archive, left = result
            text = tr(f"Готово. Копия: {archive.name}.", f"Done. Backup: {archive.name}.")
            if left:
                text += tr(f"Осталось открытых файлов: {len(left)}. Закройте программу и повторите.",
                           f"Open files left: {len(left)}. Close the program and try again.")
            alert(self.window, tr("Сброс программы", "Reset app"), text)
            self.groups = None
            self.tree.clear()
        self.start(lambda: app_cleanup.reset(group, self.report_progress, keep_protected=keep_protected,
                                             cancel=cancel), finished,
                   tr("Сохраняю копию и сбрасываю…", "Backing up and resetting…"))

    def toggle_network(self):
        group = self.chosen_group()
        exes = self.executables(group) if group else []
        if not exes or self.busy():
            return
        import firewall
        block = not all(firewall.is_blocked(exe) for exe in exes)
        if block and not confirm(self.window, tr("Без сети", "No network"),
                                 tr(f"Запретить «{group.name}» выходить в интернет?", f"Keep “{group.name}” offline?"),
                                 tr("Брандмауэр Windows закроет программе всё, кроме этого компьютера: работа через "
                                    "Яйцегейт и «Без VPN — без сети» не ломаются. Вернуть можно в меню «⋯» или "
                                    "во вкладке «Изменения». Может понадобиться одно подтверждение администратора.\n\n"
                                    + "\n".join(exes),
                                    "Windows Firewall closes everything but this computer: Yaytsegate and the kill "
                                    "switch keep working. Undo in the “⋯” menu or in the Changes tab. One "
                                    "administrator prompt may appear.\n\n" + "\n".join(exes)),
                                 action=tr("Запретить", "Block")):
            return

        def finished(_result, error):
            if error:
                alert(self.window, tr("Брандмауэр", "Firewall"), str(error))
            self.show_details()
        self.start(lambda: [privacy_audit.block(exe, block) for exe in exes], finished,
                   tr("Настраиваю брандмауэр…", "Updating the firewall…"), cancellable=False)

    # ------------------------------------------------------------ watching

    def watch_tab(self, page):
        from ui import icons
        box = QVBoxLayout(page)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(px(8))
        head = QHBoxLayout()
        head.setContentsMargins(px(2), px(2), 0, 0)
        head.setSpacing(px(8))
        text = QVBoxLayout()
        text.setSpacing(px(4))
        self.watch_title = wrapped(tr("Наблюдение не запущено", "Not watching"), "cardTitle")
        text.addWidget(self.watch_title)
        self.watch_state = wrapped("", "desc")
        self.watch_state.hide()
        text.addWidget(self.watch_state)
        head.addLayout(text, 1)
        limits = QPushButton(tr("Что можно увидеть", "What can be seen"), objectName="link")
        limits.setCursor(Qt.CursorShape.PointingHandCursor)
        limits.clicked.connect(self.show_limits)
        head.addWidget(limits, 0, Qt.AlignmentFlag.AlignVCenter)
        head.addWidget(more_button(self.watch_menu), 0, Qt.AlignmentFlag.AlignVCenter)
        self.watch_toggle = QPushButton(tr("Выбрать программу", "Pick an app"), objectName="primary")
        self.watch_toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self.watch_toggle.clicked.connect(self.toggle_watch)
        head.addWidget(self.watch_toggle, 0, Qt.AlignmentFlag.AlignVCenter)
        box.addLayout(head)
        self.watch_stack = QStackedWidget()
        self.watch_stack.addWidget(empty_state(
            tr("Посмотрите, что программа делает на самом деле", "See what an app really does"),
            tr("Выберите программу в «Данных программ» и нажмите «Наблюдать». Увидите, какие файлы она меняет и с какими "
               "сайтами связывается. Программе это не мешает.",
               "Choose a program in Program data and press Watch. You'll see which files it changes and which sites "
               "it contacts. It doesn't get in the program's way.")))
        live = QWidget(objectName="list")
        column = QVBoxLayout(live)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(px(9))
        self.watch_summary = wrapped("", "desc")      # the full report stays as a tooltip of the story
        self.watch_summary.hide()
        # The story: four plain lines that answer "what is it doing?"; the raw log waits below on request.
        self.story = QFrame(objectName="group")
        story = QVBoxLayout(self.story)
        story.setContentsMargins(px(14), px(4), px(10), px(4))
        story.setSpacing(0)
        self.story_rows = {}
        for number, (key, symbol, title) in enumerate((
                ("process", "apps", tr("Работает ли", "Running")), ("files", "drive", tr("Файлы", "Files")),
                ("network", "globe", tr("Интернет", "Internet")),
                ("system", "settings", tr("Реестр и автозагрузка", "Registry and startup")))):
            if number:
                story.addWidget(QFrame(objectName="groupLine"))
            line = QHBoxLayout()
            line.setContentsMargins(0, px(11), 0, px(11))
            line.setSpacing(px(12))
            mark = QLabel()
            mark.setPixmap(icons.pixmap(symbol, C["text2"], px(20)))
            line.addWidget(mark, 0, Qt.AlignmentFlag.AlignTop)
            words = QVBoxLayout()
            words.setSpacing(px(4))
            words.addWidget(label(title, "setLabel"))
            detail = wrapped("—", "desc")
            detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            words.addWidget(detail)
            line.addLayout(words, 1)
            action = QPushButton(objectName="quiet")
            action.call = None
            action.clicked.connect(lambda _c=False, a=action: a.call and a.call())
            action.hide()
            line.addWidget(action, 0, Qt.AlignmentFlag.AlignVCenter)
            story.addLayout(line)
            self.story_rows[key] = (detail, action)
        column.addWidget(self.story)
        self.journal_toggle = QPushButton(tr("Подробный журнал  ▸", "Detailed log  ▸"), objectName="quiet")
        self.journal_toggle.setStyleSheet("text-align: left;")
        self.journal_toggle.clicked.connect(lambda: self.show_journal(not self.journal.isVisible()))
        column.addWidget(self.journal_toggle, 0, Qt.AlignmentFlag.AlignLeft)
        self.watch_issue = wrapped("", "desc")  # a limit that affects what is shown right now, next to the result
        self.watch_issue.setStyleSheet(f"color: {C['orange']};")
        self.watch_issue.hide()
        column.addWidget(self.watch_issue)
        views = QHBoxLayout()
        views.setSpacing(px(18))
        group = QButtonGroup(self)
        self.view_buttons = []
        for index, words in enumerate((("События", "Events"), ("Сеть", "Network"))):
            button = QPushButton(tr(*words), objectName="tab")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            group.addButton(button)
            button.clicked.connect(lambda _checked=False, index=index: self.show_view(index))
            views.addWidget(button)
            self.view_buttons.append(button)
        views.addStretch()
        self.event_filter = SearchField(tr("Поиск по журналу", "Search the log"))
        self.event_filter.textChanged.connect(lambda _text: self.filter_events())
        self.event_filter.setMaximumWidth(px(260))
        views.addWidget(self.event_filter)
        self.event_kind = Select()
        for kind, words in EVENT_KINDS:
            self.event_kind.addItem(tr(*words), kind)
        self.event_kind.activated.connect(lambda _index: self.filter_events())
        views.addWidget(self.event_kind)
        self.journal = QWidget(objectName="list")
        journal = QVBoxLayout(self.journal)
        journal.setContentsMargins(0, 0, 0, 0)
        journal.setSpacing(px(6))
        journal.addLayout(views)
        self.view_stack = QStackedWidget()
        self.events_tree = tree([tr("Время", "Time"), tr("Процесс", "Process"), tr("Действие", "Operation"),
                                 tr("Путь или раздел", "Path or key"), tr("Итог", "Result")], stretch=3)
        self.view_stack.addWidget(self.events_tree)
        self.net_tree = tree([tr("Куда", "Where to"), tr("Назначение", "Purpose"), tr("Порт", "Port"),
                              tr("Последний раз", "Last seen")], stretch=1)
        self.net_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.net_tree.header().resizeSection(0, px(240))
        self.view_stack.addWidget(self.net_tree)
        journal.addWidget(self.view_stack, 1)
        column.addWidget(self.journal, 1)
        column.addStretch()
        self.show_journal(False)
        self.watch_stack.addWidget(live)
        box.addWidget(self.watch_stack, 1)
        self.show_view(0)

    def show_journal(self, on):
        from ui import view_mode as glossary
        on = bool(on) or glossary.advanced()
        self.journal.setVisible(on)
        self.journal_toggle.setText(tr("Подробный журнал  ", "Detailed log  ") + ("▾" if on else "▸"))

    def tell_story(self, monitor):
        """Plain answers from what the monitor saw: no table reading needed."""
        home = str(Path.home())
        short = lambda path: str(path).replace(home, "~", 1)

        def put(key, text, button=None, call=None):
            detail, action = self.story_rows[key]
            detail.setText(text)
            action.call = call
            action.setVisible(bool(button))
            if button:
                action.setText(button)
        names = sorted({name for name, _exe, _parent in monitor.processes.values()})
        put("process", tr(f"Да, процессов: {len(monitor.processes)}. {', '.join(names[:4])}",
                          f"Yes, processes: {len(monitor.processes)}. {', '.join(names[:4])}") if names else
            tr("Не запущена. Откройте её, и здесь появится, что она делает.",
               "Not running. Open it and you'll see here what it does."))
        folders = {}
        for path in monitor.files:
            root = next((folder for folder in monitor.folders if str(path).startswith(str(folder))), None)
            if root is None:
                place = Path(path).parent
            else:
                inner = Path(path).relative_to(root).parts
                place = root / inner[0] if len(inner) > 1 else root
            folders[place] = folders.get(place, 0) + 1
        if folders:
            top = sorted(folders.items(), key=lambda pair: -pair[1])
            text = tr(f"Изменила файлов: {len(monitor.files)}. Все в своих папках.",
                      f"Changed files: {len(monitor.files)}. All in its own folders.") + "\n" + \
                "\n".join(f"{short(place)} — {count}" for place, count in top[:3])
            if len(top) > 3:
                text += tr(f"\nи ещё папок: {len(top) - 3}", f"\nand {len(top) - 3} more folders")
            put("files", text, tr("Открыть папку", "Open folder"),
                lambda place=top[0][0]: os.startfile(str(place)))
        else:
            put("files", tr("Пока ничего не меняла.", "Nothing changed so far."))
        rows = [row for row in monitor.destinations() if row[1] != "local"]
        if rows:
            trackers = [name for name, kind, *_rest in rows if kind in ("listed", "named")]
            names = ", ".join(name for name, *_rest in rows[:4]) + ("…" if len(rows) > 4 else "")
            text = tr(f"Связалась с адресами: {len(rows)}. {names}", f"Contacted addresses: {len(rows)}. {names}")
            if trackers:
                text += tr(f"\nРеклама и статистика среди них: {len(trackers)}.",
                           f"\nAds and statistics among them: {len(trackers)}.")
            put("network", text, tr("Подробнее", "Details"), lambda: (self.show_journal(True), self.show_view(1)))
        else:
            put("network", tr("В интернет не выходила.", "Did not go online."))
        changes = sum(1 for event in list(monitor.events) if event.kind in ("registry", "autostart", "service"))
        put("system", tr(f"Изменений: {changes}", f"Changes: {changes}") if changes else
            tr("Запускаться вместе с Windows не пыталась.", "It didn't try to start with Windows."))

    def show_view(self, index):
        self.view_buttons[index].setChecked(True)
        self.view_stack.setCurrentIndex(index)
        for widget in (self.event_filter, self.event_kind):
            widget.setVisible(index == 0)

    def watch_menu(self):
        watching = self.monitor is not None
        return [(tr("Снимок «до»", "Snapshot before"), self.snapshot_before),
                (tr("Сравнить «после»", "Compare after"), self.snapshot_after),
                None,
                (tr("Отметить текущие адреса как обычные", "Mark current addresses as usual"), self.remember, watching),
                (tr("Сохранить журнал…", "Save the log…"), self.export_log, watching)]

    def toggle_watch(self):
        if self.monitor is not None:
            self.stop_watch()
        elif self.chosen_group() is not None:
            self.watch_chosen()
        else:
            self.show_tab(1)

    def show_limits(self):
        seen = [tr(*text) for ok, text in app_monitor.CAPABILITIES if ok]
        unseen = [tr(*text) for ok, text in app_monitor.CAPABILITIES if not ok]
        show_dialog(self.window, tr("Наблюдение", "Watching"), tr("Что видно и что нет", "What is and is not visible"),
                    tr("Видно:\n", "Visible:\n") + "\n".join("✓ " + text for text in seen) +
                    tr("\n\nНе видно:\n", "\n\nNot visible:\n") + "\n".join("✗ " + text for text in unseen))

    def watch_chosen(self):
        group = self.chosen_group()
        if group is None:
            alert(self.window, tr("Наблюдение", "Watching"), tr("Сначала найдите программы и выберите одну в списке.",
                                                                 "Scan first and pick an app in the list."))
            return
        self.stop_watch()
        self.show_tab(2)
        self.events_tree.clear()
        self.net_tree.clear()
        self.watch_title.setText(group.name)
        self.set_watch_state(tr("Запускаю…", "Starting…"))
        self.watch_stack.setCurrentIndex(1)

        def ready(monitor, error):
            if error:
                self.set_watch_state(tr("Не удалось начать наблюдение: ", "Could not start watching: ") + str(error))
                return
            if self.monitor is not None:
                self.monitor.close()
            self.monitor = monitor
            self.logged = 0
            self.set_watch_state(tr("Идёт наблюдение · обновляется каждые 2 секунды",
                                    "Watching · updates every 2 seconds"))
            self.watch_toggle.setText(tr("Остановить", "Stop"))
            self.watch_toggle.setObjectName("action")
            self.watch_toggle.style().polish(self.watch_toggle)
            self.timer.start()
            self.sample()
        run_task(self, lambda: app_monitor.Monitor(group), ready)

    def set_watch_state(self, text):
        self.watch_state.setText(text)
        self.watch_state.setVisible(bool(text))

    def stop_watch(self):
        self.timer.stop()
        if self.monitor is not None:
            self.monitor.close()
            self.set_watch_state(tr("Наблюдение остановлено. Записи ниже останутся, пока не начнёте новое.",
                                    "Watching stopped. The records below stay until you start again."))
        self.monitor = None
        self.watch_toggle.setText(tr("Наблюдать снова", "Watch again") if self.chosen_group() is not None else
                                  tr("Выбрать программу", "Pick an app"))
        self.watch_toggle.setObjectName("primary")
        self.watch_toggle.style().polish(self.watch_toggle)

    def sample(self):
        if self.monitor is None or self.sampling or not self.isVisible():
            return
        self.sampling = True
        monitor = self.monitor

        def done(_result, error):
            self.sampling = False
            if monitor is not self.monitor:
                return
            if error:  # a failed round is shown as such, never as an empty result
                self.watch_issue.setText(tr("Ошибка наблюдения: ", "Monitoring error: ") + str(error))
                self.watch_issue.show()
                return
            self.add_events(monitor)
            self.fill_network(monitor)
            report = monitor.report()
            self.watch_summary.setText("\n".join(report[:2]))
            self.story.setToolTip("\n".join(report))
            self.tell_story(monitor)
            issues = []
            if monitor.denied:
                issues.append(tr(f"Файлы некоторых процессов ({len(monitor.denied)}) Windows показывает только "
                                 f"администратору. Здесь их нет.",
                                 f"Windows shows the files of some processes ({len(monitor.denied)}) only to an "
                                 f"administrator. They aren't here."))
            if monitor.network_errors:
                issues.append(tr("Windows показала не все соединения. Список может быть неполным.",
                                 "Windows didn't show every connection. The list may be incomplete."))
            self.watch_issue.setText(" ".join(issues))
            self.watch_issue.setVisible(bool(issues))
        run_task(self, monitor.sample, done)

    def add_events(self, monitor):
        with monitor.lock:
            fresh = monitor.count - self.logged
            events = list(monitor.events)[-fresh:] if fresh > 0 else []
            self.logged = monitor.count
        self.events_tree.setSortingEnabled(False)
        for event in events:
            row = Row([time.strftime("%H:%M:%S", time.localtime(event.at)), event.process,
                       tr(*app_monitor.OPERATIONS[event.operation])
                       if event.operation in app_monitor.OPERATIONS else event.operation or event.kind,
                       event.target or event.text, event.result])
            row.setData(0, SORT, event.at)
            row.setData(0, ROLE, event)
            row.setToolTip(1, f"PID {event.pid}" if event.pid else "")
            row.setToolTip(3, event.text)
            for column in (0, 4):
                row.setForeground(column, Qt.GlobalColor.gray)
            if event.kind == "error":  # a monitoring error, not a problem of the app
                row.setForeground(4, QColor(C["orange"]))
            self.events_tree.addTopLevelItem(row)
        while self.events_tree.topLevelItemCount() > app_monitor.EVENT_LIMIT:
            self.events_tree.takeTopLevelItem(0)
        self.events_tree.setSortingEnabled(True)
        if events:
            self.filter_events(events_only=len(events))
        self.view_buttons[0].setText(tr(f"События · {monitor.count}", f"Events · {monitor.count}"))

    def filter_events(self, events_only=0):
        text = self.event_filter.text().casefold().strip()
        kind = self.event_kind.currentData()
        count = self.events_tree.topLevelItemCount()
        for index in range(count - events_only if events_only else 0, count):
            row = self.events_tree.topLevelItem(index)
            event = row.data(0, ROLE)
            row.setHidden(bool((kind and event.kind != kind) or (text and text not in event.text.casefold()
                                                                and text not in (event.process or "").casefold())))

    def fill_network(self, monitor):
        """Updated in place: rows are keyed by endpoint, so a refresh never rebuilds the whole list. A new address
        is only marked "new" (not alarming); only an address on the tracker list is coloured."""
        self.net_tree.setSortingEnabled(False)
        rows = {self.net_tree.topLevelItem(index).data(0, ROLE): self.net_tree.topLevelItem(index)
                for index in range(self.net_tree.topLevelItemCount())}
        endpoints = [(repr(key), endpoint) for key, endpoint in monitor.endpoints.items()]
        for key, endpoint in endpoints:
            values = [endpoint.label, tr(*app_monitor.PURPOSES[endpoint.kind]) + (tr(" · новый", " · new")
                                                                                 if endpoint.new else ""),
                      str(endpoint.port or ""), when(endpoint.last)]
            row = rows.get(key)
            if row is None:
                row = Row(values)
                row.setData(0, ROLE, key)
                self.net_tree.addTopLevelItem(row)
                for column in (1, 2, 3):
                    row.setForeground(column, Qt.GlobalColor.gray)
            else:
                for column, value in enumerate(values):
                    if row.text(column) != value:
                        row.setText(column, value)
            row.setData(2, SORT, endpoint.port or 0)
            row.setData(3, SORT, endpoint.last)
            row.setToolTip(0, "\n".join(part for part in (
                endpoint.address + ("" if endpoint.host else tr("· Windows не знает имени этого сайта",
                                                                "· Windows doesn't know this site's name")),
                f"{endpoint.protocol} · {endpoint.state} · {endpoint.interface}".strip(" ·"),
                tr("Впервые: ", "First seen: ") + when(endpoint.first),
                tr("Процессы: ", "Processes: ") + ", ".join(sorted(map(str, endpoint.processes)))[:120],
                tr("Объём трафика Windows сообщает только администратору.",
                   "Windows reports traffic volume only to administrators.")) if part))
            if endpoint.kind == "listed":
                row.setForeground(0, QColor(C["orange"]))
        self.net_tree.setSortingEnabled(True)
        self.view_buttons[1].setText(tr(f"Сеть · {len(endpoints)}", f"Network · {len(endpoints)}"))

    def remember(self):
        if self.monitor is not None:
            self.monitor.remember_destinations()
            self.fill_network(self.monitor)

    def watched_group(self):
        group = self.monitor.group if self.monitor is not None else self.chosen_group()
        if group is None:
            alert(self.window, tr("Снимок", "Snapshot"), tr("Выберите программу.", "Pick an app."))
        return group

    def snapshot_before(self):
        group = self.watched_group()
        if group is None or self.busy():
            return
        self.start(lambda: app_monitor.save_snapshot(group), lambda _data, error: alert(
            self.window, tr("Снимок", "Snapshot"), str(error) if error else tr(
                "Сохранено. Поработайте с программой и нажмите «Сравнить «после»».",
                "Saved. Use the app, then press Compare after.")), tr("Сохраняю снимок…", "Saving a snapshot…"),
            cancellable=False)

    def snapshot_after(self):
        group = self.watched_group()
        if group is None or self.busy():
            return
        before = app_monitor.load_snapshot(group)
        if before is None:
            alert(self.window, tr("Снимок", "Snapshot"), tr("Сначала сделайте снимок «до».", "Take a snapshot first."))
            return
        names = {"files": ("Файлы", "Files"), "registry": ("Реестр", "Registry"),
                 "autostart": ("Автозагрузка", "Startup"), "services": ("Службы", "Services")}

        def finished(result, error):
            if error:
                alert(self.window, tr("Снимок", "Snapshot"), str(error))
                return
            lines = [tr(f"С {when(before.get('at'))}:", f"Since {when(before.get('at'))}:")]
            for part, (added, removed, changed) in result.items():
                if added or removed or changed:
                    lines.append(f"\n{tr(*names[part])}: +{len(added)} −{len(removed)} ~{len(changed)}")
                    lines += [f"  + {name}" for name in added[:15]] + [f"  − {name}" for name in removed[:15]] + \
                        [f"  ~ {name}" for name in changed[:15]]
            if len(lines) == 1:
                lines.append(tr("Ничего не изменилось.", "Nothing changed."))
            import diagnostics
            show_dialog(self.window, tr("Сравнение", "Comparison"), group.name, diagnostics.mask("\n".join(lines)))
        self.start(lambda: app_monitor.compare(before, app_monitor.snapshot(group)), finished,
                   tr("Сравниваю…", "Comparing…"), cancellable=False)

    def export_log(self):
        if self.monitor is None:
            alert(self.window, tr("Экспорт", "Export"), tr("Сначала начните наблюдение.", "Start watching first."))
            return
        path, _ = QFileDialog.getSaveFileName(self, tr("Сохранить журнал", "Save log"),
                                              app_cleanup.slug(self.monitor.group.name) + "-activity.json",
                                              "JSON (*.json)")
        if path:
            self.monitor.export(path)

    # ------------------------------------------------------------ changes and backups

    def changes_tab(self, page):
        box = QVBoxLayout(page)
        box.setContentsMargins(0, 0, 0, 0)
        scroll, self.change_rows = scroll_list(spacing=0)
        box.addWidget(scroll, 1)

    def refresh_changes(self):
        clear(self.change_rows)
        rows = self.change_rows
        pending = app_cleanup.pending_operation()
        if pending:  # an unfinished reset is the one thing here that needs a decision: a clear warning on top
            frame, column = card("callout", (18, 14, 18, 14), 4)
            top = QHBoxLayout()
            top.setSpacing(px(8))
            top.addWidget(wrapped(tr(f"Сброс «{pending.get('app')}» прервался",
                                     f"Resetting “{pending.get('app')}” stopped"), "cardTitle"), 1)
            leave = QPushButton(tr("Оставить как есть", "Leave as is"), objectName="quiet")
            leave.clicked.connect(self.forget_pending)
            top.addWidget(leave, 0, Qt.AlignmentFlag.AlignTop)
            restore = QPushButton(tr("Восстановить", "Restore"), objectName="primary")
            restore.clicked.connect(lambda: self.restore_path(pending["archive"], pending.get("app")))
            top.addWidget(restore, 0, Qt.AlignmentFlag.AlignTop)
            column.addLayout(top)
            column.addWidget(wrapped(tr("Часть данных уже удалена. Копия цела, вернуть можно всё.",
                                        "Some data is already deleted. The copy is intact, everything can be brought "
                                        "back."), "desc"))
            rows.addWidget(frame)
            rows.addSpacing(px(17))
        events = [(entry.get("at", 0), "change", entry) for entry in privacy_audit.changes()]
        events += [(copy.created, "backup", copy) for copy in app_cleanup.backups()]
        events.sort(key=lambda item: -(item[0] or 0))
        if not events:
            rows.addWidget(empty_state(tr("Изменений пока нет", "No changes yet"), tr(
                "Здесь появится всё, что поменяет Яйцегейт. Любое изменение можно будет вернуть.",
                "Everything Yaytsegate changes appears here. Any change can be undone.")))
        current_day = None
        for index, (stamp, kind, item) in enumerate(events[:300]):
            this_day = day(stamp)
            if this_day != current_day:
                current_day = this_day
                rows.addLayout(heading(this_day or "—"))
            elif index:
                rows.addWidget(line())
            rows.addWidget(self.change_row(item) if kind == "change" else self.backup_row(item))
        rows.addSpacing(px(20))
        rows.addWidget(note(tr(
            f"Яйцегейт делает копию, прежде чем сбросить программу. Хранит её {app_cleanup.BACKUP_DAYS} дней, на "
            f"одну программу не больше {app_cleanup.BACKUPS_PER_APP} копий.",
            f"Yaytsegate makes a copy before resetting a program. It keeps it for {app_cleanup.BACKUP_DAYS} days, no "
            f"more than {app_cleanup.BACKUPS_PER_APP} copies per program.")))
        rows.addStretch()

    @staticmethod
    def history_row(title, detail, action=None, more=None, muted=False):
        """Operation, time and short result on the left; at most one visible action and a "⋯" for the rest."""
        row = QWidget(objectName="list")
        box = QHBoxLayout(row)
        box.setContentsMargins(px(2), px(13), px(2), px(13))
        box.setSpacing(px(9))
        text = QVBoxLayout()
        text.setSpacing(px(4))
        name = wrapped(title, "")
        if muted:
            name.setStyleSheet(f"color: {C['text2']};")
        text.addWidget(name)
        text.addWidget(wrapped(detail, "desc"))
        box.addLayout(text, 1)
        if action is not None:
            caption, handler = action
            button = QPushButton(caption, objectName="quiet")
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(handler)
            box.addWidget(button, 0, Qt.AlignmentFlag.AlignVCenter)
        if more is not None:
            box.addWidget(more_button(more), 0, Qt.AlignmentFlag.AlignVCenter)
        return row

    def change_row(self, entry):
        undone = entry.get("undone")
        detail = time.strftime("%H:%M", time.localtime(entry.get("at") or 0)) + \
            (tr(" · отменено ", " · undone ") + when(undone) if undone else tr(" · применено", " · applied"))
        return self.history_row(entry.get("title", ""), detail,
                                None if undone else (tr("Отменить", "Undo"), lambda: self.undo(entry)), muted=bool(undone))

    def backup_row(self, copy):
        detail = time.strftime("%H:%M", time.localtime(copy.created or 0)) + tr(
            f" · резервная копия · {app_cleanup.size_text(copy.size)} · файлов: {copy.files}",
            f" · backup · {app_cleanup.size_text(copy.size)} · {copy.files} files")
        return self.history_row(
            tr(f"Резервная копия «{copy.app}»", f"Backup of “{copy.app}”"), detail,
            (tr("Восстановить", "Restore"), lambda: self.restore_path(copy.path, copy.app)),
            lambda: [(tr("Состав копии", "Backup contents"), lambda: self.show_backup(copy)),
                     (tr("Проверить целостность", "Verify integrity"), lambda: self.verify_backup(copy)),
                     None,
                     (tr("Удалить копию…", "Delete the backup…"), lambda: self.drop_backup(copy))])

    def undo(self, entry):
        def done(_result, error):
            if error:
                alert(self.window, tr("Отмена", "Undo"), str(error))
            self.refresh_changes()
            if entry.get("type") == "rules" and hasattr(self.window, "refresh_rules"):
                self.window.refresh_rules()
        run_task(self, lambda: privacy_audit.undo(entry["id"]), done)

    def show_backup(self, copy):
        import diagnostics
        try:
            files = app_cleanup.contents(copy.path)
        except (OSError, ValueError) as error:
            alert(self.window, copy.app, str(error))
            return
        lines = [tr("Папки:", "Folders:"), *map(str, copy.folders), "", tr(f"Файлов: {len(files)}", f"Files: {len(files)}")]
        lines += [f"{path}  ({app_cleanup.size_text(size)})" for path, size in files[:200]]
        if len(files) > 200:
            lines.append("…")
        show_dialog(self.window, tr("Резервная копия", "Backup"), copy.app, diagnostics.mask("\n".join(lines)))

    def verify_backup(self, copy):
        def finished(problems, error):
            alert(self.window, copy.app, str(error) if error else tr("Копия цела: все файлы на месте.", "The copy is intact: every file is "
                                                                                "in place.")
                  if not problems else tr("Копия повреждена:\n", "The backup is damaged:\n") + "\n".join(problems[:20]))
        self.start(lambda: app_cleanup.verify(copy.path), finished, tr("Проверяю копию…", "Checking the backup…"),
                   cancellable=False)

    def restore_path(self, path, app):
        if self.busy() or not confirm(self.window, tr("Восстановление", "Restore"),
                                      tr(f"Вернуть данные «{app}»?", f"Bring back “{app}” data?"),
                                      tr("Закройте программу. Файлы из копии заменят нынешние.",
                                         "Close the program. Files from the copy replace the current ones."),
                                      action=tr("Восстановить", "Restore")):
            return

        def finished(count, error):
            alert(self.window, tr("Восстановление", "Restore"), str(error) if error else
                  tr(f"Возвращено файлов: {count}.", f"{count} files restored."))
            self.refresh_changes()
        self.start(lambda: app_cleanup.restore(Path(path), self.report_progress), finished,
                   tr("Восстанавливаю…", "Restoring…"), cancellable=False)

    def forget_pending(self):
        if confirm(self.window, tr("Прерванный сброс", "Stopped reset"), tr("Оставить как есть?", "Leave it as is?"),
                   tr("Копия останется в списке ниже, её можно вернуть позже.",
                      "The backup stays in the list below; you can restore it later."), action=tr("Оставить", "Leave")):
            app_cleanup.forget_operation()
            self.refresh_changes()

    def drop_backup(self, copy):
        if confirm(self.window, tr("Резервная копия", "Backup"), tr("Удалить копию навсегда?", "Delete this backup?"),
                   copy.app + tr("\n\nВернуть данные из неё будет нельзя.", "\n\nIt cannot be restored afterwards."),
                   action=tr("Удалить", "Delete"), danger=True):
            try:
                app_cleanup.delete_backup(copy.path)
            except (OSError, ValueError) as error:
                alert(self.window, tr("Резервная копия", "Backup"), str(error))
            self.refresh_changes()

    def stop(self):
        self.cancel.set()
        self.background.stop()
        self.stop_watch()
