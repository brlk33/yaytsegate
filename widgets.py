"""Small building blocks shared by the settings window and its dialogs."""
from PySide6.QtCore import QPoint, QThread, QTimer, Qt, Signal
from PySide6.QtGui import QTransform
from PySide6.QtWidgets import (QApplication, QFrame, QHBoxLayout, QLabel, QLineEdit, QPushButton, QScrollArea,
                               QVBoxLayout, QWidget)

from i18n import tr
from ui.text import Paragraph
from interface import C, Dialog, Menu, icon, icon_button, px


def label(text="", style=""):
    element = QLabel(text, objectName=style)
    element.setTextFormat(Qt.TextFormat.PlainText)
    return element


def wrapped(text="", style="detail"):
    element = Paragraph(text, objectName=style)
    element.setTextFormat(Qt.TextFormat.PlainText)
    return element


def set_row(title, desc="", control=None):
    """A Notion settings row: name and a grey explanation on the left, the control on the right."""
    frame = QFrame(objectName="setRow")
    line = QHBoxLayout(frame)
    line.setContentsMargins(px(2), px(16), px(2), px(16))
    line.setSpacing(px(24))
    text = QVBoxLayout()
    text.setSpacing(px(4))
    text.addWidget(wrapped(title, "setLabel"))
    frame.note = wrapped(desc, "desc")
    if not desc:  # showing a widget that has no parent yet would open it as a separate window
        frame.note.hide()
    text.addWidget(frame.note)
    line.addLayout(text, 1)
    if control is not None:
        line.addWidget(control, 0, Qt.AlignmentFlag.AlignVCenter)
    return frame


def describe(row, text):
    row.note.setText(text)
    row.note.setVisible(bool(text))


def status_row(title, desc="", control=None, *, tone=None):
    """A settings row whose state matters: a small dot appears only when there is something to notice
    (tone "warn" or "bad"); a normal state stays calm and uncoloured."""
    frame = set_row(title, desc, control)
    if tone in ("warn", "bad"):
        mark = label("●", "")
        mark.setStyleSheet(f"color: {C['orange' if tone == 'warn' else 'red']}; font-size: 10px;")
        mark.setFixedWidth(px(12))
        frame.layout().insertWidget(0, mark, 0, Qt.AlignmentFlag.AlignTop)
        frame.layout().setSpacing(px(10))
    return frame


class Grouped(QFrame):
    """Settings rows on one rounded surface with hairlines between the visible ones (iOS Settings style)."""

    def __init__(self):
        super().__init__(objectName="group")
        self.column = QVBoxLayout(self)
        self.column.setContentsMargins(px(20), px(4), px(20), px(4))
        self.column.setSpacing(0)

    def add(self, widget):
        self.column.addWidget(widget)

    def paintEvent(self, event):
        super().paintEvent(event)
        from PySide6.QtGui import QColor, QPainter
        painter = QPainter(self)
        color = QColor(C["border"]) if not C["border"].startswith("rgba") else None
        if color is None:
            r, g, b, a = [float(x) for x in C["border"][5:-1].split(",")]
            color = QColor(int(r), int(g), int(b), int(a * 255))
        painter.setPen(color)
        seen = False
        for index in range(self.column.count()):
            widget = self.column.itemAt(index).widget()
            if widget is None or not widget.isVisible() or not (
                    isinstance(widget, Disclosure) or widget.objectName() in ("setRow", "row", "disclosure")):
                continue
            if seen:
                y = widget.geometry().top()
                painter.drawLine(widget.geometry().left(), y, self.width() - px(20), y)
            seen = True
        painter.end()


def regroup(box):
    """Wrap runs of consecutive settings rows (and the state notes under them) in Grouped surfaces.

    Pages keep their simple "add a row" code; this turns the flat list into grouped blocks after building."""
    index, group = 0, None
    while index < box.count():
        item = box.itemAt(index)
        widget = item.widget()
        name = widget.objectName() if widget is not None else ""
        row = name == "setRow"
        note = widget is not None and group is not None and isinstance(widget, QLabel) and name in ("desc", "active")
        if row or note:
            if group is None:
                group = Grouped()
                box.insertWidget(index, group)
                index += 1
            box.removeWidget(widget)
            if note:
                widget.setContentsMargins(0, 0, 0, px(14))
            group.add(widget)
            if row:
                widget.layout().setContentsMargins(0, px(16), 0, px(16))
            continue
        group = None
        index += 1


class Pressable(QFrame):
    """A frame that acts as one big button (keyboard too), so it can hold a layout of labels."""
    clicked = Signal()

    def __init__(self, name):
        super().__init__(objectName=name)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit()
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Space, Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.clicked.emit()
            return
        super().keyPressEvent(event)


class Disclosure(QWidget):
    """A row that opens what lies under it (progressive disclosure): the title, an optional grey note or
    count on the right and a chevron that turns. `fill` builds the content the first time it opens."""
    toggled = Signal(bool)

    def __init__(self, title, note="", *, opened=False, fill=None, indent=0):
        super().__init__()
        column = QVBoxLayout(self)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(0)
        self.head = Pressable("disclosure")
        line = QHBoxLayout(self.head)
        line.setContentsMargins(0, px(14), px(4), px(14))
        line.setSpacing(px(8))
        self.title = label(title, "setLabel")
        self.note = label(note, "desc")
        self.chevron = QLabel()
        for part in (self.title, self.note, self.chevron):
            part.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        line.addWidget(self.title, 1)
        line.addWidget(self.note)
        line.addWidget(self.chevron)
        column.addWidget(self.head)
        self.content = QWidget(objectName="list")
        self.body = QVBoxLayout(self.content)
        self.body.setContentsMargins(px(indent), 0, 0, px(6))
        self.body.setSpacing(0)
        column.addWidget(self.content)
        self.fill, self.filled = fill, False
        self.head.clicked.connect(lambda: self.set_open(not self.opened))
        self.opened = None
        self.set_open(opened)

    def set_note(self, text):
        self.note.setText(text)

    def set_open(self, opened):
        opened = bool(opened)
        if opened and not self.filled and self.fill is not None:
            self.filled = True
            self.fill(self.body)
        changed = opened != self.opened
        self.opened = opened
        pixmap = icon("chevron", C["text3"]).pixmap(px(16), px(16))
        if opened:
            pixmap = pixmap.transformed(QTransform().rotate(90))
        self.chevron.setPixmap(pixmap)
        if changed and self.isVisible():
            from ui import motion
            motion.expand(self.content, opened)
        else:
            self.content.setVisible(opened)
        if changed:
            self.toggled.emit(opened)


def more_button(entries, tooltip=None):
    """A quiet "⋯" button for rare actions. `entries` returns [(text, callback, enabled, danger) or None]
    when the menu opens, so the labels always match the current state."""
    button = icon_button("more", tooltip or tr("Ещё", "More"))
    button.setCursor(Qt.CursorShape.PointingHandCursor)

    def open_menu():
        menu = Menu(button)
        for entry in entries():
            if entry is None:
                menu.addSeparator()
                continue
            text, callback, *rest = entry
            enabled = rest[0] if rest else True
            action = menu.addAction(text)
            action.setEnabled(bool(enabled))
            action.triggered.connect(lambda _checked=False, callback=callback: callback())
        menu.drop(button, right=True)
    button.clicked.connect(open_menu)
    return button


def empty_state(title, text, action=None):
    """What a view says before it has data: one calm line, an explanation and at most one action."""
    holder = QWidget(objectName="list")
    column = QVBoxLayout(holder)
    column.setContentsMargins(px(2), px(18), px(2), px(18))
    column.setSpacing(px(4))
    column.addWidget(label(title, "setLabel"))
    column.addWidget(wrapped(text, "desc"))
    if action is not None:
        column.addSpacing(px(14))
        column.addWidget(action, 0, Qt.AlignmentFlag.AlignLeft)
    column.addStretch()
    return holder


def show_dialog(parent, title, headline, details="", *, actions=None, default="close", danger=False,
                hold=0, extra=None, on_top=False):
    """A small friendly dialog. `hold` keeps the confirming button locked for a few seconds."""
    actions = actions or (("close", tr("Закрыть", "Close")),)
    dialog = Dialog(parent)
    if on_top:
        dialog.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, True)
    dialog.setWindowTitle(title)
    dialog.setMinimumWidth(420)
    dialog.resize(490, 0)
    body = dialog.content()
    body.setContentsMargins(28, 0, 28, 6)
    body.setSpacing(14)
    main = label(headline, "sheetTitle")
    main.setWordWrap(True)
    body.addWidget(main)
    if details:
        content = wrapped(details, "muted")
        content.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        if len(details) > 560:
            scroll = QScrollArea(widgetResizable=True)
            scroll.setMinimumHeight(170)
            scroll.setMaximumHeight(330)
            scroll.setWidget(content)
            body.addWidget(scroll)
        else:
            body.addWidget(content)
    if extra is not None:
        body.addWidget(extra)
    # Apple alerts: two short buttons side by side; more, or long ones, stacked full width (never clipped words).
    probe = QPushButton()
    widths = [probe.fontMetrics().horizontalAdvance(caption) + 44 for _key, caption in actions]
    stacked = len(actions) > 2 and sum(widths) + 8 * (len(actions) - 1) > 430
    row = QVBoxLayout() if stacked else QHBoxLayout()
    row.setSpacing(8)
    if not stacked:
        row.addStretch()
    else:
        # the main answer first, the way out last
        actions = tuple(sorted(actions, key=lambda pair: (pair[0] in ("close", "cancel"), pair[0] != default)))
    for index, (key, caption) in enumerate(actions, start=1):
        button = QPushButton(caption, objectName="quiet" if key in ("cancel", "close") and len(actions) > 1 else "")
        if key == default and key not in ("close", "cancel", "yes"):
            button.setObjectName("primary")
        if key == "yes":
            button.setObjectName("privacy" if danger else "primary")
            if hold:
                remaining = [hold]
                button.setEnabled(False)
                button.setText(f"{caption} · {hold}")

                def tick(button=button, caption=caption, remaining=remaining):
                    remaining[0] -= 1
                    if remaining[0] <= 0:
                        button.setEnabled(True)
                        button.setText(caption)
                        timer.stop()
                    else:
                        button.setText(f"{caption} · {remaining[0]}")
                timer = QTimer(dialog, interval=1000)
                timer.timeout.connect(tick)
                timer.start()
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.setMinimumHeight(36)
        button.clicked.connect(lambda _checked=False, code=index: dialog.done(code))
        row.addWidget(button)
        if key == default:
            button.setDefault(True)
            button.setFocus()
    row.setContentsMargins(28, 14, 28, 24)
    dialog.footer(row)
    result = dialog.exec()
    return actions[result - 1][0] if 0 < result <= len(actions) else None


def alert(parent, title, details):
    import diagnostics
    diagnostics.log("shown", f"{title}: {details}")
    show_dialog(parent, title, title, details)


def confirm(parent, title, headline, details="", *, action=None, danger=False, hold=0, extra=None):
    action = action or tr("Продолжить", "Continue")
    return show_dialog(parent, title, headline, details, actions=(("cancel", tr("Отмена", "Cancel")), ("yes", action)),
                       default="cancel", danger=danger, hold=hold, extra=extra) == "yes"


def ask_text(parent, title, headline, placeholder="", *, secret=False):
    dialog = Dialog(parent)
    dialog.setWindowTitle(title)
    dialog.setMinimumWidth(420)
    body = dialog.content()
    body.setContentsMargins(26, 4, 26, 22)
    body.setSpacing(14)
    body.addWidget(wrapped(headline, "section"))
    field = QLineEdit(placeholderText=placeholder)
    if secret:
        field.setEchoMode(QLineEdit.EchoMode.Password)
    body.addWidget(field)
    row = QHBoxLayout()
    row.addStretch()
    cancel = QPushButton(tr("Отмена", "Cancel"), objectName="quiet")
    accept = QPushButton(tr("Сохранить", "Save"), objectName="primary")
    cancel.clicked.connect(dialog.reject)
    accept.clicked.connect(dialog.accept)
    field.returnPressed.connect(dialog.accept)
    row.addWidget(cancel)
    row.addWidget(accept)
    body.addLayout(row)
    return field.text().strip() if dialog.exec() else None


class Task(QThread):
    """Run one blocking call off the interface thread."""
    done = Signal(object, object)

    def __init__(self, parent, work):
        super().__init__(parent)
        self.work = work

    def run(self):
        try:
            self.done.emit(self.work(), None)
        except Exception as error:  # reported to the user by the caller
            self.done.emit(None, error)


TASKS = set()


CHAIN = []      # the button of the task whose `finished` runs now: a task started from there goes on with its ring


def run_task(parent, work, finished, busy=None):
    """Run `work` in a thread and call `finished(result, error)` on the interface thread. The clicked button or
    switch (or `busy`) shows a ring while it lasts."""
    from ui import busy as rings
    button = busy or (CHAIN[-1] if CHAIN else rings.clicked())
    task = Task(QApplication.instance(), work)  # outlives a window that is rebuilt or closed
    TASKS.add(task)  # keep the Python wrapper alive while the thread runs

    def done(result, error):
        TASKS.discard(task)
        if button is not None:
            rings.end(button)
            CHAIN.append(button)
        try:
            finished(result, error)
        except RuntimeError:  # the window that asked is already gone
            pass
        finally:
            if button is not None:
                CHAIN.remove(button)
    task.done.connect(done)
    if button is not None:
        QTimer.singleShot(0 if CHAIN else rings.DELAY, lambda: task in TASKS and rings.begin(button))
    task.finished.connect(task.deleteLater)
    task.start()
    return task
