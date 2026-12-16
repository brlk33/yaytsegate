"""Главная (docs/design/v2/HANDOFF.md, sections 4–6): the egg, one title, one sentence, one action and the time of
the last check; the setup steps while «Настроить» runs; «Сейчас» and «Быстро» below.

The widgets only show what the window tells them; the window decides the state (settings_app.Window.home_state).
"""
import time

from PySide6.QtCore import QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (QBoxLayout, QFrame, QHBoxLayout, QLabel, QProgressBar, QPushButton, QScrollArea, QSizePolicy, QVBoxLayout,
                               QWidget)

from i18n import tr
from interface import C, Switch, px
from ui import clock, icons, motion
from ui.components import color_q
from ui.egg import Egg
from ui.text import Paragraph


def soft(widget, rise=4):
    """Text under the egg appears from 4 px below (240 ms)."""
    motion.fade_in(widget, duration=240)


EGG = (92, 115)         # the egg on Home; smaller while the steps are listed


class LinkRow(QFrame):
    """A row that opens something: title, a grey line, a value and a chevron that moves 2 px on hover."""
    clicked = Signal()

    def __init__(self, title, note="", value="", chevron=True):
        super().__init__(objectName="setRow")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAccessibleName(title)
        line = QHBoxLayout(self)
        line.setContentsMargins(px(2), px(16), px(2), px(16))
        line.setSpacing(px(12))
        words = QVBoxLayout()
        words.setSpacing(px(4))
        self.title = Paragraph(title, objectName="setLabel")
        words.addWidget(self.title)
        self.note = Paragraph(note, self, objectName="desc")   # a parent first: a shown label without one is a window
        self.note.setWordWrap(True)
        words.addWidget(self.note)
        self.note.setVisible(bool(note))
        line.addLayout(words, 1)
        self.value = QLabel(value, self, objectName="desc")
        line.addWidget(self.value)
        self.value.setVisible(bool(value))
        self.dot = QLabel("●")
        self.dot.hide()
        line.addWidget(self.dot)
        self.chevron = Chevron() if chevron else None
        if self.chevron is not None:
            line.addWidget(self.chevron)

    def set_text(self, note=None, value=None, tone=None):
        if note is not None:
            self.note.setText(note)
            self.note.setVisible(bool(note))
        if value is not None:
            self.value.setText(value)
            self.value.setVisible(bool(value))
        self.dot.setVisible(tone is not None)
        if tone is not None:
            color = C.get({"ok": "green", "warn": "orange", "bad": "red"}.get(tone, tone), C["text3"])
            self.dot.setStyleSheet(f"color: {color}; font-size: 9px;")

    def enterEvent(self, event):
        if self.chevron is not None:
            self.chevron.nudge(True)
        super().enterEvent(event)

    def leaveEvent(self, event):
        if self.chevron is not None:
            self.chevron.nudge(False)
        super().leaveEvent(event)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit()

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.clicked.emit()
        else:
            super().keyPressEvent(event)


class Chevron(QWidget):
    def __init__(self):
        super().__init__()
        self.shift = 0.0
        self.setFixedSize(px(18), px(18))

    def nudge(self, on):
        motion.tween(self, self.shift, 2.0 if on else 0.0, 250, self._move)

    def _move(self, value):
        self.shift = float(value)
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        icons.paint(p, "chevron", QRectF(self.shift, 0, self.width(), self.height()), C["text3"], 1.8)


class StepIcon(QWidget):
    """wait: an empty ring; run: a spinning ring; done/warn/fail: a mark that pops .6 → 1.12 → 1."""

    def __init__(self):
        super().__init__()
        self.state = "wait"
        self.angle = 0
        self.scale = 1.0
        self.setFixedSize(px(20), px(20))
        self.spin = clock.Ticker(self)
        self.spin.timeout.connect(self._turn)

    def set_state(self, state):
        if state == self.state:
            return
        self.state = state
        if state == "run" and motion.enabled():
            self.spin.start()
        else:
            self.spin.stop()
        if state in ("done", "warn", "fail", "unknown") and motion.enabled():
            motion.tween(self, 0.0, 1.0, 300, self._pop)
        self.update()

    def _pop(self, value):
        v = float(value)
        self.scale = .6 + .52 * (v / .7) if v < .7 else 1.12 - .12 * ((v - .7) / .3)
        self.update()

    def _turn(self):
        self.angle = (self.angle + 8) % 360
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect()).adjusted(2, 2, -2, -2)
        if self.state == "wait":
            p.setPen(QPen(QColor(C["text3"]), 1.5))
            p.drawEllipse(r)
            return
        if self.state == "run":
            p.setPen(QPen(color_q("line2"), 2))
            p.drawEllipse(r)
            pen = QPen(QColor(C["blue"]), 2)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            p.setPen(pen)
            p.drawArc(r, int(-self.angle * 16), 100 * 16)
            return
        if self.state == "unknown":   # could not be checked: neither a pass nor a failure
            p.setPen(QPen(QColor(C["text3"]), 1.5))
            p.drawEllipse(r)
            font = p.font()
            font.setPixelSize(max(9, int(r.height() * .62)))
            font.setBold(True)
            p.setFont(font)
            p.drawText(r, int(Qt.AlignmentFlag.AlignCenter), "?")
            return
        back, ink, symbol = {"done": ("greensoft", "green", "check"), "warn": ("orangesoft", "orange", "!"),
                             "fail": ("redsoft", "red", "cross")}[self.state]
        p.translate(r.center())
        p.scale(self.scale, self.scale)
        p.translate(-r.center())
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(C[back]))
        p.drawEllipse(r)
        inner = r.adjusted(3, 3, -3, -3)
        if symbol == "!":
            pen = QPen(QColor(C[ink]), 1.8)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            p.setPen(pen)
            from PySide6.QtCore import QPointF
            x = inner.center().x()
            p.drawLine(QPointF(x, inner.top() + 1), QPointF(x, inner.center().y() + 1.5))
            p.drawPoint(QPointF(x, inner.bottom() - 1))
        else:
            icons.paint(p, symbol, inner, C[ink], 2.2)


class StepList(QWidget):
    def __init__(self):
        super().__init__()
        self.rows = []
        self.column = QVBoxLayout(self)
        self.column.setContentsMargins(0, px(6), 0, 0)
        self.column.setSpacing(px(8))

    def show_steps(self, steps):
        """steps: [(text, state)] with state wait / run / done / warn / fail / unknown (could not be checked)."""
        while len(self.rows) < len(steps):
            line = QHBoxLayout()
            line.setSpacing(px(10))
            mark = StepIcon()
            words = Paragraph(objectName="desc")
            words.setWordWrap(True)
            line.addWidget(mark)
            line.addWidget(words, 1)
            self.column.addLayout(line)
            self.rows.append((mark, words))
        for i, (mark, words) in enumerate(self.rows):
            if i >= len(steps):
                mark.set_state("wait")
            mark.setVisible(i < len(steps))
            words.setVisible(i < len(steps))
        for (mark, words), (text, state) in zip(self.rows, steps):
            mark.set_state(state)
            words.setText(text)
            words.setStyleSheet(f"color: {C['text'] if state in ('run', 'done') else C['text2']};")

        self.fit_rows()

    def fit_rows(self):
        for mark, words in self.rows:
            if not words.isHidden():
                words.ensurePolished()
                width = max(1, self.width() - mark.width() - px(10))
                height = words.fontMetrics().boundingRect(0, 0, width, 10000,
                                                           int(Qt.TextFlag.TextWordWrap), words.text()).height()
                words.setMinimumHeight(max(mark.height(), height + px(3)))
        self.column.invalidate()
        self.setMinimumHeight(self.column.minimumSize().height())

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if event.oldSize().width() != event.size().width():
            self.fit_rows()


class Gear(QPushButton):
    """The quiet icon next to the main button: opens the list of what exactly will be done."""

    def __init__(self):
        super().__init__(objectName="gear")
        self.setFixedSize(px(32), px(32))
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip(tr("Выбрать, что настроить", "Choose what to set up"))
        self.setAccessibleName(self.toolTip())

    def enterEvent(self, event):
        super().enterEvent(event)
        self.update()

    def leaveEvent(self, event):
        super().leaveEvent(event)
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        active = self.underMouse() or self.hasFocus()
        if active:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(color_q("hover"))
            p.drawRoundedRect(QRectF(self.rect()), px(9), px(9))
        side = px(18)
        icons.paint(p, "settings", QRectF((self.width() - side) / 2, (self.height() - side) / 2, side, side),
                    C["text2"] if active else C["text3"], 1.5)


class Hero(QFrame):
    """The main card: egg, title, one sentence, the action zone and when it was checked."""
    action = Signal(str)

    def __init__(self):
        super().__init__(objectName="hero")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        column = QVBoxLayout(self)
        column.setContentsMargins(px(32), px(24), px(32), px(20))
        column.setSpacing(px(9))
        self.egg = Egg("plain", px(EGG[0]), px(EGG[1]))
        column.addWidget(self.egg, 0, Qt.AlignmentFlag.AlignHCenter)
        column.addSpacing(px(11))
        self.title = Paragraph(objectName="heroTitle")
        self.title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.title.setWordWrap(True)
        self.title.setAccessibleName("")
        column.addWidget(self.title)
        self.text = Paragraph(objectName="heroText")
        self.text.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.text.setWordWrap(True)
        self.text.setFixedWidth(px(480))     # a wrapped label needs a width; resizeEvent keeps it inside
        column.addWidget(self.text, 0, Qt.AlignmentFlag.AlignHCenter)
        column.addSpacing(px(17))
        self.buttons = QBoxLayout(QBoxLayout.Direction.LeftToRight)
        self.buttons.setSpacing(px(8))
        self.buttons.addStretch()
        self.buttons.addStretch()
        column.addLayout(self.buttons)
        self.steps = StepList()
        self.steps.setFixedWidth(px(360))   # centred lists need a width, or their lines wrap and clip
        self.steps.hide()
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setRange(0, 1000)
        self.bar.setFixedWidth(px(360))   # centred lists need a width, or their lines wrap and clip
        self.bar.hide()
        column.addWidget(self.bar, 0, Qt.AlignmentFlag.AlignHCenter)
        column.addWidget(self.steps, 0, Qt.AlignmentFlag.AlignHCenter)
        self.more = QPushButton(objectName="link")
        self.more.setCursor(Qt.CursorShape.PointingHandCursor)
        self.more.clicked.connect(self.toggle_details)
        self.more.hide()
        column.addWidget(self.more, 0, Qt.AlignmentFlag.AlignHCenter)
        self.details = StepList()
        self.details.setFixedWidth(px(360))   # centred lists need a width, or their lines wrap and clip
        self.details.hide()
        column.addWidget(self.details, 0, Qt.AlignmentFlag.AlignHCenter)
        column.addSpacing(px(6))
        self.when = QLabel(objectName="small")
        self.when.setAlignment(Qt.AlignmentFlag.AlignCenter)
        column.addWidget(self.when)
        self.shown = None
        self.progress_value = 0.0

    def minimumSizeHint(self):
        """The measured widths of the texts follow the card, they don't hold it open in a narrow window."""
        return QSize(px(264), super().minimumSizeHint().height())

    def show_state(self, state, title, text, actions=(), when="", busy_text=""):
        """actions: [(key, caption, kind)] — one main action; kind big / secondary."""
        key = (state, title, text, tuple(actions), busy_text)
        self.egg.set_state(state) if not self.egg.busy() else None
        if key == self.shown:
            self.when.setText(when)
            return
        changed_words = self.shown is None or self.shown[1:3] != (title, text)
        self.shown = key
        self.title.setText(title)
        self.text.setText(text)
        self.fit_text()
        self.setAccessibleDescription(f"{title}. {text}")
        if changed_words and self.isVisible():
            soft(self.title)
            soft(self.text)
        while self.buttons.count() > 2:
            item = self.buttons.takeAt(1)
            if item.widget():
                item.widget().hide()         # gone now, not when the event loop gets to deleting it
                item.widget().deleteLater()
        for index, (action_key, caption, kind) in enumerate(actions):
            button = QPushButton(busy_text or caption, objectName="big" if kind == "big" else "")
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.setMinimumHeight(px(44) if kind == "big" else px(34))
            button.setEnabled(not busy_text)
            button.clicked.connect(lambda _c=False, k=action_key: self.action.emit(k))
            button.ensurePolished()
            button.setMinimumWidth(button.sizeHint().width())       # never cut the words
            self.buttons.insertWidget(1 + index, button)
        if actions and not busy_text:
            choose = Gear()
            choose.clicked.connect(lambda: self.action.emit("choose"))
            balance = QWidget(objectName="balance")     # the main button stays in the middle of the card
            balance.setFixedSize(choose.size())
            self.buttons.insertWidget(1, balance)
            self.buttons.insertWidget(2 + len(actions), choose, 0, Qt.AlignmentFlag.AlignVCenter)
        self.when.setText(when)
        self.fit_buttons()

    def fit_buttons(self):
        """The buttons stand in a line; in a card too narrow for it, one under another."""
        items = [self.buttons.itemAt(i).widget() for i in range(self.buttons.count())]
        items = [item for item in items if item is not None]
        room = self.width() - px(64)
        need = lambda parts: sum(max(w.sizeHint().width(), w.minimumWidth()) for w in parts) + px(8) * len(parts)
        shown = [item for item in items if item.objectName() != "balance"]
        stack = need(shown) > room
        for item in items:
            if item.objectName() == "balance":
                item.setVisible(not stack and need(items) <= room)
            self.buttons.setAlignment(item, Qt.AlignmentFlag.AlignCenter if stack else Qt.AlignmentFlag.AlignVCenter)
        self.buttons.setDirection(QBoxLayout.Direction.TopToBottom if stack else QBoxLayout.Direction.LeftToRight)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.fit_text()
        self.fit_lists()
        self.fit_buttons()

    def fit_lists(self):
        width = max(px(220), min(px(360), self.width() - px(64)))
        for widget in (self.steps, self.bar, self.details):
            widget.setFixedWidth(width)

    def fit_text(self):
        """A centred wrapped label gets no height for its width from the layout: measure it here."""
        width = max(px(200), min(px(480), self.width() - px(64)))
        self.text.setFixedWidth(width)
        rect = self.text.fontMetrics().boundingRect(0, 0, width, 10000, int(Qt.TextFlag.TextWordWrap |
                                                    Qt.AlignmentFlag.AlignHCenter), self.text.text())
        self.text.setFixedHeight(rect.height() + 2)
        title = self.title.fontMetrics().boundingRect(0, 0, max(1, self.width() - px(64)), 10000,
                                                       int(Qt.TextFlag.TextWordWrap), self.title.text())
        self.title.setMinimumHeight(title.height() + 2)

    def show_steps(self, steps, progress=None):
        # Leave room for all eight checks above the scroll edge on a standard window.
        self.egg.setFixedSize(px(72 if steps else EGG[0]), px(90 if steps else EGG[1]))
        self.steps.setVisible(bool(steps))
        if steps:
            self.steps.show_steps(steps)
            current = next((i for i, (_, state) in enumerate(steps) if state == "run"), len(steps) - 1)
            label = self.steps.rows[current][1]
            QTimer.singleShot(0, label, lambda: self.reveal_step(label))
        self.bar.setVisible(progress is not None)
        if progress is not None:
            motion.tween(self, self.progress_value, float(progress), 500,
                         lambda v: (setattr(self, "progress_value", float(v)), self.bar.setValue(int(float(v) * 1000))))

    def reveal_step(self, label):
        area = self.parentWidget()
        while area and not isinstance(area, QScrollArea):
            area = area.parentWidget()
        if area and label.isVisible():
            area.ensureWidgetVisible(label, 0, px(48))

    def show_details(self, items):
        """«Что проверили»: [(text, state)] under the result."""
        if items == getattr(self, "_last_details", None):
            return
        self._last_details = list(items)
        self.detail_items = items
        self.more.setVisible(bool(items))
        self.more.setText(tr("Что проверили", "What was checked") + (" ▴" if self.details.isVisible() else " ▾"))
        if items:
            self.details.show_steps(items)
        else:
            self.details.hide()

    def toggle_details(self):
        opening = self.more.property("open") is not True
        self.more.setProperty("open", opening)
        motion.expand(self.details, opening)
        self.more.setText(tr("Что проверили", "What was checked") + (" ▴" if opening else " ▾"))


def section(text):
    caption = QLabel(text, objectName="section")
    return caption


def checked_at(stamp):
    """«Проверено сегодня в 14:20» / «вчера» / a date."""
    if not stamp:
        return ""
    now = time.localtime()
    then = time.localtime(stamp)
    clock = time.strftime("%H:%M", then)
    if then.tm_yday == now.tm_yday and then.tm_year == now.tm_year:
        return tr(f"Проверено сегодня в {clock}", f"Checked today at {clock}")
    if time.time() - stamp < 2 * 86400 and (now.tm_yday - then.tm_yday) % 366 == 1:
        return tr(f"Проверено вчера в {clock}", f"Checked yesterday at {clock}")
    return tr("Проверено ", "Checked ") + time.strftime("%d.%m.%Y", then)


class CheckList(QWidget):
    """«Настроено 4 из 5 ›»: one quiet line; a click unfolds the steps, each with a drawn tick or an empty ring."""

    def __init__(self, steps, parent=None):
        super().__init__(parent)
        from PySide6.QtWidgets import QPushButton
        from ui import icons
        done = sum(1 for ok, _text in steps if ok)
        box = QVBoxLayout(self)
        box.setContentsMargins(0, px(4), 0, 0)
        box.setSpacing(px(4))
        self.toggle = QPushButton(objectName="quietLink")
        self.toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle.setFlat(True)
        self.summary = (tr(f"Настроено: {done} из {len(steps)}", f"Set up: {done} of {len(steps)}")
                        if done < len(steps) else tr("Всё настроено", "All set up"))
        self.toggle.setText(self.summary + "  ›")
        self.toggle.setStyleSheet(f"QPushButton {{ border: none; background: transparent; padding: 0; text-align: left;"
                                  f" color: {C["green"] if done == len(steps) else C["text2"]}; font-size: 12.5px; }}")
        box.addWidget(self.toggle, 0, Qt.AlignmentFlag.AlignLeft)
        self.details = QWidget(self)
        lines = QVBoxLayout(self.details)
        lines.setContentsMargins(0, px(2), 0, 0)
        lines.setSpacing(px(5))
        for ok, text in steps:
            line = QHBoxLayout()
            line.setSpacing(px(8))
            mark = QLabel(self.details)
            mark.setPixmap(icons.pixmap("check" if ok else "dot", C["green"] if ok else C["text3"], 14))
            mark.setFixedSize(px(16), px(16))
            line.addWidget(mark, 0, Qt.AlignmentFlag.AlignTop)
            words = Paragraph(text, self.details, objectName="desc")
            words.setWordWrap(True)
            line.addWidget(words, 1)
            lines.addLayout(line)
        box.addWidget(self.details)
        self.details.hide()
        self.toggle.clicked.connect(self.flip)

    def flip(self):
        self.details.setVisible(not self.details.isVisible())
        self.toggle.setText(self.summary + ("  ˅" if self.details.isVisible() else "  ›"))
