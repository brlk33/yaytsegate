"""The soft surfaces that float above the window: the shadow they share, the veil under a dialog, menus and the
island at the bottom (what is going on now, what has just been done).

One look for all of them: a light surface, large round corners, a hairline edge and a wide shadow without a hard rim.
"""
from collections import OrderedDict
import math
import re
import time

from PySide6.QtCore import QEvent, QPoint, QPointF, QRect, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFontMetrics, QHelpEvent, QIcon, QPainter, QPen, QPixmap
from PySide6.QtWidgets import QAbstractItemView, QMenu, QVBoxLayout, QWidget

from ui import busy, clock, icons, motion, tokens
from ui.components import color_q, font, semibold
from ui.hub import hub


def px(value):
    from interface import px as scaled
    return scaled(value)


def dark():
    return tokens.THEME.name == "dark"


_DRAWN = OrderedDict()          # finished surfaces: a menu that fades in must not draw its shadow on every frame


def surface(p, rect, radius, spread, opacity=1.0):
    """A rounded surface: a hairline and a wide, barely visible glow under it, as macOS does it. `spread`: how far the
    glow reaches (leave that much room around)."""
    width, height, reach = round(rect.width()), round(rect.height()), math.ceil(spread)
    ratio = p.device().devicePixelRatio() if p.device() is not None else 1.0
    key = (width, height, radius, reach, ratio, tokens.THEME.name)
    picture = _DRAWN.get(key)
    if picture is None:
        picture = QPixmap(round((width + 2 * reach) * ratio), round((height + 2 * reach) * ratio))
        picture.setDevicePixelRatio(ratio)
        picture.fill(Qt.GlobalColor.transparent)
        _draw_surface(QPainter(picture), QRectF(reach, reach, width, height), radius, spread)
        _DRAWN[key] = picture
        while len(_DRAWN) > 8:
            _DRAWN.popitem(last=False)
    _DRAWN.move_to_end(key)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)        # whatever is drawn on the surface next is smooth too
    before = p.opacity()
    p.setOpacity(before * opacity)
    p.drawPixmap(QPointF(rect.left() - reach, rect.top() - reach), picture)
    p.setOpacity(before)


def _draw_surface(p, rect, radius, spread):
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(Qt.PenStyle.NoPen)
    steps = max(6, int(spread))
    whole = .26 if dark() else .075
    weights = [((step + 1) / steps) ** 2 for step in range(steps)]
    for step, weight in enumerate(weights):
        grow = spread * .86 * (1 - step / steps)
        ink = QColor(0, 0, 0) if dark() else QColor(60, 40, 36)
        ink.setAlphaF(whole * weight / sum(weights))
        p.setBrush(ink)
        p.drawRoundedRect(rect.adjusted(-grow, -grow * .8, grow, grow).translated(0, spread * .12), radius + grow,
                          radius + grow)
    p.setBrush(color_q("surface"))
    p.setPen(QPen(color_q("line2"), 1))
    p.drawRoundedRect(rect.adjusted(.5, .5, -.5, -.5), radius, radius)
    p.end()


class Veil(QWidget):
    """The window goes a little darker under a dialog, so that the eye stays on the question."""

    def __init__(self, host):
        super().__init__(host)
        self.amount, self.press = 0.0, None      # press: what a click beside the dialog does
        self.setGeometry(host.rect())
        host.installEventFilter(self)
        self.show()
        self.raise_()
        motion.tween(self, 0.0, 1.0, 240, self._set)

    def _set(self, value):
        self.amount = float(value)
        self.update()

    def eventFilter(self, watched, event):
        if event.type() == QEvent.Type.Resize:
            self.setGeometry(watched.rect())
        return False

    def mousePressEvent(self, event):
        event.accept()
        if self.press is not None:
            self.press()

    def leave(self):
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        motion.tween(self, self.amount, 0.0, 200, self._set, done=lambda: (self.hide(), self.deleteLater()))

    def paintEvent(self, event):
        p = QPainter(self)
        ink = QColor(0, 0, 0) if dark() else QColor(40, 34, 24)
        ink.setAlphaF((.38 if dark() else .16) * self.amount)
        p.fillRect(self.rect(), ink)


class Menu(QMenu):
    """A menu as on macOS: a tick at the current choice, the row under the pointer in the accent colour."""

    def __init__(self, *args):
        super().__init__(*args)
        self.room, self.inset = px(22), px(6)        # for the shadow; between the edge and the rows
        self.current = None
        self.setWindowFlags(self.windowFlags() | Qt.WindowType.FramelessWindowHint |
                            Qt.WindowType.NoDropShadowWindowHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setFont(font("callout"))
        pad = self.room + self.inset
        self.setStyleSheet(f"QMenu {{ background: transparent; border: none; border-radius: 0; padding: {pad}px; }} "
                           f"QMenu::item {{ padding: {px(5)}px {px(12)}px; margin: 0; border: none; "
                           f"min-height: {px(16)}px; }} "
                           f"QMenu::separator {{ height: 1px; margin: {px(5)}px {px(10)}px; }}")
        self.aboutToShow.connect(self.measure)

    def addMenu(self, *args):
        if len(args) == 1 and isinstance(args[0], QMenu):
            return super().addMenu(args[0])
        menu = Menu(self)
        if args and isinstance(args[0], QIcon):
            menu.setIcon(args[0])
            args = args[1:]
        menu.setTitle(args[0] if args else "")
        super().addMenu(menu)
        return menu

    def _ticks(self):
        return self.current is not None or any(action.isCheckable() for action in self.actions())

    def _text_at(self):
        """Where the words of every row begin, from the row's left edge."""
        return (px(26) if self._ticks() else px(11)) + (
            px(25) if any(not action.icon().isNull() for action in self.actions()) else 0)

    def measure(self):
        metrics = QFontMetrics(self.font())
        widest = max((metrics.horizontalAdvance(action.text().replace("&", "")) for action in self.actions()
                      if not action.isSeparator()), default=0)
        need = self._text_at() + widest + px(26) + 2 * (self.room + self.inset)
        if self.minimumWidth() < need:
            self.setMinimumWidth(need)

    def drop(self, button, current=None, right=False):
        """Open at a button. With a current choice its row lies over the button, as macOS does it."""
        self.current = current
        self.setMinimumWidth(max(self.minimumWidth(), button.width() + 2 * self.room))
        self.measure()
        size = self.sizeHint()
        if current is not None:
            row = self.actionGeometry(current)
            y = button.height() / 2 - row.center().y()
        else:
            y = button.height() + px(6) - self.room
        x = button.width() + self.room - size.width() if right else -self.room
        self.exec(button.mapToGlobal(QPoint(round(x), round(y))))

    def showEvent(self, event):
        super().showEvent(event)
        host = self.parentWidget()
        if isinstance(host, Menu) and host.isVisible() and self.x() > host.x():   # two shadows: no gap between
            self.move(self.x() - 2 * self.room + px(4), self.y())
        if motion.enabled():
            motion.tween(self, 0.0, 1.0, 130, lambda v: self.setWindowOpacity(float(v)))

    def paintEvent(self, event):
        p = QPainter(self)
        room = self.room
        card = QRectF(self.rect()).adjusted(room, room, -room, -room)
        surface(p, card, px(15), room * .95)
        p.setClipRect(card.adjusted(0, self.inset / 2, 0, -self.inset / 2))
        p.setFont(self.font())
        left, active = self._text_at(), self.activeAction()
        for action in self.actions():
            if not action.isVisible():
                continue
            r = QRectF(self.actionGeometry(action))
            if action.isSeparator():
                p.setPen(QPen(color_q("line"), 1))
                y = r.center().y()
                p.drawLine(QPointF(r.left() + px(10), y), QPointF(r.right() - px(10), y))
                continue
            lit = action is active and action.isEnabled()
            if lit:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(color_q("accent"))
                p.drawRoundedRect(r, px(9), px(9))      # the card's corner less the gap: both curves run together
            ink = QColor("#FFFFFF") if lit else color_q("text" if action.isEnabled() else "text3")
            if action is self.current or action.isCheckable() and action.isChecked():
                side = px(13)
                icons.paint(p, "check", QRectF(r.left() + px(8), r.center().y() - side / 2, side, side), ink, 2.4)
            if not action.icon().isNull():
                side = px(17)
                spot = QRect(round(r.left() + left - px(25)), round(r.center().y() - side / 2), side, side)
                action.icon().paint(p, spot, Qt.AlignmentFlag.AlignCenter,
                                    QIcon.Mode.Normal if action.isEnabled() else QIcon.Mode.Disabled)
            p.setPen(ink)
            p.drawText(r.adjusted(left, 0, -px(8), 0), int(Qt.AlignmentFlag.AlignVCenter | Qt.TextFlag.TextHideMnemonic),
                       action.text())
            if action.menu() is not None:
                side = px(13)
                icons.paint(p, "chevron", QRectF(r.right() - side - px(6), r.center().y() - side / 2, side, side), ink, 1.8)


class Popover(QWidget):
    """A list with a search that opens at a button, on the same surface as the menus."""

    def __init__(self, host):
        super().__init__(host, Qt.WindowType.Popup | Qt.WindowType.FramelessWindowHint |
                         Qt.WindowType.NoDropShadowWindowHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        self.room = px(22)
        pad = self.room + px(8)
        self.column = QVBoxLayout(self)
        self.column.setContentsMargins(pad, pad, pad, pad)
        self.column.setSpacing(px(6))

    def drop(self, button, width, height):
        self.resize(width + 2 * self.room, height + 2 * self.room)
        area = button.screen().availableGeometry()
        spot = button.mapToGlobal(QPoint(-self.room, button.height() + px(6) - self.room))
        self.move(max(area.left(), min(spot.x(), area.right() - self.width())),
                  max(area.top(), min(spot.y(), area.bottom() - self.height())))
        self.show()
        if motion.enabled():
            motion.tween(self, 0.0, 1.0, 130, lambda v: self.setWindowOpacity(float(v)))

    def paintEvent(self, event):
        p = QPainter(self)
        room = self.room
        surface(p, QRectF(self.rect()).adjusted(room, room, -room, -room), px(14), room * .95)


class Island(QWidget):
    """A small rounded card at the bottom of the window. `wait` shows what is being done (a ring turns, the window
    stays usable); `say` shows what has just been done and leaves by itself."""

    def __init__(self, host):
        super().__init__(host)
        self.host, self.text, self.tone, self.opacity, self.since = host, "", "", 0.0, 0.0
        self.leaving = False
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setFont(font("callout"))
        self.room = px(22)
        self.timer = QTimer(self, singleShot=True, interval=3200)
        self.timer.timeout.connect(self.leave)
        self.turn = clock.Ticker(self)
        self.turn.timeout.connect(self.update)
        host.installEventFilter(self)
        self.hide()

    def eventFilter(self, watched, event):
        if event.type() == QEvent.Type.Resize and self.isVisible():
            self.setGeometry(self.place())
        return False

    def place(self):
        f = QFontMetrics(self.font())
        width = min(self.host.width() - px(24), f.horizontalAdvance(self.text) + px(64)) + 2 * self.room
        height = px(46) + 2 * self.room
        return QRect((self.host.width() - width) // 2, self.host.height() - height - px(6), width, height)

    def wait(self, text):
        self.since = time.monotonic() if self.tone != "busy" else self.since
        self.timer.stop()
        self._show(text, "busy")
        self.turn.start()
        return self

    def say(self, text, tone="ok"):
        self.turn.stop()
        self._show(text, tone)
        self.timer.start()

    setText = wait          # the status line of a long action

    def _show(self, text, tone):
        self.text, self.tone, self.leaving = text, tone, False
        self.setAccessibleName(text)
        spot = self.place()
        if not self.isVisible():
            self.setGeometry(spot.translated(0, px(18)))
            self.show()
        self.raise_()
        motion.slide(self, spot, 340)
        motion.tween(self, self.opacity, 1.0, 220, self._fade)
        self.update()

    def leave(self):
        if self.leaving:
            return
        self.leaving = True
        self.timer.stop()
        motion.slide(self, self.geometry().translated(0, px(12)), 240, "in")
        motion.tween(self, self.opacity, 0.0, 220, lambda v: self._fade(v) if self.leaving else None,
                     done=lambda: self._gone() if self.leaving else None)

    def _gone(self):
        self.turn.stop()
        self.hide()

    def _fade(self, value):
        self.opacity = float(value)
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setOpacity(self.opacity)
        card = QRectF(self.rect()).adjusted(self.room, self.room, -self.room, -self.room)
        surface(p, card, card.height() / 2, self.room * .85)
        side = px(20)
        mark = QRectF(card.left() + px(16), card.center().y() - side / 2, side, side)
        if self.tone == "busy":
            busy.ring(p, mark.adjusted(1.5, 1.5, -1.5, -1.5), color_q("accent"), 2.2, self.since, color_q("line2"))
        else:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(color_q("ok" if self.tone == "ok" else "accent"))
            p.drawEllipse(mark)
            inner = mark.adjusted(side * .26, side * .26, -side * .26, -side * .26)
            if self.tone == "ok":
                icons.paint(p, "check", inner, color_q("surface"), 3.0)
            else:
                f = font("callout")
                semibold(f)
                p.setFont(f)
                p.setPen(color_q("surface"))
                p.drawText(mark, int(Qt.AlignmentFlag.AlignCenter), "i")
                p.setFont(self.font())
        p.setPen(color_q("text"))
        text = card.adjusted(px(46), 0, -px(16), 0)
        p.drawText(text, int(Qt.AlignmentFlag.AlignVCenter),
                   QFontMetrics(self.font()).elidedText(self.text, Qt.TextElideMode.ElideRight, int(text.width()) + 2))


FLAGS = re.compile("[\U0001F1E6-\U0001F1FF]{2}\\s*")      # Windows has no flag pictures: it would show two letters


class Tip(QWidget):
    """The small note under the pointer, on the same soft surface. One for the whole program."""

    def __init__(self):
        super().__init__(None, Qt.WindowType.ToolTip | Qt.WindowType.FramelessWindowHint |
                         Qt.WindowType.NoDropShadowWindowHint | Qt.WindowType.WindowTransparentForInput)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
        self.text, self.about = "", None

    def tell(self, about, text, spot):
        text = FLAGS.sub("", text).strip()
        if not text:
            self.leave()
            return
        if self.isVisible() and (about, text) == (self.about, self.text):
            return
        self.about, self.text = about, text
        self.setFont(font("small"))
        self.room = px(18)
        words = self._words(px(300))
        self.resize(words.width() + 2 * (self.room + px(11)), words.height() + 2 * (self.room + px(7)))
        area = (about.screen() or self.screen()).availableGeometry()
        x = min(max(area.left() - self.room, spot.x() - self.room), area.right() - self.width() + self.room)
        y = spot.y() + px(20) - self.room
        if y + self.height() - self.room > area.bottom():
            y = spot.y() - px(8) - self.height() + self.room
        self.move(x, y)
        self.setWindowOpacity(0.0 if motion.enabled() else 1.0)
        self.show()
        self.update()
        motion.tween(self, 0.0, 1.0, 140, lambda v: self.setWindowOpacity(float(v)))

    def _words(self, width):
        return QFontMetrics(self.font()).boundingRect(QRect(0, 0, width, 4000), self.HOW, self.text)

    HOW = int(Qt.AlignmentFlag.AlignLeft | Qt.TextFlag.TextWordWrap | Qt.TextFlag.TextWrapAnywhere)

    def leave(self):
        self.about = None
        self.hide()

    def paintEvent(self, event):
        p = QPainter(self)
        card = QRectF(self.rect()).adjusted(self.room, self.room, -self.room, -self.room)
        surface(p, card, px(9), self.room * .9)
        p.setPen(color_q("text2"))
        p.drawText(card.adjusted(px(11), px(7), -px(11) + 2, -px(7) + 2), self.HOW, self.text)


def shown_whole(widget, text):
    """The note would only repeat what can be read already."""
    words = getattr(widget, "text", None)
    if not callable(words):
        return False
    try:
        return str(words()) == text and QFontMetrics(widget.font()).horizontalAdvance(text) <= widget.width()
    except TypeError:
        return False


def install_tips(app):
    if hasattr(app, "_tip"):
        return
    app._tip = tip = Tip()

    def ask(watched, event):
        if not isinstance(watched, QWidget) or not isinstance(event, QHelpEvent):
            return False
        view = watched.parentWidget()
        if isinstance(view, QAbstractItemView) and watched is view.viewport():
            text = str(view.indexAt(event.pos()).data(Qt.ItemDataRole.ToolTipRole) or "")
        else:
            text = watched.toolTip()
            if not text:
                return False            # the widget around it may have one
        if text and not shown_whole(watched, text):
            tip.tell(watched, text, event.globalPos())
        else:
            tip.leave()
        return True

    def leave(watched, event):
        if tip.about is not None and (event.type() not in (QEvent.Type.Leave, QEvent.Type.Hide) or watched is tip.about):
            tip.leave()
        return False
    hub(app).add((QEvent.Type.ToolTip,), ask)
    hub(app).add((QEvent.Type.Leave, QEvent.Type.Hide, QEvent.Type.MouseButtonPress, QEvent.Type.Wheel,
                  QEvent.Type.KeyPress, QEvent.Type.WindowDeactivate), leave)


class Zoom(QWidget):
    """A change of the interface size. The picture of the old window grows (or shrinks) to the new size, the window is
    rebuilt under it, and the picture melts away: the eye sees one movement instead of a pause and a jump."""

    def __init__(self, host, picture, ratio, rebuild, done):
        super().__init__(host)
        self.picture, self.ratio, self.rebuild, self.done = picture, ratio, rebuild, done
        self.at, self.opacity = 1.0, 1.0
        self.setGeometry(host.rect())
        self.setAttribute(Qt.WidgetAttribute.WA_NoSystemBackground, True)
        self.side = px(tokens.SIDEBAR_WIDTH)
        self.show()
        self.raise_()
        motion.tween(self, 1.0, ratio, 260, self._grow, done=self._swap)

    def _grow(self, value):
        self.at = float(value)
        self.update()

    def _swap(self):
        self.rebuild()
        self.raise_()
        motion.tween(self, 1.0, 0.0, 200, self._fade, done=self._gone)

    def _fade(self, value):
        self.opacity = float(value)
        self.update()

    def _gone(self):
        self.hide()
        self.deleteLater()
        self.done()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setOpacity(self.opacity)
        if self.at < 1:
            p.fillRect(self.rect(), color_q("bg"))
            p.fillRect(QRectF(0, 0, self.side * self.at, self.height()), color_q("side"))
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, self.at != 1)
        p.scale(self.at, self.at)
        p.drawPixmap(0, 0, self.picture)


class Steps(QWidget):
    """A track with stops and a round knob, like the text size in macOS: a small letter on the left, a big one on the
    right. Click, drag, or the arrow keys."""
    chosen = Signal(int)

    def __init__(self, count, current, accessible=""):
        super().__init__()
        self.count, self.current, self.at = count, current, float(current)
        self.held = False
        self.setFixedSize(px(216), px(32))
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.setAccessibleName(accessible)

    def _x(self, at):
        left, right = px(28), self.width() - px(34)
        return left + (right - left) * at / (self.count - 1)

    def _near(self, x):
        return min(range(self.count), key=lambda index: abs(self._x(index) - x))

    def set_current(self, index, emit=False):
        index = max(0, min(self.count - 1, index))
        changed, self.current = index != self.current, index
        motion.tween(self, self.at, float(index), 180, self._move,
                     done=lambda: self.chosen.emit(index) if emit and changed and self.current == index else None)

    def _move(self, value):
        if not self.held:
            self.at = float(value)
            self.update()

    def mousePressEvent(self, event):
        self.held = True
        self.mouseMoveEvent(event)

    def mouseMoveEvent(self, event):
        if self.held:
            left, right = self._x(0), self._x(self.count - 1)
            self.at = (max(left, min(right, event.position().x())) - left) / (right - left) * (self.count - 1)
            self.update()

    def mouseReleaseEvent(self, event):
        self.held = False
        self.set_current(self._near(event.position().x()), emit=True)

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Left, Qt.Key.Key_Right):
            self.set_current(self.current + (1 if event.key() == Qt.Key.Key_Right else -1), emit=True)
        else:
            super().keyPressEvent(event)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        y = self.height() / 2
        f = font("body")
        for size, box in ((11, QRectF(0, 0, px(16), self.height())), (19, QRectF(self.width() - px(20), 0, px(20), self.height()))):
            f.setPixelSize(px(size))
            p.setFont(f)
            p.setPen(color_q("text2"))
            p.drawText(box, int(Qt.AlignmentFlag.AlignCenter), "A")
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(color_q("line2"))
        p.drawRoundedRect(QRectF(self._x(0), y - 1.5, self._x(self.count - 1) - self._x(0), 3), 1.5, 1.5)
        for index in range(self.count):
            p.drawEllipse(QPointF(self._x(index), y), 3, 3)
        spot, r = QPointF(self._x(self.at), y), px(9)
        for grow, alpha in ((2, 8), (1, 14)):
            p.setBrush(QColor(0, 0, 0, alpha))
            p.drawEllipse(spot + QPointF(0, .8), r + grow, r + grow)
        p.setBrush(QColor("#FFFFFF"))
        p.setPen(QPen(color_q("accent") if self.hasFocus() else QColor(0, 0, 0, 22), 1))
        p.drawEllipse(spot, r, r)
