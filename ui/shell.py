"""The window frame of the new interface: the sidebar with a sliding selection, page headers, the segmented control
with a gliding thumb and a quiet toast. Built from ui.tokens; motion from ui.motion."""
from PySide6.QtCore import QRect, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QFontMetrics, QPainter, QPen
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QSizePolicy, QVBoxLayout, QWidget

from ui import icons, motion, tokens
from ui.components import color_q, font
from ui.tokens import MOTION, RADIUS


def scaled(value):
    from interface import px
    return px(value)


class IconButton(QPushButton):
    """A 32 × 32 button without a frame (language and theme). Its symbol shows what it switches TO and changes with
    a turn and a fade (−70° → 0, .6 → 1, 380 ms)."""

    def __init__(self, tooltip=""):
        super().__init__()
        self.symbol, self.text_mark, self.swap = "", "", 1.0
        self.setFixedSize(scaled(32), scaled(32))
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setStyleSheet("QPushButton { border: none; background: transparent; }")
        self.set_tip(tooltip)
        self.hover = motion.Hover(self)

    def set_tip(self, text):
        self.setToolTip(text)
        self.setAccessibleName(text)

    def show_symbol(self, symbol="", text="", animate=True):
        changed = (symbol, text) != (self.symbol, self.text_mark)
        self.symbol, self.text_mark = symbol, text
        if changed and animate and self.isVisible():
            motion.tween(self, 0.0, 1.0, 380, self._swap)
        else:
            self.swap = 1.0
            self.update()

    def _swap(self, value):
        self.swap = float(value)
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect())
        if self.hover.amount or self.isDown():
            back = color_q("hover")
            back.setAlphaF(back.alphaF() * (1 if self.isDown() else self.hover.amount))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(back)
            p.drawRoundedRect(r, RADIUS["control"], RADIUS["control"])
        if self.hasFocus() and self.property("keyboard"):
            p.setPen(color_q("accent"))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(r.adjusted(1, 1, -1, -1), RADIUS["control"], RADIUS["control"])
        p.translate(r.center())
        p.rotate(-70 * (1 - self.swap))
        k = .6 + .4 * self.swap
        p.scale(k, k)
        p.setOpacity(self.swap)
        ink = color_q("text2")
        if self.text_mark:
            f = font("small")
            f.setPixelSize(scaled(12))
            f.setWeight(QFont.Weight(600))
            f.setLetterSpacing(QFont.SpacingType.PercentageSpacing, 104)
            p.setFont(f)
            box = QRectF(-scaled(14), -scaled(9), scaled(28), scaled(18))
            p.setPen(ink)
            p.drawText(box, Qt.AlignmentFlag.AlignCenter, self.text_mark)
        elif self.symbol:
            side = scaled(16)
            icons.paint(p, self.symbol, QRectF(-side / 2, -side / 2, side, side), ink, 1.7)


class NavButton(QPushButton):
    """One of the three destinations: a symbol on a coloured tile, a one-line caption (elided) and a count."""

    def __init__(self, title, symbol, tile):
        super().__init__()
        self.title, self.symbol, self.tile, self.count, self.compact = title, symbol, tile, "", False
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedHeight(scaled(40))
        self.setToolTip(title)
        self.setAccessibleName(title)
        self.setStyleSheet("QPushButton { border: none; background: transparent; }")
        self.hover = motion.Hover(self)

    def set_count(self, text):
        self.count = str(text or "")
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect())
        if self.hover.target and not self.underMouse():
            QTimer.singleShot(0, self, self.hover.settle)
        if self.hover.amount and not self.isChecked():
            back = color_q("hover")
            back.setAlphaF(back.alphaF() * self.hover.amount)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(back)
            p.drawRoundedRect(r, RADIUS["control"], RADIUS["control"])
        side = scaled(24)
        plate = QRectF(scaled(10), (self.height() - side) / 2, side, side)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(self.tile))
        p.drawRoundedRect(plate, scaled(6), scaled(6))
        icons.paint(p, self.symbol, plate.adjusted(side * .2, side * .2, -side * .2, -side * .2), "#FFFFFF", 1.7)
        if self.hasFocus() and self.property("keyboard"):
            p.setPen(color_q("accent"))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(r.adjusted(1, 1, -1, -1), RADIUS["control"], RADIUS["control"])
        if self.compact:
            return
        f = font("body")
        if self.isChecked():
            f.setWeight(QFont.Weight(600))
        p.setFont(f)
        p.setPen(color_q("text"))
        left = plate.right() + scaled(11)
        right = scaled(10)
        if self.count:
            c = font("small")
            p.setFont(c)
            room = QFontMetrics(c).horizontalAdvance(self.count) + scaled(6)
            p.setPen(color_q("text3"))
            p.drawText(QRectF(0, 0, self.width() - right, self.height()),
                       Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, self.count)
            right += room
            p.setFont(f)
            p.setPen(color_q("text"))
        text = QFontMetrics(f).elidedText(self.title, Qt.TextElideMode.ElideRight, int(self.width() - left - right))
        p.drawText(QRectF(left, 0, self.width() - left - right, self.height()), Qt.AlignmentFlag.AlignVCenter, text)


class Plate(QWidget):
    """The selection under the current item: a white surface with a soft shadow that moves and changes height
    (340 ms)."""

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect()).adjusted(1, 1, -1, -2)
        shadow = QColor(0, 0, 0, 22 if tokens.THEME.name == "light" else 70)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(shadow)
        p.drawRoundedRect(r.translated(0, 1), RADIUS["control"], RADIUS["control"])
        p.setBrush(color_q("surface"))
        p.drawRoundedRect(r, RADIUS["control"], RADIUS["control"])


class MiniStatus(QWidget):
    """The small egg and two lines at the bottom of the sidebar; repeats the big egg's state (no blinking).
    Read by the screen reader."""
    clicked = Signal()

    def __init__(self):
        super().__init__()
        from ui.egg import Egg
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        line = QHBoxLayout(self)
        line.setContentsMargins(scaled(10), scaled(10), scaled(10), scaled(10))
        line.setSpacing(scaled(10))
        self.egg = Egg("plain", scaled(30), scaled(38), small=True)
        line.addWidget(self.egg)
        self.words = QWidget()
        column = QVBoxLayout(self.words)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(0)
        self.title = QLabel()
        f = font("callout")
        f.setWeight(QFont.Weight(600))
        self.title.setFont(f)
        self.note = QLabel()
        self.note.setFont(font("small"))
        self.note.setStyleSheet(f"color: {tokens.color('text2')};")
        column.addWidget(self.title)
        column.addWidget(self.note)
        line.addWidget(self.words, 1)
        self.setAccessibleName("")

    def show_state(self, state, title, note):
        self.egg.set_state(state)
        self.title.setText(title)
        self.note.setText(note)
        self.setAccessibleName(f"{title}. {note}")
        self.setToolTip(f"{title}\n{note}")

    def set_compact(self, compact):
        self.words.setVisible(not compact)

    def mouseReleaseEvent(self, event):
        self.clicked.emit()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(color_q("hover"))
        p.drawRoundedRect(QRectF(self.rect()), scaled(12), scaled(12))


class Sidebar(QWidget):
    """The sidebar of the design: egg, name, language and theme icons; three items with a moving plate; the mini
    status at the bottom. Folds to icons below 820 px."""
    chosen = Signal(int)

    def __init__(self, destinations, version=""):
        """destinations: [(title, symbol, tile colour)]."""
        super().__init__(objectName="sidebar")
        from ui.egg import Egg
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.compact = False
        column = QVBoxLayout(self)
        column.setContentsMargins(scaled(12), scaled(14), scaled(12), scaled(12))
        column.setSpacing(scaled(2))
        self.brand = QWidget()
        brand = QHBoxLayout(self.brand)
        brand.setContentsMargins(scaled(6), 0, 0, 0)
        brand.setSpacing(scaled(9))
        self.brand_egg = Egg("plain", scaled(22), scaled(28), small=True)
        brand.addWidget(self.brand_egg)
        self.names = QLabel("Яйцегейт")
        f = font("headline")
        f.setPixelSize(scaled(15))
        self.names.setFont(f)
        self.names.setToolTip(version)
        brand.addWidget(self.names, 1)
        self.language = IconButton()
        self.theme = IconButton()
        brand.addWidget(self.language)
        brand.addWidget(self.theme)
        column.addWidget(self.brand)
        column.addSpacing(scaled(16))
        self.plate = Plate(self)
        self.plate.hide()
        self.items = []
        for title, symbol, tile in destinations:
            item = NavButton(title, symbol, tile)
            index = len(self.items)
            item.clicked.connect(lambda _c=False, i=index: self.chosen.emit(i))
            self.items.append(item)
            column.addWidget(item)
        column.addStretch()
        self.status = MiniStatus()
        column.addWidget(self.status)
        self.current = -1

    def set_current(self, index, animate=True):
        for i, item in enumerate(self.items):
            item.setChecked(i == index)
            item.hover.settle()
        target = self.items[index].geometry()
        first = self.current < 0 or not self.plate.isVisible()
        self.current = index
        if target.height() <= 1:            # not laid out yet: resizeEvent places it after the first layout
            return
        self.plate.show()
        self.plate.lower()
        if first or not animate:
            self.plate.setGeometry(target)
        else:
            motion.slide(self.plate, target, MOTION["plate"])

    def place_plate(self):
        if self.current >= 0 and self.items[self.current].geometry().height() > 1:
            self.plate.setGeometry(self.items[self.current].geometry())
            self.plate.show()
            self.plate.lower()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        QTimer.singleShot(0, self, self.place_plate)

    def showEvent(self, event):
        super().showEvent(event)
        QTimer.singleShot(0, self, self.place_plate)

    def set_compact(self, compact):
        self.compact = compact
        self.setFixedWidth(scaled(tokens.SIDEBAR_COMPACT) if compact else scaled(tokens.SIDEBAR_WIDTH))
        for widget in (self.names, self.language, self.theme):
            widget.setVisible(not compact)
        self.status.set_compact(compact)
        for item in self.items:
            item.compact = compact
            item.update()
        if self.current >= 0:
            QTimer.singleShot(0, self, lambda: self.plate.setGeometry(self.items[self.current].geometry()))


class Segmented(QWidget):
    """A segmented control whose white thumb glides between the parts (200 ms). Keyboard: ← →."""
    changed = Signal(int)

    def __init__(self, labels, current=0):
        super().__init__()
        self.labels, self.current = list(labels), current
        self.thumb = None
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedHeight(scaled(34))
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self.setFixedWidth(sum(self._natural()) + 4)

    def _font(self, bold=False):
        f = font("callout")
        f.setPixelSize(scaled(13))
        if bold:
            f.setWeight(QFont.Weight(600))
        return f

    def _natural(self):
        metrics = QFontMetrics(self._font(True))
        return [metrics.horizontalAdvance(text) + scaled(32) for text in self.labels]

    def _rects(self):
        x, rects = 2.0, []
        for width in self._natural():
            rects.append(QRectF(x, 2, width, self.height() - 4))
            x += width
        return rects

    def set_current(self, index, emit=False):
        if index == self.current and self.thumb is not None:
            return
        start = self.thumb or self._rects()[self.current]
        self.current = index
        end = self._rects()[index]
        motion.tween(self, 0.0, 1.0, MOTION["thumb"], lambda v: self._move(start, end, float(v)))
        if emit:
            self.changed.emit(index)

    def _move(self, start, end, amount):
        self.thumb = QRectF(start.x() + (end.x() - start.x()) * amount, start.y(),
                            start.width() + (end.width() - start.width()) * amount, start.height())
        self.update()

    def mouseReleaseEvent(self, event):
        for index, rect in enumerate(self._rects()):
            if rect.contains(event.position()):
                self.set_current(index, emit=True)

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Left, Qt.Key.Key_Right):
            step = -1 if event.key() == Qt.Key.Key_Left else 1
            self.set_current(max(0, min(len(self.labels) - 1, self.current + step)), emit=True)
        else:
            super().keyPressEvent(event)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(color_q("hover"))
        p.drawRoundedRect(QRectF(self.rect()), scaled(8), scaled(8))
        rects = self._rects()
        thumb = self.thumb or rects[self.current]
        p.setBrush(QColor(0, 0, 0, 18))
        p.drawRoundedRect(thumb.translated(0, .8), scaled(6), scaled(6))
        p.setBrush(color_q("surface"))
        p.drawRoundedRect(thumb, scaled(6), scaled(6))
        for index, (text, rect) in enumerate(zip(self.labels, rects)):
            on = index == self.current
            p.setFont(self._font(on))
            p.setPen(color_q("text" if on else "text2"))
            p.drawText(rect, Qt.AlignmentFlag.AlignCenter, text)
        if self.hasFocus():
            p.setPen(color_q("accent"))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(QRectF(self.rect()).adjusted(.5, .5, -.5, -.5), scaled(8), scaled(8))


class Toast(QWidget):
    """A calm short message at the bottom of the window (spec item 108): rises in, leaves after a few seconds."""

    def __init__(self, host):
        super().__init__(host)
        self.host = host
        self.text = ""
        self.tone = "ok"
        self.opacity = 0.0
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.timer = QTimer(self, singleShot=True, interval=3200)
        self.timer.timeout.connect(self.leave)
        self.hide()

    def say(self, text, tone="ok"):
        self.text, self.tone = text, tone
        f = font("callout")
        f.setPixelSize(scaled(13))
        self.setFont(f)
        width = min(self.host.width() - scaled(80), QFontMetrics(f).horizontalAdvance(text) + scaled(56))
        height = scaled(40)
        end = QRect((self.host.width() - width) // 2, self.host.height() - height - scaled(24), width, height)
        self.setGeometry(end.translated(0, scaled(20)))
        self.show()
        self.raise_()
        motion.slide(self, end, 280)
        motion.tween(self, self.opacity, 1.0, MOTION["micro"], self._fade)
        self.timer.start()

    def leave(self):
        motion.tween(self, self.opacity, 0.0, MOTION["expand"], self._fade, done=self.hide)

    def _fade(self, value):
        self.opacity = float(value)
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setOpacity(self.opacity)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(color_q("toast"))
        r = QRectF(self.rect()).adjusted(.5, .5, -.5, -.5)
        p.drawRoundedRect(r, scaled(10), scaled(10))
        tone = {"ok": "#4CC27A", "attention": "#F0A23A", "danger": "#FF6B60", "bad": "#FF6B60"}.get(self.tone, "#4C8DFF")
        p.setBrush(QColor(tone))
        p.drawEllipse(QRectF(scaled(16), r.height() / 2 - scaled(4), scaled(8), scaled(8)))
        p.setPen(QColor("#FFFFFF"))
        p.drawText(r.adjusted(scaled(32), 0, -scaled(16), 0), Qt.AlignmentFlag.AlignVCenter, self.text)
