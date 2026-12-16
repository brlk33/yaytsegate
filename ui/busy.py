"""«I'm working on it»: a soft ring that turns while a long action runs.

It appears by itself on the button or switch that started the work (widgets.run_task), and only when the work takes
longer than a moment: a quick answer never blinks. A switch shows the ring inside its knob, a button in place of its
caption, so nothing around them moves.
"""
import math
import time

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QPushButton, QWidget

from ui import clock

DELAY = 250             # ms before the ring appears
CLICKED = [None, 0.0]   # the button released last and when (interface.PressFeedback writes it)


def ring(p, rect, color, width, started, track=None):
    """The arc grows and shrinks while it turns: one turn in 1.1 s, one breath in 1.9 s."""
    from interface import animations_enabled
    t = time.monotonic() - started if animations_enabled() else .4
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setBrush(Qt.BrushStyle.NoBrush)
    if track is not None:
        p.setPen(QPen(QColor(track), width))
        p.drawEllipse(rect)
    pen = QPen(QColor(color), width)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    p.setPen(pen)
    sweep = 160 + 100 * math.sin(t * 2 * math.pi / 1.9)
    p.drawArc(rect, round((90 - t * 360 / 1.1 - sweep / 2) * 16), round(sweep * 16))


class Spinner(QWidget):
    def __init__(self, side, color="blue", track=True, parent=None):
        super().__init__(parent)
        self.color, self.track, self.started = color, track, time.monotonic()
        self.setFixedSize(side, side)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.timer = clock.Ticker(self)
        self.timer.timeout.connect(self.update)

    def showEvent(self, event):
        super().showEvent(event)
        self.started = time.monotonic()
        self.timer.start()

    def hideEvent(self, event):
        super().hideEvent(event)
        self.timer.stop()

    def paintEvent(self, event):
        from interface import C
        from ui.components import color_q
        p = QPainter(self)
        width = max(1.6, self.width() * .11)
        edge = width / 2 + .5
        ring(p, QRectF(self.rect()).adjusted(edge, edge, -edge, -edge), C.get(self.color, self.color), width,
             self.started, color_q("line2") if self.track else None)


def clicked():
    """The button or switch whose click is being handled right now, or None."""
    from interface import IconButton, Switch
    widget, at = CLICKED
    if widget is None or time.monotonic() - at > .3:
        return None
    try:
        return widget if type(widget) in (QPushButton, IconButton, Switch) and widget.isVisible() else None
    except RuntimeError:        # the click has already replaced it
        return None


def begin(widget):
    try:
        if not widget.isVisible() or getattr(widget, "_ring", None) is not None:
            return
        if hasattr(widget, "set_busy"):
            widget.set_busy(True)
            widget._ring = True
            return
        widget._before = (widget.text(), widget.icon(), widget.minimumWidth(), widget.maximumWidth())
        widget.setFixedWidth(widget.width())
        side = max(14, min(18, widget.height() - 14))
        main = widget.objectName() in ("big", "primary", "danger")
        widget._ring = Spinner(side, "#FFFFFF" if main else "blue", track=False, parent=widget)
        widget.setText("")
        widget.setIcon(type(widget.icon())())
        widget._ring.move((widget.width() - side) // 2, (widget.height() - side) // 2)
        widget._ring.show()
    except RuntimeError:
        pass


def end(widget):
    try:
        mark = getattr(widget, "_ring", None)
        if mark is None:
            return
        widget._ring = None
        if hasattr(widget, "set_busy"):
            widget.set_busy(False)
            return
        mark.hide()
        mark.deleteLater()
        text, picture, least, most = widget._before
        if not widget.text():           # a caption set meanwhile stays
            widget.setText(text)
        if widget.icon().isNull():
            widget.setIcon(picture)
        widget.setMinimumWidth(least)
        widget.setMaximumWidth(most)
    except RuntimeError:
        pass
