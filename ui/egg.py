"""The egg: a plain shell without a face, and a small mark that says the state in one glance.

To put your own picture or animation here, save it as `assets/egg.webp`, `egg.gif`, `egg.png` or `egg.svg` in the
project (one per state also works: `egg-ok.webp`, `egg-fail.webp`…). Nothing else has to change: the window asks only
for `Egg` and its few methods.

States: plain, working, ok, attention, fail, leak, steel. Steel appears only after a confirmed check.
"""
import math
from pathlib import Path
import time

from PySide6.QtCore import QPointF, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QLinearGradient, QMovie, QPainter, QPainterPath, QPen, QPixmap, QRadialGradient
from PySide6.QtWidgets import QWidget

from ui import clock, icons, motion, tokens

STATES = ("plain", "working", "ok", "attention", "fail", "leak", "steel")
OLD_MOODS = {"calm": "plain", "happy": "ok", "worried": "attention", "thinking": "working"}
MARKS = {"ok": ("ok", "check"), "steel": ("steel", "check"), "attention": ("accent", "i"), "leak": ("warn", "!"),
         "fail": ("warn", "!")}
ART = Path(__file__).resolve().parent.parent / "assets"
SHELL = ("#FFFDF8", "#F6EBD8", "#E2CDAA")
METAL = ("#F3F6F9", "#B9C3CD", "#7F8B98")


def art(state):
    """The user's own file for this state, or the common one; None: the drawn egg."""
    for name in (f"egg-{state}", "egg"):
        for kind in ("webp", "gif", "png", "svg"):
            path = ART / f"{name}.{kind}"
            if path.is_file():
                return path
    return None


def reduced():
    return not motion.enabled()


def outline(rect):
    """An egg that fills `rect`: 4 wide to 5 high, the heavy end down."""
    height = min(rect.height(), rect.width() * 1.25)
    width = height * .8
    x, y = rect.center().x() - width / 2, rect.center().y() - height / 2

    def at(u, v):
        return QPointF(x + u * width, y + v * height)
    path = QPainterPath(at(.5, 0))
    path.cubicTo(at(.80, 0), at(1, .36), at(1, .61))
    path.cubicTo(at(1, .85), at(.78, 1), at(.5, 1))
    path.cubicTo(at(.22, 1), at(0, .85), at(0, .61))
    path.cubicTo(at(0, .36), at(.20, 0), at(.5, 0))
    return path


def _blend(a, b, amount):
    return motion.mix(QColor(a), QColor(b), amount)


def paint(p, rect, state="plain", steel=None, mark=1.0):
    """One frame. steel 0..1: shell → metal; mark 0..1: how far the state's mark has grown."""
    state = OLD_MOODS.get(state, state)
    steel = (1.0 if state == "steel" else 0.0) if steel is None else steel
    p.save()
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
    rect = QRectF(rect)
    path = outline(rect.adjusted(rect.width() * .06, rect.height() * .04, -rect.width() * .06, -rect.height() * .04))
    box = path.boundingRect()
    file = art(state)
    if file is not None:
        picture = QPixmap(str(file))
        if not picture.isNull():
            fit(p, box, picture)
    else:
        body = QRadialGradient(QPointF(box.left() + box.width() * .36, box.top() + box.height() * .30),
                               box.height() * .78)
        for spot, light, metal in zip((0, .55, 1), SHELL, METAL):
            body.setColorAt(spot, _blend(light, metal, steel))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(body)
        p.drawPath(path)
        shine = QLinearGradient(box.topLeft(), box.bottomRight())
        shine.setColorAt(0, QColor(255, 255, 255, round(70 + 60 * steel)))
        shine.setColorAt(.45, QColor(255, 255, 255, 0))
        p.setBrush(shine)
        p.drawPath(path)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(QColor(60, 45, 20, 22), 1))
        p.drawPath(path)
    if state in MARKS and mark > 0 and rect.width() >= 40:
        _mark(p, box, state, mark)
    p.restore()


def fit(p, box, picture):
    size = picture.size().scaled(box.size().toSize(), Qt.AspectRatioMode.KeepAspectRatio)
    spot = QRectF(0, 0, size.width(), size.height())
    spot.moveCenter(box.center())
    p.drawPixmap(spot, picture, QRectF(picture.rect()))


def _mark(p, box, state, amount):
    tone, symbol = MARKS[state]
    side = max(16.0, box.width() * .30)
    spot = QRectF(0, 0, side, side)
    spot.moveCenter(QPointF(box.right() - side * .42, box.bottom() - side * .52))
    p.save()
    p.translate(spot.center())
    p.scale(amount, amount)
    p.translate(-spot.center())
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(tokens.color("surface")))     # a thin rim separates the mark from the shell
    rim = side * .09
    p.drawEllipse(spot.adjusted(-rim, -rim, rim, rim))
    p.setBrush(QColor(tokens.color(tone)))
    p.drawEllipse(spot)
    ink = QColor(tokens.color("surface"))
    inner = spot.adjusted(side * .27, side * .27, -side * .27, -side * .27)
    if symbol in "!i":
        pen = QPen(ink, side * .11)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        x = inner.center().x()
        if symbol == "i":
            p.drawLine(QPointF(x, inner.bottom()), QPointF(x, inner.center().y() - side * .07))
            p.drawPoint(QPointF(x, inner.top()))
        else:
            p.drawLine(QPointF(x, inner.top()), QPointF(x, inner.center().y() + side * .07))
            p.drawPoint(QPointF(x, inner.bottom()))
    else:
        icons.paint(p, symbol, inner, ink, 3.0)
    p.restore()


class Egg(QWidget):
    """The egg as a widget. It moves only when something happens: a thin arc runs round it while Yaytsegate works,
    the mark grows in when the state changes, and the shell turns to metal after a confirmed check."""
    finished = Signal(bool)     # the steel check ended: True when the egg is steel now

    def __init__(self, state="plain", width=176, height=220, small=False, parent=None):
        super().__init__(parent)
        self.state = OLD_MOODS.get(state, state)
        self.small = small
        self.setFixedSize(width, height)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.mark, self.steel = 1.0, 1.0 if self.state == "steel" else 0.0
        self.checking = False
        self.turning = False
        self.movie = None
        self.tick = clock.Ticker(self)
        self.tick.timeout.connect(self.update)
        self.load_art()

    # -- public

    def set_state(self, state):
        state = OLD_MOODS.get(state, state)
        if state not in STATES or self.turning or (state == self.state and not self.checking):
            return
        self.checking = False
        changed, self.state = state != self.state, state
        self.load_art()
        self._to_steel(1.0 if state == "steel" else 0.0)
        if changed and state in MARKS and self.isVisible() and not self.small:
            motion.tween(self, 0.0, 1.0, 320, self._grow)
        else:
            self.mark = 1.0
        self._spin()

    def busy(self):
        return self.checking or self.turning

    def steel_check(self):
        """The check before steel runs until `steel_result`."""
        if not self.busy():
            self.checking = True
            self._spin()

    def steel_result(self, confirmed):
        """Confirmed: the shell turns to metal. Not: it stays as it was."""
        self.checking, self.turning = False, True
        if confirmed:
            self.state = "steel"
            self.load_art()
        self._to_steel(1.0 if confirmed else 0.0, lambda: self._end(confirmed), always=True)
        self._spin()

    def steel_off(self):
        self.checking, self.turning, self.state = False, True, "ok"
        self.load_art()
        self._to_steel(0.0, lambda: self._end(False), always=True)
        self._spin()

    # -- internals

    def _grow(self, value):
        v = float(value)
        self.mark = 1.15 * v / .7 if v < .7 else 1.15 - .15 * (v - .7) / .3
        self.update()

    def _to_steel(self, target, done=None, always=False):
        """always: `done` comes after the event loop turns, so a listener connected just after the call hears it."""
        def step(value):
            self.steel = float(value)
            self.update()
        if abs(self.steel - target) < .01 or reduced():
            step(target)
            if done:
                QTimer.singleShot(0, self, done)
            return
        motion.tween(self, self.steel, target, 520, step, "inout", done)

    def _end(self, steel):
        self.turning = False
        self._spin()
        self.finished.emit(steel)

    def _spin(self):
        moving = (self.state == "working" or self.checking) and not self.small and self.isVisible() and not reduced()
        if moving != self.tick.isActive():
            if moving:
                self.tick.start()
            else:
                self.tick.stop()
        self.update()

    def load_art(self):
        file = art(self.state)
        if file is None or file.suffix not in (".gif", ".webp"):
            if self.movie is not None:
                self.movie.stop()
            self.movie = None
            return
        if self.movie is not None and self.movie.fileName() == str(file):
            return
        self.movie = QMovie(str(file), parent=self)
        self.movie.frameChanged.connect(lambda _n: self.update())
        if self.isVisible():
            self.movie.start()
            self.movie.setPaused(self.small or reduced())

    def hideEvent(self, event):
        super().hideEvent(event)
        self.tick.stop()          # nothing moves off screen
        if self.movie is not None:
            self.movie.setPaused(True)

    def showEvent(self, event):
        super().showEvent(event)
        self._spin()
        if self.movie is not None:
            self.movie.start()
            self.movie.setPaused(self.small or reduced())

    def paintEvent(self, event):
        p = QPainter(self)
        room = QRectF(self.rect())
        if (self.state == "working" or self.checking) and not self.small:
            side = min(room.width(), room.height()) - 2
            ring = QRectF(0, 0, side, side)
            ring.moveCenter(room.center())
            p.setRenderHint(QPainter.RenderHint.Antialiasing)
            p.setPen(QPen(QColor(tokens.color("accent")), max(2.0, self.width() * .018), Qt.PenStyle.SolidLine,
                          Qt.PenCapStyle.RoundCap))
            now = time.monotonic()
            angle = 90 if reduced() else -(now * 260) % 360
            length = 100 if reduced() else 70 + 40 * math.sin(now * 2.4)
            edge = max(2.0, side * .025)
            p.drawArc(ring.adjusted(edge, edge, -edge, -edge), int(angle * 16), int(length * 16))
            room = ring.adjusted(side * .17, side * .17, -side * .17, -side * .17)
        if self.movie is not None and not self.movie.currentPixmap().isNull():
            fit(p, room, self.movie.currentPixmap())
            return
        paint(p, room, self.state, steel=self.steel, mark=self.mark)
