"""The egg: Yaytsegate's character (docs/design/v2/HANDOFF.md, section 5), drawn in code from the prototype's vectors.

States: plain, working, ok, attention, fail, leak, steel. Gloss means "checked"; the yolk shows only on a leak;
steel appears only after a confirmed check. Cracks are clipped by the shell and never leave its outline.

`paint(painter, rect, state, **look)` draws one frame; `Egg` is the widget with blinking, the working glance and the
shell → steel sequence.
"""
import math
import re
import time

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import (QColor, QImage, QLinearGradient, QPainter, QPainterPath, QPen, QRadialGradient,
                           QTransform)
from PySide6.QtWidgets import QWidget

from ui import tokens

STATES = ("plain", "working", "ok", "attention", "fail", "leak", "steel")
OLD_MOODS = {"calm": "plain", "happy": "ok", "worried": "attention", "thinking": "working"}

VIEW_W, VIEW_H = 200.0, 250.0
MOUTH = {"plain": "M93 166Q100 171 107 166", "ok": "M91 164Q100 174 109 164", "working": "M95 167Q100 169 105 167",
         "attention": "M94 168Q100 165 106 168", "fail": "M91 172Q100 162 109 172", "leak": "M91 172Q100 162 109 172",
         "steel": "M91 164Q100 174 109 164"}
# Cracks: jagged hairlines (segments of 3–6 units), each drawn as a dark fissure and a light lip below it
CRACK_S = [("M151 45l-2 4 1 3-3 3 1 4-4 3 0 4-3 2 1 4-3 3", 1.3), ("M146 59l4 3 3-1 2 3", .8), ("M143 68l-4 1-2 3", .7)]
CRACK_B = [
    ("M136 72l-3-4-4-1-2-5-4-2-1-5-5-3-2-6-4-3", 1.7), ("M136 72l2-5-1-4 3-4-1-4 2-5-1-6", 1.6),
    ("M136 72l5 0 3 3 5-1 3 3 6 0 4 3", 1.5),
    ("M136 72l2 5-2 4 3 4-1 5 4 4-1 5 3 4 0 6 3 5-1 6 2 5", 1.7), ("M136 72l-4 3-1 4-5 2-2 5", 1.2),
    ("M130 66l3-3 4 0 3-3", .9), ("M128 75l3 3 4 0 2 3 4-1", .9), ("M143 66l2 4 4 1", .8),
    ("M139 95l5 2 2 4 5 1", .8), ("M141 113l-4 3-1 4", .7), ("M118 52l-5 1-3 4", .7), ("M149 75l2 5 4 1", .7),
    ("M22 172l5 1 3-2 4 3 4 0 3 4 5 0 2 3 5 1 3 4", 1.4), ("M44 179l1 5-2 3 1 4", .8),
]
HOLE_EDGE = "M129 66l4-3 4 1 3-3 4 3-1 4 3 3-3 4 1 4-5 1-2 3-4-2-4 1 0-4-3-3 2-3z"
HOLE_YOLK = "M131 67l3-2 3 1 3-2 3 3-1 3 2 3-2 3 1 3-4 1-2 2-3-2-3 1 0-3-2-2 1-3z"
STEEL_STOPS = ((0, "#F3F6F9"), (.2, "#B3BDC8"), (.38, "#E9EEF2"), (.58, "#7F8B98"), (.78, "#BCC5CF"), (1, "#58636F"))

_NUMBER = re.compile(r"-?\d*\.?\d+")


def polyline(text):
    """`M x y l dx dy …[z]` (the prototype's crack and hole paths) as a QPainterPath."""
    move, _, rest = text.partition("l")
    x, y = (float(v) for v in _NUMBER.findall(move))
    path = QPainterPath(QPointF(x, y))
    values = [float(v) for v in _NUMBER.findall(rest)]
    for dx, dy in zip(values[0::2], values[1::2]):
        x, y = x + dx, y + dy
        path.lineTo(x, y)
    if text.rstrip().endswith("z"):
        path.closeSubpath()
    return path


def quad(text):
    """`M x y Q cx cy x y` as a path."""
    v = [float(n) for n in _NUMBER.findall(text)]
    path = QPainterPath(QPointF(v[0], v[1]))
    path.quadTo(v[2], v[3], v[4], v[5])
    return path


def shell_path():
    # a compact, rounder egg: wider and less tall than a real one, with a soft top
    p = QPainterPath(QPointF(100, 36))
    p.cubicTo(150, 36, 186, 94, 186, 148)
    p.cubicTo(186, 197, 148, 230, 100, 230)
    p.cubicTo(52, 230, 14, 197, 14, 148)
    p.cubicTo(14, 94, 50, 36, 100, 36)
    p.closeSubpath()
    return p


SHELL = shell_path()
CRACKS_S = [(QTransform.fromTranslate(-10, 14).map(polyline(d)), w) for d, w in CRACK_S]   # inside the rounder shell
CRACKS_B = [(polyline(d), w) for d, w in CRACK_B]
HOLE = (polyline(HOLE_EDGE), polyline(HOLE_YOLK), polyline("M131 67l3-2 3 1 3-2"))
MOUTHS = {key: quad(value) for key, value in MOUTH.items()}
BROWS_A = (quad("M66 117Q76 111 86 115"), quad("M114 113Q124 108 134 113"))
BROWS_F = ((QPointF(66, 120), QPointF(86, 112)), (QPointF(114, 112), QPointF(134, 120)))


def defaults(state):
    """The resting look of a state (what the prototype's CSS gives it)."""
    gloss = {"ok": (.85, .6), "attention": (.85, .6), "fail": (.35, 0), "leak": (.35, 0)}.get(state, (0, 0))
    steel = state == "steel"
    look = {"attention": (3, -3), "fail": (0, 2), "leak": (0, 2)}.get(state, (0, 0))
    return {"gloss": gloss[0], "gloss2": gloss[1], "gloss_scale": (1, 1), "steel": 1.0 if steel else 0.0,
            "steel_fade": 1.0, "brush": .22 if steel else 0, "shadow": .3 if steel else .15,
            "shadow_x": .9 if steel else 1, "lift": 0.0, "squash": (1, 1), "look": look, "blink": 1.0,
            "scan": None, "front": None, "spec": None}


def _crack(p, items):
    for path, width in items:
        lip = QPen(QColor(255, 255, 255, 153), width * .7)
        lip.setCapStyle(Qt.PenCapStyle.RoundCap)
        lip.setJoinStyle(Qt.PenJoinStyle.MiterJoin)
        p.setPen(lip)
        p.drawPath(QTransform.fromTranslate(.7, .9).map(path))
        gap = QPen(QColor(78, 56, 34, 217), width)
        gap.setCapStyle(Qt.PenCapStyle.RoundCap)
        gap.setJoinStyle(Qt.PenJoinStyle.MiterJoin)
        p.setPen(gap)
        p.drawPath(path)


def paint(painter, rect, state="plain", **look):
    """Draw the egg into `rect` (the 200 × 250 view, kept in proportion and centred)."""
    state = OLD_MOODS.get(state, state)
    if state not in STATES:
        state = "plain"
    values = defaults(state)
    values.update(look)
    look = values
    scale = min(rect.width() / VIEW_W, rect.height() / VIEW_H)
    p = painter
    p.save()
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.translate(rect.x() + (rect.width() - VIEW_W * scale) / 2, rect.y() + (rect.height() - VIEW_H * scale) / 2)
    p.scale(scale, scale)
    # ground shadow
    shade = QColor("#000000" if tokens.THEME.name == "dark" else "#2B2016")
    shade.setAlphaF(max(0.0, min(1.0, look["shadow"])))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(shade)
    p.drawEllipse(QPointF(100, 238), 64 * look["shadow_x"], 8)
    # the body: lifted, squashed around the bottom centre
    p.translate(100, 230 + look["lift"])
    p.scale(*look["squash"])
    p.translate(-100, -230)
    shell = QRadialGradient(QPointF(0, 0), 1.0)
    shell.setColorAt(0, QColor("#FFFEFB"))
    shell.setColorAt(.5, QColor("#F8F0E2"))
    shell.setColorAt(1, QColor("#DCC9AC"))
    p.save()
    p.setClipPath(SHELL)
    p.translate(14 + .36 * 172, 36 + .28 * 194)
    p.scale(172 * .8, 194 * .8)
    p.setBrush(shell)
    p.drawRect(QRectF(-3, -3, 6, 6))
    p.restore()
    if look["steel"] > 0:
        _paint_steel(p, look)
    p.save()
    p.setClipPath(SHELL)
    if look["front"] is not None:          # the bright rim riding on the metal's edge
        y, opacity = look["front"]
        band = QLinearGradient(0, y - 28, 0, y - 14)
        band.setColorAt(0, QColor(255, 255, 255, 0))
        band.setColorAt(.5, QColor(255, 255, 255, round(255 * opacity)))
        band.setColorAt(1, QColor(255, 255, 255, 0))
        p.fillRect(QRectF(-20, y - 28, 240, 14), band)
    if look["scan"] is not None:           # a cold band scanning the shell while the check runs
        y, opacity = look["scan"]
        band = QLinearGradient(0, y - 40, 0, y + 6)
        cold = QColor("#D8E8FF")
        cold.setAlphaF(0)
        band.setColorAt(0, cold)
        cold.setAlphaF(.75 * opacity)
        band.setColorAt(.5, cold)
        cold.setAlphaF(0)
        band.setColorAt(1, cold)
        p.fillRect(QRectF(-20, y - 40, 240, 46), band)
    if look["spec"] is not None:           # one hard highlight across the metal, at 24°
        x, opacity = look["spec"]
        p.save()
        p.translate(100, 125)
        p.rotate(24)
        p.translate(-100 + x, -125)
        band = QLinearGradient(-60, 0, -26, 0)
        band.setColorAt(0, QColor(255, 255, 255, 0))
        band.setColorAt(.5, QColor(255, 255, 255, round(242 * opacity)))
        band.setColorAt(1, QColor(255, 255, 255, 0))
        p.fillRect(QRectF(-60, -40, 34, 340), band)
        p.restore()
    p.restore()
    # gloss: only on a checked shell
    for key, (cx, cy, rx, ry, angle) in (("gloss", (66, 76, 15, 22, -32)), ("gloss2", (49, 110, 4, 6, -24))):
        if look[key] > 0:
            p.save()
            p.translate(cx, cy)
            p.rotate(angle)
            if key == "gloss":
                p.scale(*look["gloss_scale"])
            p.setOpacity(look[key])
            p.setBrush(QColor("#FFFFFF"))
            p.drawEllipse(QPointF(0, 0), rx, ry)
            p.restore()
    # cracks, the dent and the hole stay inside the outline
    if state in ("attention", "fail", "leak"):
        p.save()
        p.setClipPath(SHELL)
        p.setBrush(Qt.BrushStyle.NoBrush)
        if state == "attention":
            _crack(p, CRACKS_S)
        else:
            if state == "fail":
                dent = QRadialGradient(QPointF(136, 71), 11)
                dent.setColorAt(0, QColor(107, 78, 46, 89))
                dent.setColorAt(1, QColor(107, 78, 46, 0))
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(dent)
                p.drawEllipse(QPointF(136, 71), 11, 9)
                p.setBrush(Qt.BrushStyle.NoBrush)
            _crack(p, CRACKS_B)
            if state == "leak":
                edge, yolk_path, lip = HOLE
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QColor("#5E4226"))
                p.drawPath(edge)
                yolk = QRadialGradient(QPointF(131 + .4 * 15, 64 + .35 * 15), 15 * .7)
                yolk.setColorAt(0, QColor("#FFD36B"))
                yolk.setColorAt(1, QColor("#E89A12"))
                p.setBrush(yolk)
                p.drawPath(yolk_path)
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.setPen(QPen(QColor(255, 255, 255, 140), .8))
                p.drawPath(lip)
        p.restore()
    _paint_face(p, state, look)
    p.restore()


def _paint_steel(p, look):
    """Metal over the shell, cut by the wipe (top down) with a soft 16 % lower edge."""
    device = p.device()
    ratio = device.devicePixelRatioF() if device is not None else 1.0
    transform = p.worldTransform()
    scale = math.hypot(transform.m11(), transform.m12()) * ratio
    w, h = max(1, math.ceil(VIEW_W * scale)), max(1, math.ceil(VIEW_H * scale))
    image = QImage(w, h, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    q = QPainter(image)
    q.setRenderHint(QPainter.RenderHint.Antialiasing)
    q.scale(scale, scale)
    q.setClipPath(SHELL)
    metal = QLinearGradient(0, 0, VIEW_W, VIEW_H)
    for at, value in STEEL_STOPS:
        metal.setColorAt(at, QColor(value))
    q.fillRect(QRectF(0, 0, VIEW_W, VIEW_H), metal)
    if look["brush"] > 0:
        q.setOpacity(look["brush"])
        y = 0.0
        while y < VIEW_H:
            q.fillRect(QRectF(0, y, VIEW_W, .9), QColor("#FFFFFF"))
            y += 2.6
        q.setOpacity(1)
    q.save()
    q.translate(100, 112)
    q.scale(VIEW_W * .7, VIEW_H * .7)
    edge = QRadialGradient(QPointF(0, 0), 1.0)
    edge.setColorAt(.55, QColor(0, 0, 0, 0))
    edge.setColorAt(1, QColor(30, 40, 51, 115))
    q.setPen(Qt.PenStyle.NoPen)
    q.setBrush(edge)
    q.drawRect(QRectF(-2, -2, 4, 4))
    q.restore()
    q.setClipping(False)
    q.setPen(QPen(QColor(62, 72, 83, 115), 3))
    q.setBrush(Qt.BrushStyle.NoBrush)
    q.drawPath(SHELL)
    t = look["steel"] * 262
    q.setCompositionMode(QPainter.CompositionMode.CompositionMode_DestinationIn)
    mask = QLinearGradient(0, t - 262, 0, t)
    mask.setColorAt(0, QColor(0, 0, 0, 255))
    mask.setColorAt(.84, QColor(0, 0, 0, 255))
    mask.setColorAt(1, QColor(0, 0, 0, 0))
    q.setPen(Qt.PenStyle.NoPen)
    q.setBrush(mask)
    q.drawRect(QRectF(-20, -20, VIEW_W + 40, VIEW_H + 40))
    q.end()
    p.save()
    p.setOpacity(look["steel_fade"])
    p.drawImage(QRectF(0, 0, VIEW_W, VIEW_H), image)
    p.restore()


def _paint_face(p, state, look):
    ink = QColor("#2B231C")
    p.save()
    if state in ("attention", "fail", "leak"):
        pen = QPen(QColor("#3A2E24"), 3.2)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        if state == "attention":
            for path in BROWS_A:
                p.drawPath(path)
        else:
            for a, b in BROWS_F:
                p.drawLine(a, b)
    dx, dy = look["look"]
    p.save()
    p.translate(dx, dy)
    p.translate(100, 142)
    p.scale(1, max(.05, look["blink"]))
    p.translate(-100, -142)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(ink)
    for cx in (77, 123):            # big round eyes
        p.drawEllipse(QPointF(cx, 142), 11.5, 13.5)
    p.setBrush(QColor("#FFFFFF"))
    for cx in (81.5, 127.5):
        p.drawEllipse(QPointF(cx, 135.5), 4.6, 4.6)
    for cx in (73, 119):
        p.drawEllipse(QPointF(cx, 148), 1.8, 1.8)
    p.restore()
    cheek = QColor("#F29A8A")
    cheek.setAlphaF(.18 if state == "steel" else .28)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(cheek)
    for cx in (56, 144):
        p.drawEllipse(QPointF(cx, 161), 10, 5.5)
    pen = QPen(ink, 3.2)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawPath(MOUTHS.get(state, MOUTHS["plain"]))
    p.restore()


# ------------------------------------------------------------------ motion helpers

def bezier(x1, y1, x2, y2):
    """A CSS cubic-bezier easing as a function of 0..1."""
    def solve(t):
        if t <= 0 or t >= 1:
            return max(0.0, min(1.0, t))
        lo, hi = 0.0, 1.0
        for _ in range(24):
            mid = (lo + hi) / 2
            x = 3 * (1 - mid) ** 2 * mid * x1 + 3 * (1 - mid) * mid ** 2 * x2 + mid ** 3
            lo, hi = (mid, hi) if x < t else (lo, mid)
        u = (lo + hi) / 2
        return 3 * (1 - u) ** 2 * u * y1 + 3 * (1 - u) * u ** 2 * y2 + u ** 3
    return solve


EASE = bezier(.2, .7, .2, 1)
EASE_IO = bezier(.55, 0, .25, 1)
EASE_HEAVY = bezier(.5, 0, .75, 0)
EASE_OUT = bezier(0, 0, .58, 1)
EASE_IN = bezier(.42, 0, 1, 1)
EASE_INOUT = bezier(.42, 0, .58, 1)
EASE_SPEC = bezier(.3, 0, .2, 1)


def span(t, start, length, ease=lambda x: x):
    """Progress 0..1 of a part of a timeline that starts at `start` ms and lasts `length` ms."""
    return ease(max(0.0, min(1.0, (t - start) / length)))


def lerp(a, b, k):
    return a + (b - a) * k


def reduced():
    try:
        from interface import animations_enabled
        return not animations_enabled()
    except ImportError:
        return False


class Egg(QWidget):
    """The egg as a widget: blinks every 5.5 s, glances side to side while working, turns to steel.

    `small=True` (the sidebar's mini egg) never blinks or moves."""
    finished = Signal(bool)     # the steel sequence ended: True when the egg is steel now

    def __init__(self, state="plain", width=176, height=220, small=False, parent=None):
        super().__init__(parent)
        self.state = OLD_MOODS.get(state, state)
        self.small = small
        self.setFixedSize(width, height)
        self.look = {}
        self.sequence = None       # (kind, started, data) of the running steel sequence
        self.tick = QTimer(self, interval=16)
        self.tick.timeout.connect(self.step)
        self.blink_timer = QTimer(self, singleShot=True, interval=5500)
        self.blink_timer.timeout.connect(self.blink)
        self.blink_started = None
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.restart()

    # -- public

    def set_state(self, state):
        state = OLD_MOODS.get(state, state)
        if state not in STATES or (state == self.state and self.sequence is None):
            return
        if self.sequence is not None and self.sequence[0] != "check":
            return            # the steel sequence finishes first; a repeated press is ignored (spec 9)
        self.sequence = None
        self.state = state
        self.look = {}
        self.restart()
        self.update()

    def busy(self):
        return self.sequence is not None

    def steel_check(self):
        """The check before steel: the egg rises and a cold band scans it until `steel_result` arrives."""
        if self.sequence is not None:
            return
        self.sequence = ("check", time.monotonic(), None)
        self.tick.start()

    def steel_result(self, confirmed):
        """Confirmed: the shell turns to steel (≈2 s). Not: the egg settles back down (300 ms)."""
        if self.sequence is None or self.sequence[0] != "check":
            self.sequence = ("check", time.monotonic() - .42, None)
        lift = self._lift_now()
        self.sequence = ("steel" if confirmed else "drop", time.monotonic(), lift)
        if reduced():
            self.sequence = ("steel_quick" if confirmed else "drop_quick", time.monotonic(), lift)
        self.tick.start()

    def steel_off(self):
        """Metal leaves from the bottom up (380 ms), then the shell is ok."""
        self.sequence = ("off", time.monotonic(), None)
        self.tick.start()

    # -- internals

    def restart(self):
        self.tick.stop()
        if self.small or reduced():
            self.blink_timer.stop()
            return
        self.blink_timer.start()
        if self.state == "working":
            self.tick.start()

    def blink(self):
        if not self.isVisible() or reduced():
            self.blink_timer.start()
            return
        self.blink_started = time.monotonic()
        self.tick.start()

    def _lift_now(self):
        if self.sequence is None or self.sequence[0] != "check":
            return 0.0
        t = (time.monotonic() - self.sequence[1]) * 1000
        return -7 * span(t, 0, 420, EASE)

    def step(self):
        now = time.monotonic()
        look = {}
        running = False
        if self.blink_started is not None:          # 5.5 s cycle: 94 % → 96 % closes, 100 % opens (≈330 ms)
            t = (now - self.blink_started) * 1000
            if t < 220:
                look["blink"] = 1 - .9 * (t / 110) if t < 110 else .1 + .9 * ((t - 110) / 110)
                running = True
            else:
                self.blink_started = None
                self.blink_timer.start()
        if self.state == "working" and self.sequence is None and not reduced():
            phase = (now % 1.8) / 1.8
            k = EASE_INOUT(phase * 2) if phase < .5 else EASE_INOUT((1 - phase) * 2)
            look["look"] = (-4 + 8 * k, 0)
            running = True
        if self.sequence is not None:
            running = self._sequence(now, look) or running
        self.look = look
        self.update()
        if not running:
            self.tick.stop()

    def _sequence(self, now, look):
        kind, started, data = self.sequence
        t = (now - started) * 1000
        if kind == "check":
            if reduced():
                return True
            k = span(t, 0, 420, EASE)
            look.update(lift=-7 * k, shadow=lerp(.15, .10, k), shadow_x=lerp(1, .92, k))
            cycle = (t % 1300) / 1300
            y = EASE_INOUT(cycle) * 290
            opacity = min(1.0, cycle / .2, (1 - cycle) / .2)
            look["scan"] = (y, max(0.0, opacity))
            return True
        if kind in ("drop", "drop_quick"):
            k = span(t, 0, 300, EASE_OUT)
            look.update(lift=lerp(data or 0, 0, k), shadow=lerp(.10, .15, k), shadow_x=lerp(.92, 1, k))
            if t >= 300:
                self._end(False)
                return False
            return True
        if kind == "steel_quick":
            k = span(t, 0, 240)
            self.state = "steel"
            look.update(steel_fade=k, gloss=.85 * (1 - k))
            if t >= 240:
                self._end(True)
                return False
            return True
        if kind == "off":
            if reduced():
                self.state = "ok"
                self._end(False)
                return False
            k = span(t, 0, 380, EASE_IN)
            self.state = "steel"
            look.update(steel=1 - k, brush=.22 * (1 - k), gloss=.85 * k, gloss2=.6 * k, shadow=lerp(.3, .15, k),
                        shadow_x=lerp(.9, 1, k))
            if t >= 380:
                self.state = "ok"
                self._end(False)
                return False
            return True
        # steel: 0 = the moment of confirmation (section 9 of the handoff)
        self.state = "steel"
        lift0 = data if data is not None else -7
        g = span(t, 0, 200, EASE_IN)
        gloss = lerp(.85, 1, g)
        gloss_scale = (lerp(1, .7, g), lerp(1, .85, g))
        wipe = span(t, 160, 950, EASE_IO)
        front_k = (t - 160) / 950
        front = None
        if 0 <= front_k <= 1:
            opacity = min(front_k / .15, 1.0) if front_k < .8 else (1 - front_k) / .2
            front = (wipe * 262, .9 * max(0.0, min(1.0, opacity)))
        fade = span(t, 580, 500)
        gloss = gloss * (1 - fade) if t >= 580 else gloss
        gloss2 = .6 * (1 - span(t, 580, 400))
        brush = .22 * span(t, 580, 650, EASE_OUT)
        spec = None
        sk = (t - 1110) / 520
        if 0 <= sk <= 1:
            x = lerp(-40, 300, EASE_SPEC(sk))
            opacity = min(sk / .2, 1.0) if sk < .75 else (1 - sk) / .25
            spec = (x, max(0.0, min(1.0, opacity)))
        # weight: falls faster than it rose and squats once (1370–1990 ms)
        wk = (t - 1370) / 620
        lift, squash, shadow, shadow_x = lift0, (1, 1), .10, .92
        if wk >= 0:
            if wk < .45:
                k = EASE_HEAVY(wk / .45)
                lift, squash = lerp(lift0, 0, k), (lerp(1, 1.035, k), lerp(1, .955, k))
            elif wk < .72:
                k = bezier(.2, .8, .3, 1)((wk - .45) / .27)
                lift, squash = 0, (lerp(1.035, .99, k), lerp(.955, 1.012, k))
            else:
                k = EASE_INOUT(min(1.0, (wk - .72) / .28))
                lift, squash = 0, (lerp(.99, 1, k), lerp(1.012, 1, k))
            if wk < .45:
                k = wk / .45
                shadow, shadow_x = lerp(.10, .34, k), lerp(.92, .88, k)
            else:
                k = min(1.0, (wk - .45) / .55)
                shadow, shadow_x = lerp(.34, .30, k), lerp(.88, .90, k)
        look.update(steel=wipe, front=front, gloss=gloss, gloss2=gloss2, gloss_scale=gloss_scale, brush=brush,
                    spec=spec, lift=lift, squash=squash, shadow=shadow, shadow_x=shadow_x)
        if t >= 1990:
            self._end(True)
            return False
        return True

    def _end(self, steel):
        self.sequence = None
        self.state = "steel" if steel else ("ok" if self.state == "steel" else self.state)
        self.look = {}
        self.restart()
        self.update()
        self.finished.emit(steel)

    def hideEvent(self, event):
        super().hideEvent(event)
        if self.sequence is None:
            self.tick.stop()     # nothing moves off screen (spec 9)

    def showEvent(self, event):
        super().showEvent(event)
        if self.sequence is not None or (self.state == "working" and not self.small):
            self.tick.start()

    def paintEvent(self, event):
        p = QPainter(self)
        paint(p, QRectF(self.rect()), self.state, **self.look)
