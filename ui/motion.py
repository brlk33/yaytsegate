"""Motion of the new interface (spec items 103–105), Apple-like and functional.

Timings come from ui.tokens.MOTION: micro-interactions 140 ms, switches 200 ms, expanding 240 ms, pages 280 ms.
Curves: "standard" eases out like iOS (cubic-bezier 0.2, 0, 0, 1), "spring" settles with a hint of overshoot.
Nothing moves by itself in the background; every animation belongs to a change the user caused or a real result.
All of it is skipped when motion is reduced (Windows setting or the app's own switch), offscreen or while the
window is minimised or in the tray (interface.MOTION["paused"]).
"""
from PySide6.QtCore import QEasingCurve, QEvent, QObject, QPointF, QRect, QTimer, Qt
from PySide6.QtWidgets import QAbstractScrollArea, QGraphicsOpacityEffect, QLabel, QPlainTextEdit, QTextEdit, QWidget

from ui.clock import Motion
from ui.hub import hub
from ui.tokens import MOTION


def enabled():
    from interface import animations_enabled
    return animations_enabled()


def curve(kind="standard"):
    """One soft curve for every move. It sets off gently: a curve that covers most of the way in the first frames
    looks torn at 60 frames a second, however even the frames are."""
    if kind == "inout":
        return QEasingCurve(QEasingCurve.Type.InOutCubic)
    if kind == "in":
        return QEasingCurve(QEasingCurve.Type.InCubic)
    c = QEasingCurve(QEasingCurve.Type.BezierSpline)
    c.addCubicBezierSegment(QPointF(0.3, 0.06), QPointF(0.18, 1.0), QPointF(1.0, 1.0))
    return c


def _keep(owner, animation):
    """Hold a reference while it runs (Qt deletes nothing by itself here)."""
    running = owner.__dict__.setdefault("_motions", set())
    running.add(animation)
    animation.finished.connect(lambda: running.discard(animation))
    return animation


def tween(owner, start, end, duration, on_value, kind="standard", done=None, delay=0):
    """A value from start to end; on_value(value) each frame. Jumps straight to the end without motion."""
    if not enabled() or duration <= 0:
        on_value(end)
        if done:
            done()
        return None
    animation = Motion(owner)
    animation.setStartValue(start)
    animation.setEndValue(end)
    animation.setDuration(int(duration))
    animation.setEasingCurve(curve(kind))
    animation.valueChanged.connect(on_value)
    if done:
        animation.finished.connect(done)
    _keep(owner, animation)
    if delay:
        QTimer.singleShot(int(delay), owner, animation.start)
    else:
        animation.start()
    return animation


def fade_in(widget, delay=0, duration=None):
    """Appear: opacity 0 → 1 (results, sections, dialogs). The effect is removed afterwards to keep painting cheap."""
    if not enabled():
        return
    effect = QGraphicsOpacityEffect(widget)
    effect.setOpacity(0.0)
    widget.setGraphicsEffect(effect)

    def finish():
        try:
            if widget.graphicsEffect() is effect:
                widget.setGraphicsEffect(None)
        except RuntimeError:
            pass

    def show(value):
        try:      # a newer animation has replaced this effect: Qt deleted it
            effect.setOpacity(value)
        except RuntimeError:
            pass
    tween(widget, 0.0, 1.0, duration or MOTION["expand"], show, done=finish, delay=delay)


def stagger(widgets, step=35, limit=10):
    """List rows and tiles arrive one after another (only the first `limit`; the rest appear at once)."""
    for index, widget in enumerate(widgets):
        if index >= limit:
            break
        fade_in(widget, delay=index * step)


def natural_height(widget):
    """How tall the widget wants to be at its present width (wrapped texts included)."""
    layout = widget.layout()
    if layout is not None and layout.hasHeightForWidth():
        return layout.totalHeightForWidth(widget.width())
    return widget.sizeHint().height()


def expand(widget, show, done=None, fade=True, duration=None):
    """Disclosure: an opening reveals the content like a blind, a closing covers it. The content is laid out once, at
    its full size, and stays still while only the visible part grows: squeezing it on every frame made the texts
    jump. Opening and closing share one curve and duration, so a list where one item closes while another opens
    moves as one piece. `fade`: kept for callers, the blind needs none.
    A new call takes over from the one still running."""
    turn = widget.__dict__.get("_expanding", 0) + 1
    widget._expanding = turn
    duration = duration or MOTION["expand"]
    layout = widget.layout()

    def height(value):
        if widget._expanding == turn:
            widget.setMaximumHeight(int(round(value)))

    def finish():
        if widget._expanding != turn:
            return
        if layout is not None:
            layout.setEnabled(True)
        if not show:
            widget.hide()
        widget.setMaximumHeight(16777215)
        if layout is not None:
            layout.invalidate()
        if done:
            done()
    start = widget.height() if widget.isVisible() else 0
    if not enabled():
        widget.setVisible(show)
        finish()
        return
    if show:
        if layout is not None:
            layout.setEnabled(True)
        widget.setMaximumHeight(16777215)
        widget.show()
        host = widget.parentWidget()
        if host is not None and host.layout() is not None:
            host.layout().activate()            # gives the widget its width
        target = natural_height(widget)
        if layout is not None:
            for _pass in range(2):          # wrapped texts learn their height only after they have got their width
                widget.resize(widget.width(), target)
                layout.activate()
                for child in widget.findChildren(QWidget):       # only the inside: the list must not jump ahead
                    if child.layout() is not None:
                        child.layout().activate()
                target = natural_height(widget)
            widget.resize(widget.width(), target)
            layout.activate()
            layout.setEnabled(False)
        else:
            widget.resize(widget.width(), target)
        widget.setMaximumHeight(start)
    else:
        target = 0
        if layout is not None:
            layout.setEnabled(False)
    tween(widget, float(start), float(target), duration, height, done=finish)


def slide(widget, rect, duration=None, kind="standard"):
    """Move/resize a free (not laid out) widget, e.g. the sidebar selection or the segmented thumb."""
    if not enabled() or not widget.isVisible():
        widget.setGeometry(rect)
        return
    previous = getattr(widget, "_slide", None)
    if previous is not None:
        previous.stop()
    animation = Motion(widget, b"geometry", widget)
    animation.setDuration(duration or MOTION["page"])
    animation.setEasingCurve(curve(kind))
    animation.setStartValue(widget.geometry())
    animation.setEndValue(QRect(rect))
    widget._slide = animation
    animation.start()


class Counter(QObject):
    """A number label that counts to its new value (Health-style), so a change is noticed and understood.
    `fmt` turns the number into text. The first value is shown at once; later ones animate."""

    def __init__(self, label: QLabel, fmt=lambda v: f"{v:,.0f}".replace(",", " ")):
        super().__init__(label)
        self.label, self.fmt, self.value = label, fmt, None

    def set(self, value):
        if value is None:
            self.value = None
            return
        start, self.value = self.value, value
        if start is None or start == value:
            self.label.setText(self.fmt(value))
            return
        tween(self.label, float(start), float(value), 620, lambda v: self.label.setText(self.fmt(v)),
              done=lambda: self.label.setText(self.fmt(value)))


class Hover(QObject):
    """A 0..1 hover amount for custom-painted widgets: colours blend in 140 ms instead of snapping."""

    def __init__(self, widget: QWidget):
        super().__init__(widget)
        self.widget, self.amount, self.target, self.running = widget, 0.0, 0.0, None
        widget.setAttribute(Qt.WidgetAttribute.WA_Hover, True)
        widget.installEventFilter(self)

    def eventFilter(self, watched, event):
        if event.type() in (QEvent.Type.Enter, QEvent.Type.HoverEnter):
            self.go(1.0)
        elif event.type() in (QEvent.Type.Leave, QEvent.Type.HoverLeave, QEvent.Type.Hide,
                              QEvent.Type.WindowDeactivate, QEvent.Type.MouseButtonPress):
            self.go(0.0)
        return False

    def settle(self):
        """Drops a hover the widget missed the Leave of (the window lost focus, the page changed under the cursor)."""
        if self.target and not self.widget.underMouse():
            self.go(0.0)

    def go(self, target):
        if target == self.target:
            return
        self.target = target
        # The way there is stopped first: a pointer that only crossed the widget leaves before the first frame,
        # and a 0 -> 0 animation reports no value, so the old one would run on and leave the hover lit for good.
        if self.running is not None:
            try:
                self.running.stop()
            except RuntimeError:
                pass
        self.running = tween(self, self.amount, target, MOTION["micro"], self._set)

    def _set(self, value):
        self.amount = float(value)
        try:
            self.widget.update()
        except RuntimeError:
            pass


def mix(a, b, amount):
    """Blend two QColors."""
    from PySide6.QtGui import QColor
    return QColor(round(a.red() + (b.red() - a.red()) * amount), round(a.green() + (b.green() - a.green()) * amount),
                  round(a.blue() + (b.blue() - a.blue()) * amount),
                  round(a.alpha() + (b.alpha() - a.alpha()) * amount))


class _Indicator(QWidget):
    """The quiet scroll's overlay: a 4 px bar on the right while scrolling and a 40 px fade at the bottom while
    there is more below. Never takes the mouse."""

    def __init__(self, area):
        super().__init__(area)
        self.area = area
        self.bar = 0.0
        self.fade = self.goal = 0.0
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setAttribute(Qt.WidgetAttribute.WA_NoSystemBackground, True)
        self.hide_timer = QTimer(self, singleShot=True, interval=900)
        self.hide_timer.timeout.connect(lambda: tween(self, self.bar, 0.0, 350, self._set_bar))
        bar = area.verticalScrollBar()
        bar.valueChanged.connect(self.scrolled)
        bar.rangeChanged.connect(lambda *_: self.refresh())
        self.refresh()

    # Only the strip that changes is painted again, not the whole page under it.
    def _bar_strip(self):
        self.update(self.width() - 8, 0, 8, self.height())

    def _fade_strip(self):
        self.update(0, self.height() - 40, self.width(), 40)

    def _set_bar(self, value):
        self.bar = float(value)
        self._bar_strip()

    def _set_fade(self, value):
        self.fade = float(value)
        self._fade_strip()

    def scrolled(self, _value):
        if self.area.verticalScrollBar().maximum() > 0:
            if self.bar < 1:
                tween(self, self.bar, 1.0, 120, self._set_bar)
            self.hide_timer.start()
        self.refresh()

    def refresh(self):
        try:
            viewport = self.area.viewport()
        except RuntimeError:
            return
        self.setGeometry(viewport.geometry())
        self.raise_()
        bar = self.area.verticalScrollBar()
        more = 1.0 if bar.value() < bar.maximum() else 0.0
        if more != self.goal:       # the goal, not the present value: a fade just started has hardly moved yet
            self.goal = more
            tween(self, self.fade, more, 300, lambda v, goal=more: self._set_fade(v) if self.goal == goal else None)
        if self.bar:
            self._bar_strip()

    def paintEvent(self, event):
        from PySide6.QtGui import QColor, QLinearGradient, QPainter
        from interface import C, rgba
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        if self.fade > 0 and getattr(self.area, "quiet_fade", True):
            base = rgba(C["surface"] if _in_dialog(self.area) else C["bg"])
            gradient = QLinearGradient(0, self.height() - 40, 0, self.height())
            clear = QColor(base)
            clear.setAlpha(0)
            gradient.setColorAt(0, clear)
            solid = QColor(base)
            solid.setAlphaF(base.alphaF() * self.fade)
            gradient.setColorAt(1, solid)
            side = 12 if _in_dialog(self.area) else 0       # a dialog's corners are round there
            p.fillRect(side, self.height() - 40, self.width() - 2 * side, 40, gradient)
        bar = self.area.verticalScrollBar()
        if self.bar > 0 and bar.maximum() > 0:
            total = bar.maximum() + bar.pageStep()
            height = max(28.0, self.height() * bar.pageStep() / total)
            top = (self.height() - height) * bar.value() / max(1, bar.maximum())
            ink = rgba(C["focus"])
            ink.setAlphaF(ink.alphaF() * self.bar)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(ink)
            p.drawRoundedRect(QRect(self.width() - 7, int(top) + 2, 4, int(height) - 4), 2, 2)


def _in_dialog(widget):
    from PySide6.QtWidgets import QDialog
    window = widget.window()
    return isinstance(window, QDialog) or window.objectName() == "dialog"


SHOWN = (QEvent.Type.Show, QEvent.Type.Resize)


class QuietScroll(QObject):
    """No system scroll bars anywhere (section 1 of the handoff): every scroll area gets the thin indicator and the
    bottom fade. Installed once on the application."""

    def eventFilter(self, watched, event):      # every event of the program passes here: leave at once
        if event.type() in SHOWN and isinstance(watched, QAbstractScrollArea):
            indicator = getattr(watched, "_quiet", None)
            if indicator is None:
                watched.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
                if isinstance(watched, (QTextEdit, QPlainTextEdit)):
                    watched.quiet_fade = False
                indicator = _Indicator(watched)
                watched._quiet = indicator
            QTimer.singleShot(0, indicator.refresh)
        return False


def install_quiet_scroll(app):
    if not hasattr(app, "_quiet_scroll"):
        app._quiet_scroll = QuietScroll(app)
        hub(app).add(SHOWN, app._quiet_scroll.eventFilter)
