"""One clock for everything that moves, in step with the screen.

Qt's own animations run on a 16 ms timer that knows nothing of the monitor: frames came out early or late, so motion
looked torn even when nothing was slow. Here a helper thread waits for the desktop compositor (DwmFlush returns once
per screen refresh: 60, 144 or 240 times a second) and the window gets one tick per refresh. The thread sleeps while
nothing moves.

`Motion` has the part of QVariantAnimation / QPropertyAnimation the app uses. `Ticker` replaces a 16 ms QTimer.
"""
import ctypes
import threading
import time

import shiboken6
from PySide6.QtCore import (QAbstractAnimation, QCoreApplication, QEasingCurve, QObject, QPoint, QPointF, QRect, QSize, Qt,
                            Signal)

LONGEST = .034          # a late frame moves the picture no further than two ordinary ones: no jumps after a hitch


class _Clock(QObject):
    beat = Signal()

    def __init__(self):
        super().__init__(QCoreApplication.instance())
        self.members = []
        self.last = None
        self.waiting = threading.Event()        # something moves
        self.taken = threading.Event()          # the last beat has been handled: beats never pile up
        self.taken.set()
        self.gone = False
        self.beat.connect(self.tick, Qt.ConnectionType.QueuedConnection)
        QCoreApplication.instance().aboutToQuit.connect(self.stop)
        threading.Thread(target=self.run, daemon=True, name="frames").start()

    def stop(self):
        self.gone = True
        self.waiting.set()

    def run(self):
        try:
            flush = ctypes.windll.dwmapi.DwmFlush
        except (AttributeError, OSError):
            flush = None
        while True:
            self.waiting.wait()
            started = time.perf_counter()
            if flush is None or flush() != 0 or time.perf_counter() - started < .0005:
                time.sleep(.008)        # the screen is off or locked: no compositor to wait for
            if not self.taken.wait(.25):
                continue
            if self.gone:
                return
            self.taken.clear()
            try:
                self.beat.emit()
            except RuntimeError:        # the program is closing
                return

    def add(self, member):
        if member not in self.members:
            self.members.append(member)
        if not self.waiting.is_set():
            self.last = None
            self.waiting.set()

    def drop(self, member):
        if member in self.members:
            self.members.remove(member)

    def tick(self):
        now = time.perf_counter()
        step = 0.0 if self.last is None else min(LONGEST, now - self.last)
        self.last = now
        for member in list(self.members):
            if not shiboken6.isValid(member):
                self.drop(member)
            elif member in self.members:
                member.advance(step)
        if not self.members:
            self.waiting.clear()
            self.last = None
        self.taken.set()


_CLOCK = []


def clock():
    if not _CLOCK or not shiboken6.isValid(_CLOCK[0]):
        _CLOCK[:] = [_Clock()]
    return _CLOCK[0]


def between(a, b, t):
    if isinstance(a, (QPoint, QPointF)):
        return type(a)(between(a.x(), b.x(), t), between(a.y(), b.y(), t))
    if isinstance(a, QRect):
        return QRect(*(between(x, y, t) for x, y in zip(a.getRect(), b.getRect())))
    if isinstance(a, QSize):
        return QSize(between(a.width(), b.width(), t), between(a.height(), b.height(), t))
    value = a + (b - a) * t
    return round(value) if isinstance(a, int) and isinstance(b, int) else value


class Motion(QObject):
    """A value that goes from start to end; with a target and a property it sets the property itself."""
    State = QAbstractAnimation.State
    valueChanged = Signal(object)
    finished = Signal()

    def __init__(self, *args):
        """Motion(parent) or Motion(target, b"property", parent)."""
        super().__init__(args[-1] if args else None)
        self.target, self.name = (args[0], bytes(args[1]).decode()) if len(args) > 1 else (None, "")
        self.first, self.last, self.length, self.loops = 0.0, 1.0, .25, 1
        self.ease, self.spent, self.on, self.now = QEasingCurve(), 0.0, False, None

    def setStartValue(self, value):
        self.first = value

    def setEndValue(self, value):
        self.last = value

    def endValue(self):
        return self.last

    def currentValue(self):
        return self.now

    def setDuration(self, ms):
        self.length = ms / 1000

    def setEasingCurve(self, curve):
        self.ease = QEasingCurve(curve)

    def setLoopCount(self, loops):
        self.loops = loops

    def state(self):
        return self.State.Running if self.on else self.State.Stopped

    def start(self):
        self.spent, self.on = 0.0, True
        self._set(0.0)
        if self.on:
            clock().add(self)

    def stop(self):
        self.on = False
        if _CLOCK:
            clock().drop(self)

    def _set(self, at):
        self.now = between(self.first, self.last, self.ease.valueForProgress(at))
        if self.target is not None and shiboken6.isValid(self.target):
            self.target.setProperty(self.name, self.now)
        self.valueChanged.emit(self.now)

    def advance(self, step):
        self.spent += step
        turn = self.spent / self.length if self.length > 0 else self.loops
        if self.loops < 0 or turn < self.loops:
            self._set(turn % 1.0)
            return
        self.stop()
        self._set(1.0)
        if shiboken6.isValid(self) and not self.on:
            self.finished.emit()


class Ticker(QObject):
    """Calls `timeout` on every screen refresh while it runs (rings, the egg)."""
    timeout = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.on = False

    def start(self):
        self.on = True
        clock().add(self)

    def stop(self):
        self.on = False
        if _CLOCK:
            clock().drop(self)

    def isActive(self):
        return self.on

    def advance(self, _step):
        self.timeout.emit()
