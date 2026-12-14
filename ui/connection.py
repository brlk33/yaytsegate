"""The top of the Internet page (spec item 97): the real connection state in words, one main action and a route
diagram Computer → VPN app → server. The diagram shows the actual state; when the connection comes up the line fills
from the computer to the server once (functional motion, item 104); nothing moves while the state stays the same."""
from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QFontMetrics, QPainter, QPen
from PySide6.QtWidgets import QFrame, QHBoxLayout, QPushButton, QSizePolicy, QVBoxLayout, QWidget

from i18n import tr
from ui import icons, motion
from ui.components import Badge, color_q, font

STATES = {   # state: (badge status, badge word)
    "connected": ("ok", ("Подключено", "Connected")),
    "connecting": ("attention", ("Подключение…", "Connecting…")),
    "stopped": ("attention", ("VPN не запущен", "VPN not running")),
    "missing": ("danger", ("VPN не найден", "No VPN found")),
}


def scaled(value):
    from interface import px
    return px(value)


class Route(QWidget):
    def __init__(self):
        super().__init__()
        self.state, self.app, self.server, self.fill = "missing", "VPN", "", 0.0
        self.setMinimumHeight(scaled(96))
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setAccessibleName(tr("Схема подключения", "Connection diagram"))

    def show_state(self, state, app, server):
        before = self.state
        self.state, self.app, self.server = state, app, server
        self.setToolTip(" → ".join([tr("Компьютер", "Computer"), app, server or "—"]))
        if state == "connected" and before != "connected":
            motion.tween(self, 0.0, 1.0, 700, self._fill)
        elif state != "connected":
            self.fill = 0.0
        else:
            self.fill = max(self.fill, 1.0)
        self.update()

    def _fill(self, value):
        self.fill = float(value)
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        cy, r = h * 0.4, scaled(22)
        xs = [w * 0.16, w * 0.5, w * 0.84]
        labels = [tr("Компьютер", "Computer"), self.app, self.server or tr("сервер не выбран", "no server")]
        symbols = ["windows", "lock", "server"]
        # Each link runs only between two circles and is drawn once, in one colour: nothing translucent is
        # stacked on anything else, so no spot looks lighter or darker than the rest.
        gap = scaled(6)
        links = [(xs[0] + r + gap, xs[1] - r - gap), (xs[1] + r + gap, xs[2] - r - gap)]
        reach = 2 * self.fill if self.state == "connected" else 0.0
        for index, (a, b) in enumerate(links):
            done = max(0.0, min(1.0, reach - index))
            idle = QPen(color_q("attention") if self.state == "stopped" and index == 0 else color_q("line_strong"),
                        scaled(3), Qt.PenStyle.SolidLine if self.state in ("connected", "stopped") else
                        Qt.PenStyle.DashLine, Qt.PenCapStyle.RoundCap)
            split = a + (b - a) * done
            if done < 1:
                p.setPen(idle)
                p.drawLine(QPointF(split, cy), QPointF(b, cy))
            if done > 0:
                p.setPen(QPen(color_q("ok"), scaled(3), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
                p.drawLine(QPointF(a, cy), QPointF(split, cy))
        caption = font("caption")
        caption.setPixelSize(scaled(12))
        metrics = QFontMetrics(caption)
        for index, (x, symbol, text) in enumerate(zip(xs, symbols, labels)):
            reached = self.state == "connected" and self.fill >= index / 2
            p.setPen(QPen(color_q("ok") if reached and index else color_q("line"), 1.5 if reached and index else 1))
            p.setBrush(color_q("solid"))
            p.drawEllipse(QPointF(x, cy), r, r)
            ink = color_q("ok").name() if reached and index else color_q("text2").name()
            if self.state == "missing" and index:
                ink = color_q("text3").name()
            icons.paint(p, symbol, QRectF(x - scaled(11), cy - scaled(11), scaled(22), scaled(22)), ink, 1.7)
            p.setFont(caption)
            p.setPen(color_q("text2"))
            text = metrics.elidedText(text, Qt.TextElideMode.ElideRight, int(w * 0.3))
            p.drawText(QRectF(x - w * 0.16, cy + r + scaled(6), w * 0.32, scaled(18)), Qt.AlignmentFlag.AlignHCenter,
                       text)
        p.end()


class ConnectionHero(QFrame):
    """State badge, a title that says what sites see, one sentence and one main action."""
    action = Signal(str)

    def __init__(self):
        super().__init__(objectName="card")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        row = QHBoxLayout(self)
        row.setContentsMargins(scaled(24), scaled(18), scaled(18), scaled(16))
        row.setSpacing(scaled(16))
        words = QVBoxLayout()
        words.setSpacing(scaled(4))
        self.badge = Badge("", "ok")
        words.addWidget(self.badge, 0, Qt.AlignmentFlag.AlignLeft)
        from widgets import label, wrapped
        self.title = label("", "heroTitle")
        self.title.setWordWrap(True)
        words.addWidget(self.title)
        self.sub = wrapped("", "desc")
        words.addWidget(self.sub)
        self.button = QPushButton("", objectName="primary")
        self.button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.button.clicked.connect(lambda: self.action.emit(self.fix))
        words.addSpacing(scaled(6))
        words.addWidget(self.button, 0, Qt.AlignmentFlag.AlignLeft)
        words.addStretch()
        row.addLayout(words, 10)
        self.route = Route()
        row.addWidget(self.route, 11, Qt.AlignmentFlag.AlignVCenter)
        self.fix, self.shown = None, None

    def show_state(self, state, title, sub, app, server, fix=None, fix_text=""):
        signature = (state, title, sub, app, server, fix, fix_text)
        if signature == self.shown:
            return
        changed = self.shown is not None and self.shown[0] != state
        self.shown = signature
        status, word = STATES[state]
        self.badge.text, self.badge.status = tr(*word), status
        self.badge.fit()
        self.badge.update()
        self.title.setText(title)
        self.sub.setText(sub)
        self.sub.setVisible(bool(sub))
        self.fix = fix
        self.button.setText(fix_text)
        self.button.setVisible(bool(fix))
        self.route.show_state(state, app, server)
        if changed:
            motion.fade_in(self.badge)
            motion.fade_in(self.title)
