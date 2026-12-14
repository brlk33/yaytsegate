"""Components of the new interface. Every size and colour comes from ui.tokens."""
from PySide6.QtCore import QPointF, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QPushButton, QSizePolicy, QVBoxLayout, QWidget)

from ui import egg, icons, tokens
from ui.tokens import HEIGHT, RADIUS, SPACE, color

def font(role):
    size, weight = tokens.TYPE[role]
    families = [tokens.FONT, "Segoe UI"]
    if role in ("largeTitle", "title", "number"):
        families.insert(0, "Segoe UI Variable Display")
    f = QFont()
    f.setFamilies(families)
    f.setPixelSize(int(round(size)))
    f.setWeight(QFont.Weight(weight))
    if role in ("largeTitle", "title", "number"):
        f.setLetterSpacing(QFont.SpacingType.PercentageSpacing, 98)
    return f


class Text(QLabel):
    def __init__(self, text="", role="body", tone="text", wrap=False):
        super().__init__(text)
        self.setFont(font(role))
        self.setStyleSheet(f"color: {color(tone)}; background: transparent;")
        self.setWordWrap(wrap)
        self.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)


class Symbol(QWidget):
    """An icon on a pastel rounded square (category), or bare."""

    def __init__(self, name, tint="stone", size=28, plate=True, ink=None):
        super().__init__()
        self.name, self.tint, self.plate, self.ink = name, tint, plate, ink
        self.setFixedSize(size, size)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        back, ink = tokens.THEME.tint(self.tint)
        r = QRectF(self.rect())
        if self.plate:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(back))
            p.drawRoundedRect(r, r.width() * 0.3, r.width() * 0.3)
            inner = r.adjusted(r.width() * 0.2, r.width() * 0.2, -r.width() * 0.2, -r.width() * 0.2)
        else:
            inner = r
        icons.paint(p, self.name, inner, self.ink or ink, 1.7)


class Surface(QFrame):
    """A rounded surface: card, group of rows or hero."""

    def __init__(self, radius="card", fill="surface", border=True):
        super().__init__()
        self.radius, self.fill, self.border = RADIUS[radius], fill, border
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect()).adjusted(.5, .5, -.5, -.5)
        p.setPen(QPen(color_q("line"), 1) if self.border else Qt.PenStyle.NoPen)
        p.setBrush(color_q(self.fill))
        p.drawRoundedRect(r, self.radius, self.radius)


def _qcolor(value):
    if value.startswith("rgba"):
        r, g, b, a = [float(x) for x in value[5:-1].split(",")]
        return QColor(int(r), int(g), int(b), int(a * 255))
    return QColor(value)


def color_q(key):
    return _qcolor(color(key))


class Button(QPushButton):
    """kind: primary (filled accent), secondary (quiet fill), plain (text only). size: regular or large."""

    def __init__(self, text, kind="secondary", size="regular", icon=None):
        super().__init__(text)
        self.kind = kind
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFont(font("headline" if size == "large" else "callout"))
        height = HEIGHT["button_large"] if size == "large" else HEIGHT["button"]
        self.setFixedHeight(height)
        pad = SPACE[6] if size == "large" else SPACE[4]
        radius = height // 2
        styles = {
            "primary": (color("accent"), color("accent_text"), color("accent")),
            "secondary": (color("selected"), color("text"), "transparent"),
            "plain": ("transparent", color("accent"), "transparent"),
        }
        back, ink, _ = styles[kind]
        self.setStyleSheet(
            f"QPushButton {{ background: {back}; color: {ink}; border: none; border-radius: {radius}px; "
            f"padding: 0 {pad}px; }} QPushButton:hover {{ background: {color('hover') if kind != 'primary' else back}; }}"
            f"QPushButton:pressed {{ padding-top: 1px; }}")
        if icon:
            self.setIcon(icons.qicon(icon, ink, 16))
            self.setIconSize(QSize(16, 16))


class Badge(QWidget):
    """A status: dot + word, colour plus text (never colour alone)."""

    def __init__(self, text, status="ok"):
        super().__init__()
        self.text, self.status = text, status
        self.label_font = font("caption")
        self.fit()

    def fit(self):
        from PySide6.QtGui import QFontMetrics
        self.setFixedSize(QFontMetrics(self.label_font).horizontalAdvance(self.text) + 28, 22)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(color_q(self.status + "_soft"))
        p.drawRoundedRect(QRectF(self.rect()), 11, 11)
        p.setBrush(color_q(self.status))
        p.drawEllipse(QPointF(11, 11), 3.5, 3.5)
        p.setPen(color_q(self.status))
        p.setFont(self.label_font)
        p.drawText(QRectF(19, 0, self.width() - 19, 22), Qt.AlignmentFlag.AlignVCenter, self.text)


class Row(QWidget):
    """One line in a group: symbol, title, description, trailing widget or chevron."""
    clicked = Signal()

    def __init__(self, title, detail="", symbol=None, tint="stone", trailing=None, chevron=False):
        super().__init__()
        self.setMinimumHeight(HEIGHT["row_tall"] if detail else HEIGHT["row"])
        line = QHBoxLayout(self)
        line.setContentsMargins(SPACE[4], SPACE[2], SPACE[4], SPACE[2])
        line.setSpacing(SPACE[3])
        if symbol:
            line.addWidget(Symbol(symbol, tint, 30), 0, Qt.AlignmentFlag.AlignVCenter)
        text = QVBoxLayout()
        text.setSpacing(1)
        text.addWidget(Text(title, "body"))
        if detail:
            text.addWidget(Text(detail, "callout", "text2", wrap=True))
        line.addLayout(text, 1)
        if trailing is not None:
            line.addWidget(trailing, 0, Qt.AlignmentFlag.AlignVCenter)
        if chevron:
            line.addWidget(Symbol("chevron", "stone", 16, plate=False, ink=color("text3")), 0,
                           Qt.AlignmentFlag.AlignVCenter)
            self.setCursor(Qt.CursorShape.PointingHandCursor)

    def mouseReleaseEvent(self, event):
        self.clicked.emit()


class Group(QWidget):
    """Grouped rows on one rounded surface with hairlines between them (iOS settings style)."""

    def __init__(self, title="", rows=(), footer=""):
        super().__init__()
        column = QVBoxLayout(self)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(SPACE[2])
        if title:
            head = Text(title, "headline")
            head.setContentsMargins(SPACE[1], 0, 0, 0)
            column.addWidget(head)
        self.surface = Surface("group")
        self.body = QVBoxLayout(self.surface)
        self.body.setContentsMargins(0, SPACE[1], 0, SPACE[1])
        self.body.setSpacing(0)
        column.addWidget(self.surface)
        for row in rows:
            self.add(row)
        if footer:
            note = Text(footer, "caption", "text3", wrap=True)
            note.setContentsMargins(SPACE[1], 0, 0, 0)
            column.addWidget(note)

    def add(self, row):
        if self.body.count():
            line = QFrame()
            line.setFixedHeight(1)
            line.setStyleSheet(f"background: {color('line')}; margin-left: {SPACE[8] + SPACE[4]}px;")
            self.body.addWidget(line)
        self.body.addWidget(row)


class StatTile(Surface):
    """A number that matters, its label and a category symbol (Health-style)."""
    clicked = Signal()

    def __init__(self, title, number, caption, symbol, tint, status=None):
        super().__init__("card")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(132)
        column = QVBoxLayout(self)
        column.setContentsMargins(SPACE[5], SPACE[4], SPACE[5], SPACE[4])
        column.setSpacing(SPACE[1])
        head = QHBoxLayout()
        head.setSpacing(SPACE[2])
        head.addWidget(Symbol(symbol, tint, 24))
        name = Text(title, "headline")
        head.addWidget(name, 1)
        head.addWidget(Symbol("chevron", "stone", 14, plate=False, ink=color("text3")))
        column.addLayout(head)
        column.addStretch()
        value = Text(number, "number", status or "text")
        column.addWidget(value)
        column.addWidget(Text(caption, "callout", "text2", wrap=True))

    def mouseReleaseEvent(self, event):
        self.clicked.emit()


class EggArt(QWidget):
    def __init__(self, mood="calm", size=120):
        super().__init__()
        self.mood = mood
        self.setFixedSize(size, int(size * 1.08))

    def paintEvent(self, event):
        p = QPainter(self)
        egg.paint(p, QRectF(self.rect()).adjusted(4, 4, -4, -4), self.mood)


class NavItem(QPushButton):
    def __init__(self, title, symbol, tint, count=""):
        super().__init__()
        self.title, self.symbol, self.tint, self.count = title, symbol, tint, count
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedHeight(HEIGHT["nav"])
        self.setFont(font("body"))
        self.setStyleSheet("QPushButton { border: none; background: transparent; }")

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect()).adjusted(0, 1, 0, -1)
        if self.isChecked() or self.underMouse():
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(color_q("selected" if self.isChecked() else "hover"))
            p.drawRoundedRect(r, RADIUS["control"], RADIUS["control"])
        back, ink = tokens.THEME.tint(self.tint)
        plate = QRectF(SPACE[2], (self.height() - 24) / 2, 24, 24)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(back))
        p.drawRoundedRect(plate, 7, 7)
        icons.paint(p, self.symbol, plate.adjusted(4, 4, -4, -4), ink, 1.8)
        p.setPen(color_q("text"))
        f = font("body")
        if self.isChecked():
            f.setWeight(QFont.Weight(600))
        p.setFont(f)
        p.drawText(QRectF(SPACE[2] + 24 + SPACE[3], 0, self.width(), self.height()), Qt.AlignmentFlag.AlignVCenter,
                   self.title)
        if self.count:
            p.setFont(font("caption"))
            p.setPen(color_q("text3"))
            p.drawText(QRectF(0, 0, self.width() - SPACE[3], self.height()),
                       Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, self.count)


class Sidebar(QWidget):
    chosen = Signal(int)

    def __init__(self, items, footer=()):
        super().__init__()
        self.setFixedWidth(tokens.SIDEBAR_WIDTH)
        self.setAutoFillBackground(True)
        self.setStyleSheet(f"background: {color('sidebar')};")
        column = QVBoxLayout(self)
        column.setContentsMargins(SPACE[3], SPACE[5], SPACE[3], SPACE[4])
        column.setSpacing(2)
        brand = QHBoxLayout()
        brand.setContentsMargins(SPACE[2], 0, 0, 0)
        brand.setSpacing(SPACE[2])
        brand.addWidget(EggArt("calm", 30))
        brand.addWidget(Text("Яйцегейт", "headline"), 1)
        column.addLayout(brand)
        column.addSpacing(SPACE[4])
        search = Surface("control", "surface")
        search.setFixedHeight(32)
        s = QHBoxLayout(search)
        s.setContentsMargins(SPACE[3], 0, SPACE[3], 0)
        s.setSpacing(SPACE[2])
        s.addWidget(Symbol("search", "stone", 15, plate=False, ink=color("text3")))
        s.addWidget(Text("Найти", "callout", "text3"), 1)
        s.addWidget(Text("Ctrl K", "caption", "text3"))
        column.addWidget(search)
        column.addSpacing(SPACE[4])
        self.items = []
        for index, (title, symbol, tint, count) in enumerate(items):
            item = NavItem(title, symbol, tint, count)
            item.clicked.connect(lambda _c=False, i=index: self.select(i))
            self.items.append(item)
            column.addWidget(item)
        column.addStretch()
        for title, symbol, tint in footer:
            item = NavItem(title, symbol, tint)
            self.items.append(item)
            column.addWidget(item)

    def select(self, index):
        for i, item in enumerate(self.items):
            item.setChecked(i == index)
        self.chosen.emit(index)


class Segmented(QWidget):
    def __init__(self, labels, current=0):
        super().__init__()
        self.labels, self.current = labels, current
        self.setFont(font("callout"))
        self.setFixedHeight(32)
        bold = font("callout")
        bold.setWeight(QFont.Weight(600))
        from PySide6.QtGui import QFontMetrics
        self.setMinimumWidth(sum(QFontMetrics(bold).horizontalAdvance(t) + 36 for t in labels))

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(color_q("selected"))
        p.drawRoundedRect(QRectF(self.rect()), 9, 9)
        bold = font("callout")
        bold.setWeight(QFont.Weight(600))
        from PySide6.QtGui import QFontMetrics
        natural = [QFontMetrics(bold).horizontalAdvance(text) + 36 for text in self.labels]
        extra = (self.width() - sum(natural)) / len(natural)
        x = 0.0
        for i, text in enumerate(self.labels):
            width = natural[i] + extra
            r = QRectF(x + 2, 2, width - 4, self.height() - 4)
            x += width
            if i == self.current:
                p.setBrush(color_q("surface"))
                p.setPen(QPen(color_q("line"), 1))
                p.drawRoundedRect(r, 7, 7)
            p.setPen(color_q("text" if i == self.current else "text2"))
            f = font("callout")
            if i == self.current:
                f.setWeight(QFont.Weight(600))
            p.setFont(f)
            p.drawText(r, Qt.AlignmentFlag.AlignCenter, text)


class Switch(QWidget):
    def __init__(self, on=True):
        super().__init__()
        self.on = on
        self.setFixedSize(42, 26)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(color_q("ok") if self.on else color_q("line_strong"))
        p.drawRoundedRect(QRectF(self.rect()), 13, 13)
        p.setBrush(QColor("white"))
        x = self.width() - 13 if self.on else 13
        p.drawEllipse(QPointF(x, 13), 10.5, 10.5)


class RouteDiagram(QWidget):
    """Computer → tunnel → country. `state`: connected, off, connecting, error. Shows the real state, or says
    "Пример" when `demo` is set."""

    def __init__(self, place="Нидерланды", state="connected", demo=False):
        super().__init__()
        self.place, self.state, self.demo = place, state, demo
        self.setMinimumHeight(118)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        cy = h * 0.42
        nodes = [(w * 0.12, "windows", "Компьютер"), (w * 0.5, "lock", "Туннель VPN"), (w * 0.88, "globe", self.place)]
        good = self.state == "connected"
        line_color = color_q("ok") if good else color_q("line_strong")
        # path
        pen = QPen(line_color, 3, Qt.PenStyle.SolidLine if good else Qt.PenStyle.DashLine, Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        p.drawLine(QPointF(nodes[0][0] + 30, cy), QPointF(nodes[2][0] - 30, cy))
        if good:   # the tunnel: a soft capsule around the middle of the line
            p.setPen(Qt.PenStyle.NoPen)
            p.setPen(QPen(color_q("ok"), 3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            p.drawLine(QPointF(w * 0.3 + 10, cy), QPointF(w * 0.7 - 10, cy))
        for x, symbol, label in nodes:
            p.setPen(QPen(color_q("line"), 1))
            p.setBrush(color_q("solid"))
            p.drawEllipse(QPointF(x, cy), 27, 27)
            ink = color("ok") if good and symbol == "lock" else color("text2")
            icons.paint(p, symbol, QRectF(x - 12, cy - 12, 24, 24), ink, 1.7)
            p.setPen(color_q("text2"))
            p.setFont(font("caption"))
            p.drawText(QRectF(x - 80, cy + 33, 160, 20), Qt.AlignmentFlag.AlignHCenter, label)
        if self.demo:
            p.setPen(color_q("text3"))
            p.drawText(QRectF(0, 0, w, 16), Qt.AlignmentFlag.AlignRight, "Пример")


def page_header(title, subtitle="", actions=()):
    box = QWidget()
    line = QHBoxLayout(box)
    line.setContentsMargins(0, 0, 0, 0)
    text = QVBoxLayout()
    text.setSpacing(SPACE[1])
    text.addWidget(Text(title, "largeTitle"))
    if subtitle:
        text.addWidget(Text(subtitle, "body", "text2", wrap=True))
    line.addLayout(text, 1)
    for action in actions:
        line.addWidget(action, 0, Qt.AlignmentFlag.AlignBottom)
    return box


def rounded_clip(widget, radius):
    path = QPainterPath()
    path.addRoundedRect(QRectF(widget.rect()), radius, radius)
    return path
