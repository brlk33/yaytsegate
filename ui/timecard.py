"""The computer's clock and the VPN country: a picture «было → станет», the question before the first change, and
the card on Home while the clock is moved (clock.py does the work, core/src/taskclock.rs keeps the person's own
time on the taskbar).

privacy.json "zone_follow": "" not asked yet, "on" the clock follows the VPN for the sites on the list, "off" never,
"apps" only for the programs the person turned it on for.
"""
from PySide6.QtCore import QDateTime, QPointF, QRectF, QSize, Qt, QTimer, QTimeZone, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import QFrame, QHBoxLayout, QPushButton, QSizePolicy, QVBoxLayout, QWidget

import privacy_guard
from i18n import tr
from interface import C, px
from ui.text import Paragraph

HEIGHT = 178


def zone_id(name):
    """QTimeZone for a Windows or an IANA name."""
    iana = QTimeZone.windowsIdToDefaultIanaId(name.encode()) if name else b""
    return QTimeZone(iana if iana and not iana.isEmpty() else (name or "UTC").encode())


def facts():
    """("moved" / "ask" / "", own zone name, VPN zone name, country) for Home."""
    data = privacy_guard.settings()
    seen = data.get("zone_seen") or {}
    if data.get("zone_backup"):
        return "moved", data["zone_backup"], "", seen.get("country", "")
    if not data.get("zone_follow") and seen.get("iana"):
        there = zone_id(seen["iana"])
        now = QDateTime.currentDateTime()
        if there.isValid() and there.offsetFromUtc(now) != now.offsetFromUtc():
            return "ask", "", seen["iana"], seen.get("country", "")
    return "", "", "", ""


def city(zone, fallback=""):
    """«Helsinki»: what a person recognises in the name of a zone."""
    name = bytes(zone.id()).decode().rsplit("/", 1)[-1].replace("_", " ")
    return fallback or name


class Picture(QWidget):
    """Two clocks with an arrow between them, and the taskbar below that keeps the person's own time."""

    def __init__(self, own="", there="", country="", moved=False):
        super().__init__()
        self.own = zone_id(own) if own else QTimeZone.systemTimeZone()
        self.there = zone_id(there) if there else QTimeZone.systemTimeZone()
        self.country, self.moved = country, moved
        self.setFixedHeight(px(HEIGHT))
        self.setMinimumWidth(px(250))
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setAccessibleName(self.said())
        self.ticks = QTimer(self, interval=5000)
        self.ticks.timeout.connect(self.update)

    def showEvent(self, event):
        super().showEvent(event)
        self.ticks.start()

    def hideEvent(self, event):
        super().hideEvent(event)
        self.ticks.stop()

    def times(self):
        now = QDateTime.currentDateTimeUtc()
        return tuple(now.toTimeZone(zone).time() for zone in (self.own, self.there))

    def said(self):
        own, there = (time.toString("HH:mm") for time in self.times())
        return tr(f"Ваше время {own}, в стране VPN {there}", f"Your time {own}, in the VPN country {there}")

    def sizeHint(self):
        return QSize(px(440), px(HEIGHT))

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        own, there = self.times()
        wide, half = self.width(), self.width() / 2
        gap = px(22)
        self.clock(p, QRectF(0, 0, half - gap, px(112)), own, tr("Ваше время", "Your time"), city(self.own), False)
        self.clock(p, QRectF(half + gap, 0, half - gap, px(112)), there,
                   tr("Видят сайты", "Sites see") if self.moved else tr("Увидят сайты", "Sites will see"),
                   city(self.there, self.country), True)
        self.arrow(p, half, px(30))
        # the taskbar: their own time stays there
        bar = QRectF(0, px(130), wide, px(46))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(C["soft"]))
        p.drawRoundedRect(bar, px(12), px(12))
        font = QFont(self.font())
        font.setPixelSize(px(12))
        p.setFont(font)
        p.setPen(QColor(C["text2"]))
        words = tr("На панели задач останется ваше время", "Your own time stays on the taskbar")
        room = bar.adjusted(px(16), 0, -px(74), 0)
        p.drawText(room, int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft),
                   p.fontMetrics().elidedText(words, Qt.TextElideMode.ElideRight, int(room.width())))
        pill = QRectF(bar.right() - px(66), bar.top() + px(9), px(56), px(28))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(C["surface"]))
        p.drawRoundedRect(pill, px(8), px(8))
        font.setPixelSize(px(13))
        font.setWeight(QFont.Weight.DemiBold)
        p.setFont(font)
        p.setPen(QColor(C["text"]))
        p.drawText(pill, int(Qt.AlignmentFlag.AlignCenter), own.toString("HH:mm"))

    def arrow(self, p, x, y):
        pen = QPen(QColor(C["text3"]), px(17) / 10)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        reach, head = px(9), px(5)
        p.drawLine(QPointF(x - reach, y), QPointF(x + reach, y))
        p.drawLine(QPointF(x + reach - head, y - head), QPointF(x + reach, y))
        p.drawLine(QPointF(x + reach - head, y + head), QPointF(x + reach, y))

    def clock(self, p, area, time, title, place, new):
        """A round face with hands, the figures and the place under it."""
        size = px(52)
        face = QRectF(area.center().x() - size / 2, area.top() + px(2), size, size)
        p.setPen(QPen(QColor(C["blue"] if new else C["text3"]), px(17) / 10))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(face)
        pen = QPen(QColor(C["blue"] if new else C["text"]), px(2))
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        for angle, length in (((time.hour() % 12 + time.minute() / 60) * 30, .25), (time.minute() * 6, .36)):
            p.save()
            p.translate(face.center())
            p.rotate(angle)
            p.setPen(pen)
            p.drawLine(QPointF(0, 0), QPointF(0, -size * length))
            p.restore()
        font = QFont(self.font())
        font.setPixelSize(px(20))
        font.setWeight(QFont.Weight.DemiBold)
        p.setFont(font)
        p.setPen(QColor(C["text"]))
        p.drawText(QRectF(area.left(), area.top() + px(58), area.width(), px(28)), int(Qt.AlignmentFlag.AlignCenter),
                   time.toString("HH:mm"))
        font.setPixelSize(px(12))
        font.setWeight(QFont.Weight.Normal)
        p.setFont(font)
        p.setPen(QColor(C["text2"]))
        words = f"{title} · {place}" if place else title
        p.drawText(QRectF(area.left(), area.top() + px(86), area.width(), px(20)), int(Qt.AlignmentFlag.AlignCenter),
                   p.fontMetrics().elidedText(words, Qt.TextElideMode.ElideRight, int(area.width())))


def ask(parent, iana, country="", why=""):
    """Before the clock moves: what it was, what it becomes. True for «Перевести»."""
    from widgets import show_dialog
    return show_dialog(
        parent, tr("Часы компьютера", "The computer's clock"),
        tr("Часы компьютера переведутся", "The computer's clock will move"),
        (why + " " if why else "") + tr(
            "Новое время увидят сайты и все программы: календарь, будильник, почта. Вернуть своё можно на главной.",
            "Sites and every program will see the new time: the calendar, alarms, mail. You can bring yours back on "
            "Home."),
        extra=Picture(there=iana, country=country),
        actions=(("no", tr("Не переводить", "Leave it")), ("yes", tr("Перевести", "Move it"))), default="yes") == "yes"


class TimeCard(QFrame):
    """On Home: the question before the first change, or the fact that the clock is moved now."""
    chosen = Signal(str)          # "on", "off" or "back"

    def __init__(self):
        super().__init__(objectName="card")
        self.column = QVBoxLayout(self)
        self.column.setContentsMargins(px(24), px(22), px(24), px(20))
        self.column.setSpacing(px(8))
        self.shown = None
        self.hide()
        self.looking = QTimer(self, interval=3000)       # the background program moves the clock too
        self.looking.timeout.connect(lambda: self.refresh() if self.parent() and self.parentWidget().isVisible() else None)
        self.looking.start()

    def refresh(self):
        found = facts()
        if found == self.shown:
            return
        self.shown = found
        while self.column.count():
            item = self.column.takeAt(0)
            if item.widget():
                item.widget().hide()
                item.widget().deleteLater()
        kind, own, there, country = found
        self.setVisible(bool(kind))
        if not kind:
            return
        moved = kind == "moved"
        title = Paragraph(tr("Часы компьютера переведены", "The computer's clock is moved") if moved else
                          tr("Переводить часы под страну VPN?", "Move the clock to the VPN country?"),
                          objectName="cardTitle")
        text = Paragraph(tr(
            "Сайты и программы видят время страны VPN. Ваше время осталось на панели задач.",
            "Sites and programs see the VPN country's time. Your own time stays on the taskbar.") if moved else tr(
            "Адрес у вас из одной страны, а часы из другой: так сайт замечает VPN. Когда вы откроете сайт из списка, "
            "Яйцегейт переведёт часы компьютера и сообщит об этом. Через 15 минут после последнего сайта вернёт назад.",
            "Your address is from one country and your clock from another: that's how a site notices a VPN. When you "
            "open a site from your list, Yaytsegate moves the computer's clock and tells you. 15 minutes after the "
            "last site it puts the clock back."), objectName="desc")
        buttons = QWidget()
        line = QHBoxLayout(buttons)
        line.setContentsMargins(0, 0, 0, 0)
        line.setSpacing(px(8))
        line.addStretch()
        for key, words, look in ((("back", tr("Вернуть моё время", "Bring my time back"), ""),) if moved else
                                 (("off", tr("Не переводить", "Leave it"), ""),
                                  ("on", tr("Переводить", "Move it"), "primary"))):
            button = QPushButton(words, objectName=look)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda _=False, key=key: self.chosen.emit(key))
            line.addWidget(button)
        self.column.addWidget(title)
        self.column.addWidget(text)
        self.column.addSpacing(px(14))
        self.column.addWidget(Picture(own, there, country, moved))
        self.column.addSpacing(px(10))
        self.column.addWidget(buttons)
