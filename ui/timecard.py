"""The computer's clock and the VPN country: a picture «было → станет», the question before the first change, and
one message about it (clock.py does the work, core/src/taskclock.rs keeps the person's own
time on the taskbar).

privacy.json "zone_follow": "" not asked yet, "on" the clock follows the VPN for the sites on the list, "off" never,
"apps" only for the programs the person turned it on for.
"""
from PySide6.QtCore import QDateTime, QPointF, QRectF, QSize, Qt, QTimer, QTimeZone
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import QSizePolicy, QWidget

import privacy_guard
from i18n import tr
from interface import C, px

HEIGHT = 178


def zone_id(name):
    """QTimeZone for a Windows or an IANA name."""
    iana = QTimeZone.windowsIdToDefaultIanaId(name.encode()) if name else b""
    return QTimeZone(iana if iana and not iana.isEmpty() else (name or "UTC").encode())


def facts():
    """("moved" / "ask" / "", own zone name, VPN zone name, country)."""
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
        words = tr("Ваше исходное время", "Your original time")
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
            "Новое время увидят сайты и все программы: календарь, будильник, почта. Вернуть своё можно в настройках.",
            "Sites and every program will see the new time: the calendar, alarms, mail. You can bring yours back in "
            "Settings."),
        extra=Picture(own=privacy_guard.settings().get("zone_backup", ""), there=iana, country=country),
        actions=(("no", tr("Не переводить", "Leave it")), ("yes", tr("Перевести", "Move it"))), default="yes") == "yes"


def tell(parent, own="", there="", country="", moved=False):
    """Once in the program's life: the clock moves now and then, here is how. True for «Вернуть моё время»."""
    from widgets import show_dialog
    details = tr(
        "Сайты и программы видят время страны VPN. Через 15 минут после "
        "последнего сайта из списка часы вернутся сами.",
        "Sites and programs see the VPN country's time. 15 minutes after the last "
        "site on the list the clock goes back by itself.") if moved else tr(
        "Когда вы откроете сайт из списка, Яйцегейт переведёт часы и сообщит об этом. Через 15 минут после последнего "
        "сайта вернёт назад.",
        "When you open a site from your list, Yaytsegate moves the clock and tells you. 15 minutes after the last site "
        "it puts the clock back.")
    if moved and privacy_guard.settings().get("zone_pinned"):
        details = tr("Часовой пояс закреплён вручную. Его можно вернуть в настройках.",
                     "The time zone is pinned until you restore it in Settings.")
    if privacy_guard.settings()["own_clock"]:
        details += " " + tr("Исходное время показывает отдельный значок в трее.",
                            "A separate tray icon shows your original time.")
    return show_dialog(
        parent, tr("Часы компьютера", "The computer's clock"),
        tr("Часы компьютера переведены", "The computer's clock is moved") if moved else
        tr("Часы будут переводиться под страну VPN", "The clock will follow the VPN country"), details,
        extra=Picture(own, there, country, moved) if moved or there else None,
        actions=((("back", tr("Вернуть моё время", "Bring my time back")),) if moved else ())
        + (("ok", tr("Понятно", "Got it")),), default="ok") == "back"
