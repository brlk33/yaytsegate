"""Line icons in the spirit of SF Symbols: one 20×20 grid, 1.6 px rounded strokes, drawn as vectors."""
import math

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap


def _path(name):
    p = QPainterPath()
    if name == "summary":            # a house with a heart-ish dot: home of the app
        p.moveTo(3, 9.2); p.lineTo(10, 3.5); p.lineTo(17, 9.2)
        p.moveTo(5, 8); p.lineTo(5, 16.5); p.lineTo(15, 16.5); p.lineTo(15, 8)
        p.addEllipse(QPointF(10, 11.8), 1.6, 1.6)
    elif name == "globe":
        p.addEllipse(QPointF(10, 10), 7, 7)
        p.addEllipse(QPointF(10, 10), 3, 7)
        p.moveTo(3, 10); p.lineTo(17, 10)
    elif name == "apps":
        for x, y in ((3.5, 3.5), (11, 3.5), (3.5, 11), (11, 11)):
            p.addRoundedRect(QRectF(x, y, 5.5, 5.5), 1.6, 1.6)
    elif name == "windows":
        p.addRoundedRect(QRectF(3, 4, 14, 12), 2.2, 2.2)
        p.moveTo(3, 7.5); p.lineTo(17, 7.5)
        p.addEllipse(QPointF(5.4, 5.75), .4, .4)
    elif name == "send":
        p.moveTo(3, 9.5); p.lineTo(17, 3.5); p.lineTo(12, 17); p.lineTo(9.5, 11); p.closeSubpath()
        p.moveTo(9.5, 11); p.lineTo(17, 3.5)
    elif name == "history":
        p.addEllipse(QPointF(10, 10), 7, 7)
        p.moveTo(10, 6); p.lineTo(10, 10); p.lineTo(13, 12)
    elif name == "settings":
        for i in range(8):
            a = i * math.pi / 4
            p.moveTo(10 + 5.2 * math.cos(a), 10 + 5.2 * math.sin(a)); p.lineTo(10 + 7 * math.cos(a), 10 + 7 * math.sin(a))
        p.addEllipse(QPointF(10, 10), 5.2, 5.2)
        p.addEllipse(QPointF(10, 10), 2, 2)
    elif name == "shield":
        p.moveTo(10, 2.8); p.cubicTo(12.5, 4.3, 14.5, 4.8, 16.5, 4.8); p.lineTo(16.5, 9.5)
        p.cubicTo(16.5, 13.5, 13.5, 16, 10, 17.2); p.cubicTo(6.5, 16, 3.5, 13.5, 3.5, 9.5); p.lineTo(3.5, 4.8)
        p.cubicTo(5.5, 4.8, 7.5, 4.3, 10, 2.8)
    elif name == "check":
        p.moveTo(4.5, 10.5); p.lineTo(8.3, 14); p.lineTo(15.5, 6)
    elif name == "chevron":
        p.moveTo(8, 5); p.lineTo(13, 10); p.lineTo(8, 15)
    elif name == "back":
        p.moveTo(12, 5); p.lineTo(7, 10); p.lineTo(12, 15)
    elif name == "search":
        p.addEllipse(QPointF(8.8, 8.8), 5, 5)
        p.moveTo(12.6, 12.6); p.lineTo(16.5, 16.5)
    elif name == "server":
        p.addRoundedRect(QRectF(3.5, 3.5, 13, 5.5), 1.8, 1.8)
        p.addRoundedRect(QRectF(3.5, 11, 13, 5.5), 1.8, 1.8)
        p.moveTo(6.5, 6.25); p.lineTo(8, 6.25); p.moveTo(6.5, 13.75); p.lineTo(8, 13.75)
    elif name == "lock":
        p.addRoundedRect(QRectF(4.5, 9, 11, 8), 2, 2)
        p.moveTo(7, 9); p.lineTo(7, 6.5); p.cubicTo(7, 3.2, 13, 3.2, 13, 6.5); p.lineTo(13, 9)
    elif name == "drive":
        p.addRoundedRect(QRectF(3, 6, 14, 8), 2.2, 2.2)
        p.addEllipse(QPointF(13.5, 10), .6, .6)
    elif name == "eye":
        p.moveTo(2.5, 10); p.cubicTo(6, 4, 14, 4, 17.5, 10); p.cubicTo(14, 16, 6, 16, 2.5, 10)
        p.addEllipse(QPointF(10, 10), 2.6, 2.6)
    elif name == "sparkles":
        p.moveTo(9, 3); p.cubicTo(9.6, 7, 10.5, 8, 14.5, 8.6); p.cubicTo(10.5, 9.2, 9.6, 10.2, 9, 14.2)
        p.cubicTo(8.4, 10.2, 7.5, 9.2, 3.5, 8.6); p.cubicTo(7.5, 8, 8.4, 7, 9, 3)
        p.moveTo(14.5, 12.5); p.lineTo(14.5, 16.5); p.moveTo(12.5, 14.5); p.lineTo(16.5, 14.5)
    elif name == "bolt":
        p.moveTo(11, 2.8); p.lineTo(4.8, 11); p.lineTo(9.6, 11); p.lineTo(8.8, 17.2); p.lineTo(15.2, 9)
        p.lineTo(10.4, 9); p.closeSubpath()
    elif name == "power":
        p.moveTo(10, 3); p.lineTo(10, 9.5)
        p.arcMoveTo(QRectF(3.5, 4.5, 13, 13), 60); p.arcTo(QRectF(3.5, 4.5, 13, 13), 60, 300 - 60 + 0)
    elif name == "plus":
        p.moveTo(10, 4); p.lineTo(10, 16); p.moveTo(4, 10); p.lineTo(16, 10)
    elif name == "photo":
        p.addRoundedRect(QRectF(3, 4.5, 14, 11), 2.2, 2.2)
        p.moveTo(3.5, 14); p.lineTo(8, 9.5); p.lineTo(11, 12.5); p.lineTo(13, 10.5); p.lineTo(16.5, 14)
        p.addEllipse(QPointF(12.8, 7.6), 1.1, 1.1)
    elif name == "tracker":
        p.addEllipse(QPointF(10, 10), 7, 7)
        p.addEllipse(QPointF(10, 10), 3.5, 3.5)
        p.moveTo(10, 1.8); p.lineTo(10, 4.5); p.moveTo(10, 15.5); p.lineTo(10, 18.2)
    elif name == "link":
        p.moveTo(8.5, 11.5); p.lineTo(11.5, 8.5)
        p.moveTo(9.5, 6); p.lineTo(11.2, 4.3); p.cubicTo(12.8, 2.7, 15.7, 2.7, 15.7, 2.7)
        p.addRoundedRect(QRectF(9.2, 2.2, 8.6, 5.2), 2.6, 2.6)
        p.addRoundedRect(QRectF(2.2, 12.6, 8.6, 5.2), 2.6, 2.6)
    elif name == "help":
        p.addEllipse(QPointF(10, 10), 7, 7)
        p.moveTo(7.8, 8); p.cubicTo(7.8, 5.2, 12.4, 5.2, 12.4, 8); p.cubicTo(12.4, 9.6, 10, 9.8, 10, 11.6)
        p.addEllipse(QPointF(10, 14.2), .5, .5)
    # the design's 16-unit symbols (docs/design/v2/prototype.html), drawn on the 20 grid (× 1.25)
    elif name == "home":
        _poly(p, ((2.5, 7), (8, 2.5), (13.5, 7), (13.5, 13), (2.5, 13), (2.5, 7)))
        _poly(p, ((6.5, 13.5), (6.5, 9.5), (9.5, 9.5), (9.5, 13.5)))
    elif name == "sliders":
        _poly(p, ((3, 4.5), (13, 4.5))); _poly(p, ((3, 11.5), (13, 11.5)))
        p.addEllipse(QPointF(6 * 1.25, 4.5 * 1.25), 1.7 * 1.25, 1.7 * 1.25)
        p.addEllipse(QPointF(10.5 * 1.25, 11.5 * 1.25), 1.7 * 1.25, 1.7 * 1.25)
    elif name == "moon":
        # a crescent: a disc with an offset disc taken away
        disc, bite = QPainterPath(), QPainterPath()
        disc.addEllipse(QPointF(9.4, 10.6), 6.4, 6.4)
        bite.addEllipse(QPointF(13.2, 7.0), 5.4, 5.4)
        p.addPath(disc.subtracted(bite))
    elif name == "sun":
        p.addEllipse(QPointF(10, 10), 3.2, 3.2)
        for step in range(8):
            a = math.radians(step * 45)
            p.moveTo(10 + 5.6 * math.cos(a), 10 + 5.6 * math.sin(a))
            p.lineTo(10 + 7.2 * math.cos(a), 10 + 7.2 * math.sin(a))
    elif name == "tab":
        p.addEllipse(QPointF(10, 10), 7, 7); p.addEllipse(QPointF(10, 10), 2.5, 2.5)
    elif name == "clock":
        p.addEllipse(QPointF(10, 10), 7.25, 7.25)
        _poly(p, ((8, 5), (8, 8), (10, 9.5)))
    elif name == "app":
        p.addRoundedRect(QRectF(3.75, 3.75, 12.5, 12.5), 3.75, 3.75)
    elif name == "win":
        p.addRoundedRect(QRectF(3.1, 3.75, 13.75, 12.5), 2.5, 2.5)
        _poly(p, ((2.5, 6), (13.5, 6)))
    elif name == "arrow":
        _poly(p, ((3, 8), (13, 8))); _poly(p, ((9.5, 4.5), (13, 8), (9.5, 11.5)))
    elif name == "stop":
        p.addEllipse(QPointF(10, 10), 6.9, 6.9); _poly(p, ((4.2, 11.8), (11.8, 4.2)))
    elif name == "shield16":
        _poly(p, ((8, 2), (13, 4), (13, 8)))
        p.cubicTo(13 * 1.25, 11 * 1.25, 10.8 * 1.25, 13 * 1.25, 8 * 1.25, 14 * 1.25)
        p.cubicTo(5.2 * 1.25, 13 * 1.25, 3 * 1.25, 11 * 1.25, 3 * 1.25, 8 * 1.25)
        p.lineTo(3 * 1.25, 4 * 1.25); p.closeSubpath()
    elif name == "magnifier":
        p.addEllipse(QPointF(7 * 1.25, 7 * 1.25), 4.6 * 1.25, 4.6 * 1.25); _poly(p, ((10.5, 10.5), (13.5, 13.5)))
    elif name == "question":
        p.addEllipse(QPointF(10, 10), 7.25, 7.25)
        p.moveTo(8, 7.9); p.cubicTo(8.2, 6.6, 9.4, 6.1, 10.3, 6.3); p.cubicTo(11.3, 6.5, 12, 7.3, 12, 8.75)
        p.cubicTo(12, 10.25, 10, 10.5, 10, 11.9)
        p.addEllipse(QPointF(10, 14.2), .3, .3)
    elif name == "minus":
        p.moveTo(4, 10); p.lineTo(16, 10)
    elif name == "cross":
        p.moveTo(5.5, 5.5); p.lineTo(14.5, 14.5); p.moveTo(14.5, 5.5); p.lineTo(5.5, 14.5)
    elif name == "dot":
        p.addEllipse(QPointF(10, 10.5), 5, 5)
    else:
        p.addEllipse(QPointF(10, 10), 6, 6)
    return p


def _poly(path, points):
    """A polyline given in the 16-unit grid of the design."""
    first, *rest = points
    path.moveTo(first[0] * 1.25, first[1] * 1.25)
    for x, y in rest:
        path.lineTo(x * 1.25, y * 1.25)


FILLED = {"bolt", "dot"}


def paint(painter, name, rect, color, width=1.6):
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    scale = min(rect.width(), rect.height()) / 20
    painter.translate(rect.x() + (rect.width() - 20 * scale) / 2, rect.y() + (rect.height() - 20 * scale) / 2)
    painter.scale(scale, scale)
    pen = QPen(QColor(color), width, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    pen.setCosmetic(False)
    painter.setPen(pen)
    painter.setBrush(QColor(color) if name in FILLED else Qt.BrushStyle.NoBrush)
    painter.drawPath(_path(name))
    painter.restore()


def pixmap(name, color, size=20, ratio=2.0):
    image = QPixmap(int(size * ratio), int(size * ratio))
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    paint(painter, name, QRectF(0, 0, size * ratio, size * ratio), color, 1.6)
    painter.end()
    image.setDevicePixelRatio(ratio)
    return image


def qicon(name, color, size=20):
    return QIcon(pixmap(name, color, size))
