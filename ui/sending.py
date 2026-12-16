"""The Sending page (spec items 42–55, 102): how cleaning works in one picture, a place to drop files and the tools.

The diagram is an explanation, not a result: it is labelled "Как это работает" and plays once when the page is first
shown (the hidden tags leave the file and a checked copy appears). Real results are reported by the tool itself
only after it has re-read the cleaned copy."""
from pathlib import Path

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QFontMetrics, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QFrame, QLabel, QSizePolicy, QVBoxLayout, QWidget

from i18n import tr
from ui import icons, motion
from ui.components import color_q, font

TAGS = (("GPS", "rose"), (("Камера", "Camera"), "sky"), (("Дата", "Date"), "butter"), (("Автор", "Author"), "lavender"))


def scaled(value):
    from interface import px
    return px(value)


class CleaningDiagram(QWidget):
    """File with hidden tags → cleaning → checked copy."""

    def __init__(self):
        super().__init__()
        self.progress = 0.0
        self.played = False
        self.setMinimumHeight(scaled(150))
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setToolTip(tr("Пример: так очистка работает с любой картинкой", "An example of how cleaning works"))

    def showEvent(self, event):
        super().showEvent(event)
        if not self.played:
            self.played = True
            motion.tween(self, 0.0, 1.0, 1400, self._step, delay=250)
            if not motion.enabled():
                self.progress = 1.0

    def replay(self):
        motion.tween(self, 0.0, 1.0, 1400, self._step)

    def _step(self, value):
        self.progress = float(value)
        self.update()

    def mouseReleaseEvent(self, event):
        self.replay()

    def _file(self, p, center, ink, check=False):
        w, h = scaled(46), scaled(58)
        r = QRectF(center.x() - w / 2, center.y() - h / 2, w, h)
        path = QPainterPath()
        fold = scaled(12)
        path.moveTo(r.left() + scaled(6), r.top())
        path.lineTo(r.right() - fold, r.top())
        path.lineTo(r.right(), r.top() + fold)
        path.lineTo(r.right(), r.bottom() - scaled(6))
        path.quadTo(r.right(), r.bottom(), r.right() - scaled(6), r.bottom())
        path.lineTo(r.left() + scaled(6), r.bottom())
        path.quadTo(r.left(), r.bottom(), r.left(), r.bottom() - scaled(6))
        path.lineTo(r.left(), r.top() + scaled(6))
        path.quadTo(r.left(), r.top(), r.left() + scaled(6), r.top())
        p.setPen(QPen(color_q("line_strong"), 1.2))
        p.setBrush(color_q("solid"))
        p.drawPath(path)
        icons.paint(p, "photo", QRectF(center.x() - scaled(12), center.y() - scaled(10), scaled(24), scaled(24)),
                    ink, 1.6)
        if check:
            badge = QPointF(r.right() - scaled(2), r.bottom() - scaled(4))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(color_q("solid"))
            p.drawEllipse(badge, scaled(11), scaled(11))
            p.setBrush(color_q("ok"))
            p.drawEllipse(badge, scaled(9), scaled(9))
            icons.paint(p, "check", QRectF(badge.x() - scaled(6), badge.y() - scaled(6), scaled(12), scaled(12)),
                        "#FFFFFF", 2.6)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        cy = h * 0.46
        left, middle, right = QPointF(w * 0.14, cy), QPointF(w * 0.5, cy), QPointF(w * 0.86, cy)
        t = self.progress
        # arrows
        p.setPen(QPen(color_q("line_strong"), scaled(2), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        for a, b in ((left, middle), (middle, right)):
            start, end = a.x() + scaled(40), b.x() - scaled(40)
            arrow = QPainterPath(QPointF(start, cy))      # one stroke: no brighter spot where the head meets
            arrow.lineTo(end, cy)
            arrow.moveTo(end - scaled(6), cy - scaled(5))
            arrow.lineTo(end, cy)
            arrow.lineTo(end - scaled(6), cy + scaled(5))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawPath(arrow)
        caption = font("caption")
        caption.setPixelSize(scaled(12))
        p.setFont(caption)
        metrics = QFontMetrics(caption)
        # the original with its hidden tags; the tags drift to the cleaner and fade
        self._file(p, left, color_q("text2").name())
        for index, (text, tint) in enumerate(TAGS):
            word = text if isinstance(text, str) else tr(*text)
            local = max(0.0, min(1.0, (t - index * 0.08) / 0.6))
            ease = 1 - (1 - local) ** 3
            sx, sy = left.x() + scaled(30), cy - scaled(34) + index * scaled(18)
            x = sx + (middle.x() - scaled(30) - sx) * ease
            y = sy + (cy - sy) * ease
            from ui import tokens
            back, ink = tokens.THEME.tint(tint)
            p.setOpacity(1 - ease)
            tw = metrics.horizontalAdvance(word) + scaled(14)
            p.setPen(Qt.PenStyle.NoPen)
            from PySide6.QtGui import QColor
            p.setBrush(QColor(back))
            p.drawRoundedRect(QRectF(x, y - scaled(9), tw, scaled(18)), scaled(9), scaled(9))
            p.setPen(QColor(ink))
            p.drawText(QRectF(x, y - scaled(9), tw, scaled(18)), Qt.AlignmentFlag.AlignCenter, word)
        p.setOpacity(1)
        # the cleaner
        p.setPen(QPen(color_q("line"), 1))
        p.setBrush(color_q("solid"))
        p.drawEllipse(middle, scaled(28), scaled(28))
        icons.paint(p, "sparkles", QRectF(middle.x() - scaled(12), middle.y() - scaled(12), scaled(24), scaled(24)),
                    color_q("accent").name(), 1.6)
        # the checked copy appears at the end
        appear = max(0.0, min(1.0, (t - 0.6) / 0.4))
        p.setOpacity(0.25 + 0.75 * appear)
        self._file(p, right, color_q("text2").name(), check=appear > 0.5)
        p.setOpacity(1)
        p.setPen(color_q("text2"))
        for point, text in ((left, tr("Оригинал", "Original")), (middle, tr("Очистка", "Cleaning")),
                            (right, tr("Проверенная копия", "Checked copy"))):
            p.drawText(QRectF(point.x() - w * 0.16, cy + scaled(38), w * 0.32, scaled(18)),
                       Qt.AlignmentFlag.AlignHCenter, text)
        p.setPen(color_q("text3"))
        p.drawText(QRectF(0, 0, w - scaled(4), scaled(16)), Qt.AlignmentFlag.AlignRight,
                   tr("Как это работает", "How it works"))
        p.end()


class DropZone(QFrame):
    """Drop pictures here (or click) to prepare them; the dashed edge lights up while something is over it."""
    files = Signal(list)
    clicked = Signal()

    def __init__(self):
        super().__init__()
        self.over = False
        self.setAcceptDrops(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(scaled(104))
        column = QVBoxLayout(self)
        column.setAlignment(Qt.AlignmentFlag.AlignCenter)
        column.setSpacing(scaled(4))
        mark = QLabel()
        mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
        mark.setPixmap(icons.pixmap("photo", color_q("text2").name(), scaled(26)))
        column.addWidget(mark)
        from widgets import label
        title = label(tr("Перетащите сюда фото или скриншоты", "Drop photos or screenshots here"), "setLabel")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        column.addWidget(title)
        note = label(tr("или нажмите, чтобы выбрать · JPEG, PNG, WebP", "or click to choose · JPEG, PNG, WebP"), "desc")
        note.setAlignment(Qt.AlignmentFlag.AlignCenter)
        column.addWidget(note)

    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self.over = True
            self.update()

    def dragLeaveEvent(self, event):
        self.over = False
        self.update()

    def dropEvent(self, event):
        self.over = False
        self.update()
        paths = [Path(url.toLocalFile()) for url in event.mimeData().urls() if url.isLocalFile()]
        if paths:
            self.files.emit(paths)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect()).adjusted(1, 1, -1, -1)
        p.setBrush(color_q("accent_soft") if self.over else color_q("surface"))
        p.setPen(QPen(color_q("accent") if self.over else color_q("line_strong"), 1.4, Qt.PenStyle.DashLine))
        p.drawRoundedRect(r, scaled(14), scaled(14))
        p.end()
