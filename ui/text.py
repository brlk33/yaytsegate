"""Body text with air: QLabel gives no control over the distance between lines, this one does.

Only plain text is drawn here. Text the person can select or click stays with QLabel's own drawing.
"""
import math

from PySide6.QtCore import QPointF, QSize, Qt
from PySide6.QtGui import QFontMetricsF, QPainter, QTextLayout, QTextOption
from PySide6.QtWidgets import QLabel

LEADING = 1.48        # line height to font size; QLabel's own is about 1.33
EDGE = Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignRight


class Paragraph(QLabel):
    def __init__(self, text="", *args, **kwargs):
        super().__init__(text, *args, **kwargs)
        self._lines = None
        self.setWordWrap(True)

    def resizeEvent(self, event):
        """Always the full height: a layout inside an animated block counts it too late."""
        super().resizeEvent(event)
        if self.wordWrap():
            need = self.heightForWidth(self.width())
            if need != self.minimumHeight():
                self.setMinimumHeight(need)

    def native(self):
        return (not self.wordWrap() or self.textFormat() == Qt.TextFormat.RichText
                or self.textFormat() == Qt.TextFormat.AutoText and "<" in self.text()
                or self.textInteractionFlags() & ~Qt.TextInteractionFlag.LinksAccessibleByMouse)

    def step(self):
        font = self.font()
        size = font.pixelSize() if font.pixelSize() > 0 else QFontMetricsF(font).height() / 1.33
        return max(math.ceil(size * LEADING), math.ceil(QFontMetricsF(font).height()))

    def lines(self, width):
        """[(QTextLayout, line count)] for the width; kept until the text, the font or the width changes."""
        key = (self.text(), self.font().key(), int(width), int(self.alignment().value))
        if self._lines is None or self._lines[0] != key:
            option = QTextOption(self.alignment() & Qt.AlignmentFlag.AlignHorizontal_Mask)
            option.setWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
            step, y, widest, layouts = self.step(), 0, 0.0, []
            natural = QFontMetricsF(self.font()).height()
            for part in self.text().split("\n"):
                layout = QTextLayout(part, self.font())
                layout.setTextOption(option)
                layout.beginLayout()
                while True:
                    line = layout.createLine()
                    if not line.isValid():
                        break
                    line.setLineWidth(max(1, width))
                    line.setPosition(QPointF(0, y + (step - natural) / 2))
                    widest = max(widest, line.naturalTextWidth())
                    y += step
                layout.endLayout()
                layouts.append(layout)
            self._lines = (key, layouts, y, math.ceil(widest))
        return self._lines

    def _frame(self):
        margins, extra = self.contentsMargins(), 2 * self.margin()
        # padding set in a stylesheet shows up as the difference between the label and its contents
        inner = self.contentsRect()
        side = max(margins.left() + margins.right(), self.width() - inner.width()) + extra
        over = max(margins.top() + margins.bottom(), self.height() - inner.height()) + extra
        return side, over

    def hasHeightForWidth(self):
        return self.wordWrap()

    def heightForWidth(self, width):
        if self.native():
            return super().heightForWidth(width)
        side, over = self._frame()
        self.ensurePolished()
        return self.lines(width - side)[2] + over

    def sizeHint(self):
        if self.native():
            return super().sizeHint()
        hint = super().sizeHint()
        return QSize(hint.width(), self.heightForWidth(hint.width()))

    def minimumSizeHint(self):
        if self.native():
            return super().minimumSizeHint()
        self.ensurePolished()
        side, over = self._frame()
        return QSize(super().minimumSizeHint().width(), self.step() + over)

    def paintEvent(self, event):
        if self.native():
            super().paintEvent(event)
            return
        painter = QPainter(self)
        self.drawFrame(painter)
        inner = self.contentsRect().adjusted(self.margin(), self.margin(), -self.margin(), -self.margin())
        _key, layouts, height, _widest = self.lines(inner.width())
        align = self.alignment()
        top = inner.top()
        if align & Qt.AlignmentFlag.AlignVCenter:
            top += max(0, (inner.height() - height) / 2)
        elif align & Qt.AlignmentFlag.AlignBottom:
            top += max(0, inner.height() - height)
        painter.setPen(self.palette().color(self.foregroundRole()))
        for layout in layouts:
            layout.draw(painter, QPointF(inner.left(), round(top)))
        painter.end()
