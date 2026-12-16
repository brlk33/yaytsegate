"""«?»: a small round button next to a word that may be unclear; a click shows a short plain explanation in a
soft popover under it (like macOS help tags). One click elsewhere or Esc closes it."""
from PySide6.QtCore import QPoint, QEasingCurve, QSize, Qt
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QFrame, QGraphicsDropShadowEffect, QLabel, QPushButton, QVBoxLayout

from interface import C, px
from ui.clock import Motion
from ui.text import Paragraph


class HelpTip(QFrame):
    def __init__(self, title, text, parent=None):
        super().__init__(parent, Qt.WindowType.Popup | Qt.WindowType.FramelessWindowHint |
                         Qt.WindowType.NoDropShadowWindowHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(px(12), px(8), px(12), px(16))
        card = QFrame(self, objectName="helpCard")
        card.setStyleSheet(f"QFrame#helpCard {{ background: {C['surface']}; border: 1px solid {C['line2']};"
                           f" border-radius: {px(12)}px; }}")
        shadow = QGraphicsDropShadowEffect(card)
        shadow.setBlurRadius(px(28))
        shadow.setOffset(0, px(6))
        shadow.setColor(QColor(0, 0, 0, 40))
        card.setGraphicsEffect(shadow)
        box = QVBoxLayout(card)
        box.setContentsMargins(px(14), px(16), px(14), px(17))
        box.setSpacing(px(4))
        if title:
            head = QLabel(title, card)
            head.setStyleSheet(f"font-size: 13.5px; font-weight: 600; color: {C['text']}; background: transparent;")
            box.addWidget(head)
        body = Paragraph(text, card)
        body.setWordWrap(True)
        body.setStyleSheet(f"font-size: 13px; color: {C['text2']}; background: transparent;")
        body.setFixedWidth(px(280))
        box.addWidget(body)
        outer.addWidget(card)

    def show_under(self, anchor):
        self.adjustSize()
        point = anchor.mapToGlobal(QPoint(anchor.width() // 2, anchor.height()))
        screen = anchor.screen().availableGeometry()
        x = min(max(screen.left() + 4, point.x() - self.width() // 2), screen.right() - self.width() - 4)
        y = point.y() - px(2)
        if y + self.height() > screen.bottom():
            y = anchor.mapToGlobal(QPoint(0, 0)).y() - self.height() + px(8)
        self.move(x, y)
        self.setWindowOpacity(0.0)
        self.show()
        fade = Motion(self, b"windowOpacity", self)
        fade.setDuration(140)
        fade.setStartValue(0.0)
        fade.setEndValue(1.0)
        fade.setEasingCurve(QEasingCurve.Type.OutCubic)
        fade.start()


class HelpButton(QPushButton):
    """The «?» itself: 18 px, a thin ring, darker on hover."""

    def __init__(self, text, title="", parent=None):
        super().__init__(parent)
        self.text_, self.title = text, title
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedSize(px(18), px(18))
        self.setStyleSheet("QPushButton { border: none; background: transparent; padding: 0; margin: 0;"
                           " min-height: 0; min-width: 0; }")
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.setAccessibleName(title or "?")
        self.setToolTip("")
        self.clicked.connect(self.explain)

    def sizeHint(self):
        return QSize(px(18), px(18))

    def explain(self):
        HelpTip(self.title, self.text_, self.window()).show_under(self)

    def paintEvent(self, _event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        color = QColor(C["text2"] if self.underMouse() else C["text3"])
        painter.setPen(QPen(color, 1.2))
        painter.drawEllipse(self.rect().adjusted(1, 1, -1, -1))
        font = painter.font()
        font.setPixelSize(px(11))
        font.setWeight(font.Weight.DemiBold)
        painter.setFont(font)
        painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "?")

    def enterEvent(self, event):
        super().enterEvent(event)
        self.update()

    def leaveEvent(self, event):
        super().leaveEvent(event)
        self.update()
