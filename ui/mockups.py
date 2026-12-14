"""Concept mockups of the redesign with TEST data (docs/design/CONCEPT.md), for review before the real pages move.

Run: python -m ui.mockups OUT_DIR  — renders every screen in both themes offscreen.
"""
import sys

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QPainter
from PySide6.QtWidgets import QApplication, QGridLayout, QHBoxLayout, QScrollArea, QVBoxLayout, QWidget

from ui import tokens
from ui.components import (Badge, Button, EggArt, Group, RouteDiagram, Row, Segmented, Sidebar, StatTile, Surface,
                           Switch, Text, page_header)
from ui.tokens import CONTENT_MAX, SPACE, color

NAV = [("Сводка", "summary", "butter", ""), ("Интернет", "globe", "sky", ""), ("Программы", "apps", "lavender", "48"),
       ("Windows", "windows", "mint", "3"), ("Отправка", "send", "peach", ""), ("История", "history", "stone", "")]


def page(build):
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setFrameShape(QScrollArea.Shape.NoFrame)
    scroll.setStyleSheet(f"QScrollArea {{ background: {color('canvas')}; border: none; }}")
    inner = QWidget()
    inner.setStyleSheet(f"background: {color('canvas')};")
    outer = QHBoxLayout(inner)
    outer.setContentsMargins(SPACE[8], SPACE[7], SPACE[8], SPACE[8])
    column_box = QWidget()
    column_box.setMaximumWidth(CONTENT_MAX)
    column = QVBoxLayout(column_box)
    column.setContentsMargins(0, 0, 0, 0)
    column.setSpacing(SPACE[6])
    build(column)
    column.addStretch()
    outer.addStretch()
    outer.addWidget(column_box, 100)
    outer.addStretch()
    scroll.setWidget(inner)
    return scroll


def summary(column, problems=True):
    column.addWidget(page_header("Сводка", "Как защищены интернет, программы и Windows на этом компьютере"))
    hero = Surface("hero")
    line = QHBoxLayout(hero)
    line.setContentsMargins(SPACE[7], SPACE[6], SPACE[7], SPACE[6])
    line.setSpacing(SPACE[7])
    line.addWidget(EggArt("worried" if problems else "happy", 116))
    text = QVBoxLayout()
    text.setSpacing(SPACE[2])
    text.addStretch()
    text.addWidget(Badge("Защита работает", "ok"))
    text.addWidget(Text("Можно улучшить 3 настройки" if problems else "Всё в порядке", "title"))
    text.addWidget(Text("VPN подключён, трекеры блокируются. Последняя проверка сегодня в 13:40 — нашлось "
                        "три необязательных улучшения." if problems else
                        "VPN подключён, трекеры блокируются. Последняя проверка сегодня в 13:40.", "body", "text2",
                        wrap=True))
    actions = QHBoxLayout()
    actions.setSpacing(SPACE[2])
    actions.addWidget(Button("Проверить снова", "primary", "large", icon="sparkles"))
    actions.addWidget(Button("Что проверяется", "plain", "large"))
    actions.addStretch()
    text.addSpacing(SPACE[2])
    text.addLayout(actions)
    text.addStretch()
    line.addLayout(text, 1)
    column.addWidget(hero)
    grid = QGridLayout()
    grid.setSpacing(SPACE[4])
    tiles = [("Интернет", "Нидерланды", "VPN · 42 мс · строгий режим", "globe", "sky", None),
             ("Программы", "48", "проверено · у 6 найдены сведения о компьютере", "apps", "lavender", None),
             ("Windows", "3", "можно улучшить: реклама, фон, камера", "windows", "mint", "attention"),
             ("Место", "4,2 ГБ", "можно освободить без потери данных", "drive", "peach", None)]
    for index, tile in enumerate(tiles):
        grid.addWidget(StatTile(*tile), index // 2, index % 2)
    column.addLayout(grid)
    column.addWidget(Group("Рекомендации", [
        Row("Рекламный идентификатор Windows", "Программы получают общий номер этого компьютера для рекламы",
            "tracker", "rose", Button("Выключить")),
        Row("Автозагрузка из «Загрузок»", "Updater запускается вместе с Windows из временной папки",
            "bolt", "butter", Button("Посмотреть")),
        Row("Доступ к камере", "Открыт для 4 программ, пользовалась одна", "eye", "sky", Button("Настроить")),
    ], "Всё, что изменяется здесь, можно вернуть на странице «История»."))


def internet(column):
    column.addWidget(page_header("Интернет", "VPN, сайты по правилам и защита от утечек"))
    hero = Surface("hero")
    body = QVBoxLayout(hero)
    body.setContentsMargins(SPACE[7], SPACE[6], SPACE[7], SPACE[6])
    body.setSpacing(SPACE[4])
    top = QHBoxLayout()
    left = QVBoxLayout()
    left.setSpacing(SPACE[1])
    left.addWidget(Badge("Подключено", "ok"))
    left.addWidget(Text("Сайты видят Нидерланды", "title"))
    left.addWidget(Text("Твой настоящий адрес скрыт · сервер Amsterdam-2 · 42 мс", "body", "text2"))
    top.addLayout(left, 1)
    top.addWidget(Button("Отключить", "secondary", "large", icon="power"), 0, Qt.AlignmentFlag.AlignTop)
    body.addLayout(top)
    body.addWidget(RouteDiagram("Нидерланды", "connected"))
    column.addWidget(hero)
    tabs = QHBoxLayout()
    tabs.addWidget(Segmented(["Серверы", "Сайты и программы", "Защита"], 2))
    tabs.addStretch()
    column.addLayout(tabs)
    column.addWidget(Group("Если VPN пропадёт", [
        Row("Без VPN — без интернета", "Браузеры и программы через Яйцегейт не выйдут в сеть", "shield", "sky",
            Switch(True)),
        Row("Для всех программ", "Брандмауэр Windows закроет и консоль, и игры. Действует с запуска Windows",
            "lock", "mint", Switch(True)),
    ], "Проверено сейчас: прямое соединение мимо VPN не прошло."))
    column.addWidget(Group("Утечки", [
        Row("Проверка утечек", "Адрес, часовой пояс, WebRTC, IPv6, DNS и консольные программы", "search", "lavender",
            Button("Проверить"), ),
        Row("Защита браузеров", "WebRTC и QUIC только через VPN, геолокация закрыта", "globe", "peach",
            Badge("Включена", "ok")),
    ]))


class Window(QWidget):
    def __init__(self, screen="summary"):
        super().__init__()
        self.setStyleSheet(f"background: {color('canvas')};")
        line = QHBoxLayout(self)
        line.setContentsMargins(0, 0, 0, 0)
        line.setSpacing(0)
        side = Sidebar(NAV, [("Настройки", "settings", "stone")])
        line.addWidget(side)
        builders = {"summary": summary, "summary-ok": lambda c: summary(c, False), "internet": internet}
        line.addWidget(page(builders[screen]), 1)
        side.items[{"summary": 0, "summary-ok": 0, "internet": 1}[screen]].setChecked(True)


def render(out, width=1120, height=780):
    import pathlib
    import time
    app = QApplication.instance() or QApplication(sys.argv)
    for theme in ("light", "dark"):
        tokens.use(theme)
        for screen in ("summary", "summary-ok", "internet"):
            window = Window(screen)
            window.resize(width, height)
            window.show()
            for _ in range(10):
                app.processEvents()
                time.sleep(0.02)
            image = window.grab()
            painter = QPainter(image)
            f = QFont()
            f.setPixelSize(12)
            painter.setFont(f)
            painter.fillRect(image.width() - 300, image.height() - 26, 294, 20, QColor(200, 40, 40, 200))
            painter.setPen(QColor("white"))
            painter.drawText(image.width() - 294, image.height() - 11, f"МАКЕТ · ТЕСТОВЫЕ ДАННЫЕ · {theme}")
            painter.end()
            image.save(str(pathlib.Path(out) / f"concept-{screen}-{theme}.png"))
            window.close()


if __name__ == "__main__":
    render(sys.argv[1] if len(sys.argv) > 1 else ".")
