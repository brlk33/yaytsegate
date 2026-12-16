"""«Настроить»: the list of what will be done, each item with a tick. Nothing happens until «Настроить» is pressed.

The sheet only asks. The window does the work (settings_app.Window.run_setup) and shows every step on Home.
"""
from PySide6.QtCore import QRectF, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QCheckBox, QDialog, QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout

from i18n import tr
from interface import C, Dialog, px
from ui import icons, motion
from ui.text import Paragraph

NEEDS_WINDOWS = ("firewall", "vpnstart", "tun")     # these change Windows for everyone: administrator rights


def items(v2rayn):
    """[(key, title, why)] in the order the window does them."""
    found = [
        ("autostart", tr("Запускать Яйцегейт вместе с Windows", "Start Yaytsegate with Windows"),
         tr("Яйцегейт работает без окна и открывает сайты так, как указано в списке. Пока он выключен, список не "
            "действует.",
            "Yaytsegate works without a window and opens sites the way your list says. While it's off, the list "
            "doesn't apply.")),
        ("firewall", tr("Разрешить Яйцегейту менять брандмауэр", "Let Yaytsegate change the firewall"),
         tr("Понадобится для kill switch и настроек браузеров. Сейчас ничего не закроется.",
            "Needed for the kill switch and browser settings. Nothing is closed now.")),
    ]
    if v2rayn:
        found += [
            ("vpnstart", tr("Запускать v2rayN вместе с Windows", "Start v2rayN with Windows"),
             tr("VPN заработает сразу, как включится компьютер. Окно не появится, сервер останется прежним.",
                "Turn on the computer and the VPN is already working. No window appears and the server stays the "
                "same.")),
            ("tun", tr("Пустить через VPN все программы", "Send every program through the VPN"),
             tr("Сейчас через VPN идут только браузеры и программы с прокси. TUN отправит туда и игры, и консоль. "
                "v2rayN перезапустится, поэтому интернет на несколько секунд пропадёт.",
                "Now only browsers and programs with a proxy use the VPN. TUN sends games and the console there too. "
                "v2rayN restarts, so the internet goes away for a few seconds.")),
        ]
    found.append(("browsers", tr("Подобрать браузеры", "Choose browsers"),
                  tr("Один для почты и соцсетей, второй для приватного. Вы выберете, Яйцегейт скачает и настроит.",
                     "One for mail and social networks, another for private things. You choose, Yaytsegate downloads and "
                     "sets them up.")))
    found.append(("leaks", tr("Закрыть утечки", "Close the leaks"),
                  tr("Браузер не выдаст ваш адрес через видеозвонок, провайдер не увидит названия сайтов, а Windows "
                     "перестанет отправлять в Microsoft то, что вы печатаете и говорите.",
                     "The browser won't give your address away through a video call, your provider won't see site "
                     "names, and Windows stops sending Microsoft what you type and say.")))
    found.append(("clock", tr("Переводить часы под страну VPN", "Move the clock to the VPN country"),
                  tr("По часам сайт замечает VPN. Пока открыты сайты из списка, часы компьютера покажут время сервера. "
                     "Ваше время останется на панели задач.",
                     "A site notices a VPN by the clock. While sites from your list are open the computer shows the "
                     "server's time. Your own time stays on the taskbar.")))
    found.append(("check", tr("Проверить, что всё работает", "Check that everything works"),
                  tr("Узнать, отвечает ли сервер и какой адрес видят сайты.",
                     "Find out whether the server answers and which address sites see.")))
    return found


class Tick(QCheckBox):
    """A round tick that fills and draws itself in 180 ms."""

    def __init__(self):
        super().__init__()
        self.amount = 0.0
        self.setFixedSize(px(22), px(22))
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggled.connect(lambda on: motion.tween(self, self.amount, 1.0 if on else 0.0, 180, self._move))

    def settle(self, on):
        self.blockSignals(True)
        self.setChecked(on)
        self.blockSignals(False)
        self._move(1.0 if on else 0.0)

    def _move(self, value):
        self.amount = float(value)
        self.update()

    def hitButton(self, pos):
        return self.rect().contains(pos)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect()).adjusted(1.5, 1.5, -1.5, -1.5)
        p.setPen(QPen(QColor(C["blue"] if self.hasFocus() else C["text3"]), 1.5))
        p.drawEllipse(r)
        if self.amount > 0:
            p.setOpacity(self.amount)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(C["blue"]))
            p.drawEllipse(r.adjusted(-.7, -.7, .7, .7))
            side = r.width() * .24 + (1 - self.amount) * r.width() * .16
            icons.paint(p, "check", r.adjusted(side, side, -side, -side), "#FFFFFF", 2.6)


class Choice(QFrame):
    """One thing that will be done. The whole row is the target of the click."""
    changed = Signal(str, bool)

    def __init__(self, key, title, why):
        super().__init__(objectName="setRow")
        self.key = key
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        line = QHBoxLayout(self)
        line.setContentsMargins(0, px(15), 0, px(15))
        line.setSpacing(px(14))
        self.tick = Tick()
        self.tick.setAccessibleName(title)
        self.tick.setAccessibleDescription(why)
        self.tick.toggled.connect(lambda on: self.changed.emit(self.key, on))
        line.addWidget(self.tick, 0, Qt.AlignmentFlag.AlignTop)
        words = QVBoxLayout()
        words.setSpacing(px(4))
        head = QHBoxLayout()
        head.setSpacing(px(10))
        name = Paragraph(title, objectName="setLabel")
        name.setWordWrap(True)
        head.addWidget(name, 1)
        self.ready = QLabel(tr("Уже включено", "Already on"), objectName="desc")
        self.ready.setStyleSheet(f"color: {C['green']};")
        keep = self.ready.sizePolicy()
        keep.setRetainSizeWhenHidden(True)       # the line doesn't jump when the answer arrives
        self.ready.setSizePolicy(keep)
        self.ready.hide()
        head.addWidget(self.ready, 0, Qt.AlignmentFlag.AlignTop)
        words.addLayout(head)
        note = Paragraph(why, objectName="desc")
        note.setWordWrap(True)
        words.addWidget(note)
        line.addLayout(words, 1)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.tick.toggle()


class SetupSheet(Dialog):
    """The choice is in `chosen()` after exec() returns Accepted."""

    def __init__(self, parent, entries, declined=()):
        super().__init__(parent)
        self.setWindowTitle(tr("Настройка", "Setup"))
        self.setMinimumWidth(px(420))
        self.resize(px(540), 0)
        body = self.content()
        body.setContentsMargins(px(30), 0, px(30), px(6))
        body.setSpacing(0)
        title = QLabel(tr("Что настроить", "What to set up"), objectName="sheetTitle")
        body.addWidget(title)
        body.addSpacing(px(6))
        lead = Paragraph(tr("Снимите галочки с того, что не нужно. Поменять решение можно потом в настройках.",
                         "Untick what you don't need. You can change your mind later in Settings."),
                      objectName="pageSub")
        lead.setWordWrap(True)
        body.addWidget(lead)
        body.addSpacing(px(14))
        self.rows = {}
        for number, (key, name, why) in enumerate(entries):
            if number:
                line = QFrame()
                line.setFixedHeight(1)
                line.setStyleSheet(f"background: {C['border']}; margin-left: {px(36)}px;")
                body.addWidget(line)
            row = Choice(key, name, why)
            row.tick.settle(key not in declined)
            row.changed.connect(self.follow)
            self.rows[key] = row
            body.addWidget(row)
        body.addSpacing(px(14))
        self.prompt = Paragraph(objectName="desc")
        self.prompt.setWordWrap(True)
        body.addWidget(self.prompt)
        line = QHBoxLayout()
        line.setContentsMargins(px(30), px(14), px(30), px(24))
        line.setSpacing(px(8))
        line.addStretch()
        cancel = QPushButton(tr("Отмена", "Cancel"))
        cancel.clicked.connect(self.reject)
        self.go = QPushButton(tr("Настроить", "Set up"), objectName="primary")
        self.go.setDefault(True)
        self.go.clicked.connect(self.accept)
        line.addWidget(cancel)
        line.addWidget(self.go)
        self.footer(line)
        self.done_already = set()
        self.say()

    def chosen(self):
        return {key for key, row in self.rows.items() if row.tick.isChecked()}

    def follow(self, key, on):
        """TUN needs administrator rights, and v2rayN gets them from its start task: one goes with the other."""
        if key == "tun" and on and "vpnstart" in self.rows:
            self.rows["vpnstart"].tick.setChecked(True)
        if key == "vpnstart" and not on and "tun" in self.rows:
            self.rows["tun"].tick.setChecked(False)
        self.say()

    def show_ready(self, keys):
        """Facts read in the background: these are in place already."""
        self.done_already = set(keys)
        for key in self.done_already & set(self.rows):
            row = self.rows[key]
            row.ready.show()
            motion.fade_in(row.ready)
        self.say()

    def say(self):
        chosen = self.chosen()
        self.go.setEnabled(bool(chosen))
        asks = chosen & set(NEEDS_WINDOWS) - self.done_already
        self.prompt.setText(
            tr("Windows один раз спросит разрешение. Нажмите «Да».", "Windows asks for permission once. Press “Yes”.")
            if asks else tr("Отметьте хотя бы один пункт.", "Tick at least one item.") if not chosen else
            tr("Разрешение Windows не понадобится.", "No Windows permission is needed."))


def ask(parent, entries, declined=(), ready=None):
    """The chosen keys, or None for «Отмена». ready(sheet): a hook that reads the facts in the background."""
    sheet = SetupSheet(parent, entries, declined)
    if ready is not None:
        ready(sheet)
    return sheet.chosen() if sheet.exec() == QDialog.DialogCode.Accepted else None
