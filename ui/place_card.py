"""«Местоположение» in «Браузеры»: what a site gets when it asks where the person is (geo_spoof.py)."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QCompleter, QHBoxLayout, QLabel, QLineEdit, QPushButton

import geo_spoof
from i18n import tr
from interface import Dialog, Select, px
from widgets import Grouped, alert, describe, label, run_task, set_row, wrapped

CHOICES = ("off", "vpn", "own")


class PlaceCard(Grouped):
    def __init__(self, window):
        super().__init__()
        self.owner = window
        self.pick = Select()
        for key, text in zip(CHOICES, (tr("Не подменять", "Don't change"), tr("Город сервера VPN", "VPN server's city"),
                                       tr("Своё место…", "Your own place…"))):
            self.pick.addItem(text, key)
        self.pick.activated.connect(self.choose)
        self.row = set_row(tr("Где ты для сайтов", "Where sites see you"), " ", self.pick)
        self.add(self.row)
        self.help = QPushButton(tr("Как добавить", "How to add"))
        self.help.setCursor(Qt.CursorShape.PointingHandCursor)
        self.help.clicked.connect(self.explain)
        self.extension = set_row(tr("Расширение для Brave, Chrome и Edge", "Extension for Brave, Chrome and Edge"), " ",
                                 self.help)
        self.extension.hide()
        self.add(self.extension)
        for row in (self.row, self.extension):
            row.layout().setContentsMargins(0, px(12), 0, px(12))
        self.show_now()

    def show_now(self):
        import privacy_guard
        data = geo_spoof.settings()
        self.pick.setCurrentIndex(CHOICES.index(data["mode"]))
        name = data.get("name", "")
        describe(self.row, {
            "off": tr("Браузер не скажет сайту, где ты: это закрыто ниже, в «Браузер не выдаёт адрес».",
                      "The browser won't tell a site where you are: “The browser doesn't give away your address” below "
                      "closes it.") if privacy_guard.settings()["browser_guard"] else
            tr("Если разрешишь сайту узнать место, браузер назовёт настоящее: найдёт его по Wi-Fi. VPN тут не поможет.",
               "Let a site see your location and the browser names the real one: it finds it by Wi-Fi. The VPN doesn't "
               "help here."),
            "vpn": tr(f"Сайты видят: {name}. Сменишь сервер — сменится и город.",
                      f"Sites see: {name}. Change the server and the city changes too."),
            "own": tr(f"Сайты видят: {name}.", f"Sites see: {name}."),
        }[data["mode"]])
        self.extension.setVisible(data["mode"] != "off")
        if data["mode"] != "off":
            self.find_extension()

    def find_extension(self):
        def done(found, _error):
            describe(self.extension, tr(f"Стоит в {', '.join(found)}.", f"Added to {', '.join(found)}.") if found else tr(
                "Без него эти браузеры откажутся называть место. Для Firefox расширение не нужно.",
                "Without it these browsers refuse to name a place. Firefox doesn't need it."))
            self.help.setText(tr("Добавить ещё", "Add to another") if found else tr("Как добавить", "How to add"))
        run_task(self.owner, geo_spoof.browsers_with_it, done)

    def choose(self, _index):
        mode, own = self.pick.currentData(), None
        if mode == "own":
            own = ask_place(self.owner)
            if own is None:
                self.show_now()
                return
        elif mode == "off" and geo_spoof.settings()["mode"] == "off":
            return
        self.pick.setEnabled(False)
        describe(self.row, tr("Узнаю город сервера…", "Finding the server's city…") if mode == "vpn" else
                 tr("Меняю настройки браузеров…", "Changing browser settings…"))

        def work():
            return geo_spoof.choose(mode, own, server=geo_spoof.current_server() if mode == "vpn" else "")

        def done(_data, error):
            self.pick.setEnabled(True)
            self.show_now()
            if error:
                alert(self.owner, tr("Местоположение", "Location"), str(error))
        run_task(self.owner, work, done)

    def explain(self):
        try:
            geo_spoof.write_extension()
        except OSError as error:
            alert(self.owner, tr("Местоположение", "Location"), str(error))
            return
        extension_help(self.owner)
        self.find_extension()


def sheet(parent, title, width):
    dialog = Dialog(parent)
    dialog.setWindowTitle(title)
    dialog.setFixedWidth(px(width))
    body = dialog.content()
    body.setContentsMargins(px(28), px(2), px(28), px(24))
    body.setSpacing(px(12))
    body.addWidget(label(title, "sheetTitle"))
    return dialog, body


def extension_help(parent):
    dialog, body = sheet(parent, tr("Как добавить расширение", "How to add the extension"), 520)
    body.addWidget(wrapped(tr(
        "Браузеры не дают программам ставить расширения, поэтому добавь его сам. Это нужно сделать один раз.",
        "Browsers don't let programs add extensions, so add it yourself. You do it once."), "muted"))
    steps = ((tr("Вставь в адресную строку браузера:", "Paste into the browser's address bar:") + " chrome://extensions",
              "chrome://extensions"),
             (tr("Включи «Режим разработчика» справа вверху.", "Turn on “Developer mode” at the top right."), ""),
             (tr("Нажми «Загрузить распакованное расширение» и вставь путь к папке.",
                 "Press “Load unpacked” and paste the folder's path."), str(geo_spoof.FOLDER)))
    for number, (text, copy) in enumerate(steps, 1):
        line = QHBoxLayout()
        line.setSpacing(px(12))
        mark = QLabel(str(number), objectName="setLabel")
        mark.setFixedWidth(px(16))
        line.addWidget(mark, 0, Qt.AlignmentFlag.AlignTop)
        line.addWidget(wrapped(text, "setLabel"), 1)
        if copy:
            button = QPushButton(tr("Скопировать", "Copy"))
            button.clicked.connect(lambda _c=False, value=copy, b=button: (
                QApplication.clipboard().setText(value), b.setText(tr("Скопировано", "Copied"))))
            line.addWidget(button, 0, Qt.AlignmentFlag.AlignTop)
        body.addLayout(line)
    body.addWidget(wrapped(tr(
        "Расширение отвечает сайту вместо браузера и ничего никуда не отправляет. Сменишь место в Яйцегейте — оно "
        "подхватит его за полминуты. После этого обнови страницу сайта.",
        "The extension answers the site instead of the browser and sends nothing anywhere. Change the place in "
        "Yaytsegate and it picks it up within half a minute. Then reload the site's page."), "desc"))
    row = QHBoxLayout()
    row.addStretch()
    ready = QPushButton(tr("Готово", "Done"), objectName="primary")
    ready.clicked.connect(dialog.accept)
    row.addWidget(ready)
    body.addLayout(row)
    dialog.exec()


def ask_place(parent):
    """(name, lat, lon) or None."""
    dialog, body = sheet(parent, tr("Где ты будешь для сайтов", "Where sites will see you"), 440)
    field = QLineEdit()
    field.setPlaceholderText(tr("Берлин или 52.52, 13.40", "Берлин or 52.52, 13.40"))
    names = QCompleter(sorted(geo_spoof.CITIES), field)
    names.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
    field.setCompleter(names)
    body.addWidget(field)
    note = wrapped("", "desc")
    body.addWidget(note)
    row = QHBoxLayout()
    row.addStretch()
    cancel = QPushButton(tr("Отмена", "Cancel"))
    cancel.clicked.connect(dialog.reject)
    ready = QPushButton(tr("Сохранить", "Save"), objectName="primary")
    ready.setDefault(True)
    ready.clicked.connect(dialog.accept)
    row.addWidget(cancel)
    row.addWidget(ready)
    body.addLayout(row)

    def look():
        found = geo_spoof.parse(field.text())
        ready.setEnabled(found is not None)
        note.setText(tr(f"Сайты увидят: {found[0]}.", f"Sites will see: {found[0]}.") if found else tr(
            "Напиши крупный город или координаты. Координаты можно скопировать в Google Картах: правый клик по месту.",
            "Type a big city or coordinates. Copy them in Google Maps: right-click a place."))
    field.textChanged.connect(look)
    look()
    return geo_spoof.parse(field.text()) if dialog.exec() else None
