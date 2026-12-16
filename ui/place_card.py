"""«Местоположение» in «Браузеры»: what a site gets when it asks where the person is (geo_spoof.py)."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QCompleter, QHBoxLayout, QLabel, QLineEdit, QPushButton

import geo_spoof
from i18n import tr
from interface import Dialog, Select, px
from widgets import Grouped, alert, describe, label, run_task, set_row, wrapped

CHOICES = ("off", "vpn", "own")
FAMILY = ("Brave", "Chrome", "Edge", "Vivaldi")       # the browsers that need the helper; Firefox has its own setting


class PlaceCard(Grouped):
    def __init__(self, window):
        super().__init__()
        self.owner = window
        self.pick = Select()
        for key, text in zip(CHOICES, (tr("Не подменять", "Don't change"), tr("Город сервера VPN", "VPN server's city"),
                                       tr("Своё место…", "Your own place…"))):
            self.pick.addItem(text, key)
        self.pick.activated.connect(self.choose)
        self.row = set_row(tr("Подмена геолокации", "Location spoofing"), " ", self.pick)
        self.add(self.row)
        self.help = QPushButton(tr("Добавить", "Add"), objectName="primary")
        self.help.setCursor(Qt.CursorShape.PointingHandCursor)
        self.help.clicked.connect(self.add_extension)
        self.target, self.adding = None, False
        self.extension = set_row(tr("Помощник в браузере", "Browser helper"), " ", self.help)
        self.extension.hide()
        self.add(self.extension)
        for row in (self.row, self.extension):
            row.layout().setContentsMargins(0, px(16), 0, px(16))
        self.show_now()

    def show_now(self):
        import privacy_guard
        data = geo_spoof.settings()
        self.pick.setCurrentIndex(CHOICES.index(data["mode"]))
        name = data.get("name", "")
        describe(self.row, {
            "off": tr("Браузер не скажет сайту, где вы: это закрыто ниже, в «Браузер не выдаёт адрес».",
                      "The browser won't tell a site where you are: “The browser doesn't give away your address” below "
                      "closes it.") if privacy_guard.settings()["browser_guard"] else
            tr("Если разрешите сайту узнать место, браузер назовёт настоящее: найдёт его по Wi-Fi. VPN тут не поможет.",
               "Let a site see your location and the browser names the real one: it finds it by Wi-Fi. The VPN doesn't "
               "help here."),
            "vpn": tr(f"Сайты видят: {name}. Смените сервер — сменится и город.",
                      f"Sites see: {name}. Change the server and the city changes too."),
            "own": tr(f"Сайты видят: {name}.", f"Sites see: {name}."),
        }[data["mode"]])
        self.extension.setVisible(data["mode"] != "off")
        if data["mode"] != "off":
            self.find_extension()

    def find_extension(self):
        if self.adding:
            return

        def look():
            import browser_roles
            return geo_spoof.browsers_with_it(), [item for item in browser_roles.installed() if item[0] in FAMILY]

        def done(result, error):
            if error or self.adding:
                return
            have, browsers = result
            missing = [item for item in browsers if item[0] not in have]
            self.extension.setVisible(bool(browsers) and geo_spoof.settings()["mode"] != "off")
            self.target = missing[0] if missing else None
            self.help.setVisible(self.target is not None)
            ready = tr(f"Работает в {', '.join(have)}. ", f"Works in {', '.join(have)}. ") if have else ""
            if self.target:
                name = self.target[0]
                self.help.setText(tr(f"Добавить в {name}", f"Add to {name}"))
                describe(self.extension, ready + tr(
                    f"Без него {name} не назовёт выбранное место. Яйцегейт сам откроет {name}, добавит помощника и "
                    f"закроет это окно. 10 секунд не трогайте мышь.",
                    f"Without it {name} won't name the chosen place. Yaytsegate opens {name} itself, adds the helper "
                    f"and closes that window. Leave the mouse alone for 10 seconds."))
            else:
                describe(self.extension, ready.strip())
        run_task(self.owner, look, done)

    def add_extension(self):
        if self.target is None or self.adding:
            return
        name, exe = self.target
        self.adding = True
        self.help.setEnabled(False)
        self.help.setText(tr("Добавляем…", "Adding…"))

        def work():
            import extension_setup
            geo_spoof.write_extension()
            extension_setup.add(name, exe, geo_spoof.FOLDER, lambda: name in geo_spoof.browsers_with_it())

        def done(_result, error):
            self.adding = False
            self.help.setEnabled(True)
            if error:
                import diagnostics
                diagnostics.log_error("extension", error)
                extension_help(self.owner, name)
            self.find_extension()
        run_task(self.owner, work, done)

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


def extension_help(parent, name):
    dialog, body = sheet(parent, tr(f"{name}: осталось три шага", f"{name}: three steps left"), 520)
    body.addWidget(wrapped(tr(
        "Яйцегейт не нашёл нужную кнопку: похоже, браузер обновился. Добавьте помощника сами, это нужно сделать один "
        "раз.",
        "Yaytsegate couldn't find the right button: the browser was probably updated. Add the helper yourself, once."),
        "muted"))
    steps = ((tr("Вставьте в адресную строку браузера:", "Paste into the browser's address bar:") + " chrome://extensions",
              "chrome://extensions"),
             (tr("Включите «Режим разработчика» справа вверху.", "Turn on “Developer mode” at the top right."), ""),
             (tr("Нажмите «Загрузить распакованное расширение» и вставьте путь к папке.",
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
        "Расширение отвечает сайту вместо браузера и ничего никуда не отправляет. Смените место в Яйцегейте — оно "
        "подхватит его за полминуты. После этого обновите страницу сайта.",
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
    dialog, body = sheet(parent, tr("Где вы будете для сайтов", "Where sites will see you"), 440)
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
            "Напишите крупный город или координаты. Координаты можно скопировать в Google Картах: правый клик по месту.",
            "Type a big city or coordinates. Copy them in Google Maps: right-click a place."))
    field.textChanged.connect(look)
    look()
    return geo_spoof.parse(field.text()) if dialog.exec() else None
