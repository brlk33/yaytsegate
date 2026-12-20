"""Kill switch in «Подключение»: one switch, for all programs or only for the chosen ones.

The card shows what Windows has in force, not what was clicked: it moves back when the firewall refuses.
"""
import os
from pathlib import Path

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton

from i18n import tr
from interface import C, Switch, px
from ui.busy import Spinner
from ui.shell import Segmented, Short
from widgets import Grouped, alert, confirm, describe, run_task, set_row, wrapped

MODES = ("all", "apps")


def words(status, mode, state, missing=0):
    """(text, is it fine) for what Windows really does now."""
    waiting = tr("Windows ещё не применила правила.", "Windows hasn't applied the rules yet."), False
    if mode == "apps":
        if not state.get("ok") or not {"Domain", "Private", "Public"}.issubset(state.get("profiles") or {}):
            return waiting
        if any(not item.get("enabled") for item in (state.get("profiles") or {}).values()):
            status = "firewall-off"
        elif missing:
            return tr("Не все программы из списка найдены на диске. Ненайденные не закрыты: добавьте их заново.",
                      "Some programs on the list aren't on the disk. Those aren't held: add them again."), False
        elif not state.get("apps_verified") or state.get("skipped") or state.get("damaged"):
            return tr("Правила приложений не подтверждены. Проверьте путь и повторите настройку.",
                      "App rules not confirmed. Check the path and run setup again."), False
        else:
            return tr("Windows подтвердила правила блокировки для выбранных программ.",
                      "Windows confirmed the blocking rules for the selected apps."), True
    if status == "on":
        text = tr("Windows блокирует исходящие соединения по умолчанию. Исключения могут разрешать трафик.",
                  "Windows blocks outbound traffic by default. Exceptions may allow traffic.")
        muted = state.get("muted") or []
        if muted:
            names = ", ".join(f"«{name}»" for name in muted[:3])
            rest = tr(f" и ещё {len(muted) - 3}", f" and {len(muted) - 3} more") if len(muted) > 3 else ""
            text += tr(f" Чтобы блокировка не пропускала лишнее, Яйцегейт отключил чужие правила брандмауэра: "
                       f"{names}{rest}. Выключите kill switch — он включит их обратно.",
                       f" So that nothing slips past the block, Yaytsegate turned off other firewall rules: "
                       f"{names}{rest}. Turn the kill switch off and it turns them back on.")
        return text, True
    if status == "firewall-off":
        return tr("Не работает: брандмауэр Windows выключен или его заменила другая программа. Включите его.",
                  "Not working: Windows Firewall is off or another program replaced it. Turn it on."), False
    if status == "overridden":
        return tr("Не работает: политика компьютера разрешает всем программам выходить в интернет. Её меняет "
                  "администратор.", "Not working: a policy of this computer lets every program online. An administrator "
                  "can change it."), False
    if status == "conflict":
        names = ", ".join(f"«{name}»" for name in (state.get("conflicts") or [])[:3])
        return tr(f"Не работает: правило {names} пускает в интернет всех. Яйцегейт не смог его отключить: правило "
                  "задал администратор компьютера.",
                  f"Not working: the rule {names} lets everyone online. Yaytsegate couldn't turn it off: the "
                  "computer's administrator set it."), False
    return waiting


PROBES = {
    "blocked": ("Проверил: мимо VPN выйти не удалось.", "Checked: there is no way around the VPN."),
    "vpn": ("Проверил: соединение ушло через VPN.", "Checked: the connection went through the VPN."),
    "open": ("Проверил: соединение прошло мимо VPN. Блокировка не работает.",
             "Checked: a connection went around the VPN. The block isn't working."),
}


class KillCard(Grouped):
    def __init__(self, window):
        super().__init__()
        self.owner = window
        self.busy = False
        self.mode, self.choice, self.apps = "off", "all", []
        self.kill = {}
        self.switch = Switch()
        self.switch.clicked.connect(self.toggle)
        self.row = set_row(tr("Закрыть интернет, если VPN пропал", "Close the internet if the VPN drops"), " ",
                           self.switch)
        self.add_row(self.row)
        self.parts = Segmented([tr("Все программы", "All programs"), tr("Выбранные", "Chosen")])
        self.parts.fit(px(212))
        self.parts.changed.connect(self.change_mode)
        self.add_row(set_row(tr("Кому закрывать", "Who is held"), "", self.parts))
        self.lines = []                              # the chosen programs and «Добавить», above the state
        self.state = wrapped("", "desc")
        self.wait = Spinner(px(16))
        self.wait.hide()
        self.state_row = QFrame()
        line = QHBoxLayout(self.state_row)
        line.setSpacing(px(10))
        line.addWidget(self.wait, 0, Qt.AlignmentFlag.AlignTop)
        line.addWidget(self.state, 1)
        self.state_row.hide()
        self.add_row(self.state_row)
        line.setContentsMargins(0, px(4), 0, px(10))
        self.check = QPushButton(tr("Проверить", "Check"))
        self.check.setCursor(Qt.CursorShape.PointingHandCursor)
        self.check.clicked.connect(self.probe)
        self.check_row = set_row(tr("Проверить блокировку", "Check the block"), tr(
            "Яйцегейт попробует выйти в интернет мимо VPN.", "Yaytsegate tries to go online around the VPN."), self.check)
        self.add_row(self.check_row)
        self.fill()
        self.say()

    def add_row(self, widget, index=None):
        if widget.layout() is not None:
            widget.layout().setContentsMargins(0, px(16), 0, px(16))
        self.column.insertWidget(self.column.count() if index is None else index, widget)

    # -------------------------------------------------------------- what is shown

    def show_data(self, strict, kill):
        """A fresh snapshot. While a change is being applied, the card keeps what the person chose."""
        import strict_gate
        if self.busy:
            return
        self.kill = kill or {}
        mode, apps = strict_gate.kill_mode(strict), strict_gate.kill_apps(strict)
        choice = mode if mode != "off" else "apps" if strict.get("kill_mode") == "apps" else "all"
        if (mode, apps, choice) != (self.mode, self.apps, self.choice):
            self.mode, self.apps, self.choice = mode, apps, choice
            self.fill()
        self.say()

    def fill(self):
        self.switch.setChecked(self.mode != "off")
        self.parts.set_current(MODES.index(self.choice))
        for item in self.lines:
            self.column.removeWidget(item)
            item.hide()
            item.deleteLater()
        self.lines = []
        if self.choice == "apps":
            self.lines = [self.app_line(app) for app in self.apps]
            add = QPushButton(tr("Добавить", "Add"))
            add.setCursor(Qt.CursorShape.PointingHandCursor)
            add.clicked.connect(lambda: self.add())
            self.lines.append(set_row(tr("Ещё одна программа", "One more program") if self.apps else
                                         tr("Программ в списке нет", "No programs on the list"), "", add))
            at = self.column.indexOf(self.state_row)
            for index, line in enumerate(self.lines):
                self.add_row(line, at + index)
        describe(self.row, tr(
            "В интернет выходит только VPN. Нет VPN — нет интернета ни у одной программы. Работает, даже когда "
            "Яйцегейт закрыт.",
            "Only the VPN reaches the internet. No VPN, no internet for any program. Works even with Yaytsegate closed.")
            if self.choice == "all" else tr(
            "Выбранные программы выходят в интернет только через VPN. Остальные работают как обычно.",
            "The chosen programs go online only through the VPN. The rest work as usual."))

    def app_line(self, app):
        line = QFrame(objectName="setRow")
        box = QHBoxLayout(line)
        box.setSpacing(px(12))
        picture = QLabel()
        picture.setFixedSize(px(24), px(24))
        image = self.owner.program_picture(app["exe"])
        if image is not None:
            picture.setPixmap(QIcon(image).pixmap(QSize(px(24), px(24))))
        box.addWidget(picture)
        there = Path(app["exe"]).is_file()
        name = Short(app["name"] if there else tr(f"{app['name']} — файл не найден", f"{app['name']} — file not found"),
                     objectName="setLabel")
        name.setToolTip(app["exe"])
        box.addWidget(name, 1)
        drop = QPushButton(tr("Убрать", "Remove"), objectName="quiet")
        drop.setCursor(Qt.CursorShape.PointingHandCursor)
        drop.clicked.connect(lambda _c=False, exe=app["exe"]: self.remove(exe))
        box.addWidget(drop)
        return line

    def say(self, probe=None):
        self.check_row.setVisible(self.mode == "all")
        if self.busy:
            return
        if self.mode == "off":
            self.state_row.hide()
            return
        missing = sum(not Path(app["exe"]).is_file() for app in self.apps)
        text, fine = words(self.kill.get("status", "unknown"), self.mode, self.kill.get("state") or {}, missing)
        if probe:
            text, fine = text + " " + tr(*PROBES[probe]), fine and probe != "open"
        self.tell(text, fine)

    def tell(self, text, fine=True):
        self.state.setStyleSheet("" if fine else f"color: {C['orange']};")
        self.state.setText(text)
        self.wait.setVisible(self.busy)
        self.state_row.show()

    # -------------------------------------------------------------- what the person does

    def toggle(self, on):
        if self.busy:
            self.switch.setChecked(not on)
        elif not on:
            self.apply("off")
        elif self.choice == "apps":
            if self.apps:
                self.apply("apps")
            elif not self.add(turn_on=True):
                self.switch.setChecked(False)
        elif self.agree():
            self.apply("all")
        else:
            self.switch.setChecked(False)

    def agree(self):
        return confirm(self.owner, "Kill switch", tr("Закрыть интернет всем, кроме VPN?",
                                                      "Close the internet to everything but the VPN?"), tr(
            "Браузер и программы будут выходить в интернет через VPN. Выключите VPN сами или он оборвётся — интернета "
            "не будет, пока VPN не вернётся.\n\nБез TUN не будет интернета у игр, консоли и других программ, которые "
            "не умеют работать через прокси. Принтер и домашняя сеть продолжат работать.\n\nВернуть интернет "
            "можно в любой момент: значок Яйцегейта возле часов → «Вернуть интернет».",
            "The browser and programs will go online through the VPN. If you turn the VPN off or it drops, there is no "
            "internet until the VPN is back.\n\nWithout TUN, games, the console and other programs that can't use a "
            "proxy stay offline. The printer and home network keep working.\n\nYou can bring the internet back at any "
            "moment: Yaytsegate's icon by the clock → “Restore internet”."), action=tr("Включить", "Turn on"))

    def change_mode(self, index):
        choice = MODES[index]
        if self.busy or choice == self.choice:
            self.parts.set_current(MODES.index(self.choice))
        elif self.mode == "off":                     # only which list is shown; nothing is switched on
            self.choice = choice
            self.owner.store_strict(kill_mode=choice)
            self.fill()
        elif choice == "apps" and not self.apps:
            if not self.add(turn_on=True):
                self.parts.set_current(MODES.index(self.choice))
        elif choice == "apps" or self.agree():
            self.choice = choice
            self.apply(choice)
        else:
            self.parts.set_current(MODES.index(self.choice))

    def add(self, turn_on=False):
        """Ask for a program. Returns True when one was added."""
        import firewall
        import neighbors
        if self.busy:
            return False
        found = self.owner.pick_program(tr("Какую программу закрывать без VPN", "Which program to hold without the VPN"))
        if not found:
            return False
        name, exe = found
        key = os.path.normcase(exe)
        if key in {os.path.normcase(path) for path in firewall.vpn_programs() + firewall.own_programs()}:
            alert(self.owner, "Kill switch", tr("Это программа VPN. Если закрыть интернет ей, VPN не подключится.",
                                                "This is the VPN app. Without internet it can't connect."))
            return False
        if any(os.path.normcase(app["exe"]) == key for app in self.apps):
            return False
        if neighbors.bypassed(exe, neighbors.bypass_apps()):
            alert(self.owner, "Kill switch", tr(
                f"«{name}» ходит мимо VPN: так выбрано в «Других сетевых программах». Поставьте там «Работать поверх» и "
                "добавьте программу ещё раз.",
                f"“{name}” goes around the VPN: that's chosen under “Other network apps”. Set “Take priority” there and "
                "add the program again."))
            return False
        apps = sorted([*self.apps, {"name": name, "exe": exe}], key=lambda app: app["name"].casefold())
        if turn_on:
            self.choice = "apps"
        self.store(apps, "apps" if turn_on or self.mode == "apps" else None)
        return True

    def remove(self, exe):
        if not self.busy:
            apps = [app for app in self.apps if app["exe"] != exe]
            self.store(apps, None if self.mode != "apps" else "apps" if apps else "off")

    def store(self, apps, mode):
        self.apps = apps
        if mode is None:
            self.owner.store_strict(kill_apps=apps)
            self.fill()
        else:
            self.apply(mode, apps)

    def apply(self, mode, apps=None):
        import firewall
        import strict_gate
        self.mode = mode
        self.fill()
        self.busy = True
        parts = (self.switch, self.parts, self.check, *self.lines)
        for item in parts:
            item.setEnabled(False)
        self.tell(tr("Меняю правила брандмауэра и проверяю, работает ли VPN. До 20 секунд…",
                     "Changing the firewall rules and checking that the VPN works. Up to 20 seconds…"))

        def done(_status, error):
            self.busy = False
            for item in parts:
                item.setEnabled(True)
            self.owner.snapshot.firewall_checked = 0
            self.show_data(strict_gate.settings(), {"requested": firewall.kill_requested(),
                                                    "status": firewall.kill_status(), "state": firewall.last_state()})
            self.owner.snapshot.refresh()
            if error:
                alert(self.owner, "Kill switch", str(error))
            elif mode == "all":
                self.probe()
        run_task(self.owner, lambda: firewall.set_kill(mode, apps), done, busy=self.switch)

    def probe(self):
        import firewall
        self.check.setEnabled(False)

        def done(result, error):
            self.check.setEnabled(not self.busy)
            self.kill = {"status": firewall.kill_status(), "state": firewall.last_state()}
            self.say(None if error else result)
        run_task(self.owner, firewall.probe_direct, done, busy=self.check)
