"""The Summary page (spec item 97): the state at a glance, one main action, real numbers and what to improve.

Hero: the egg in its mask, a status badge in words, one sentence and the main "Check" action.
Tiles: four real numbers (protections on, apps checked, Windows improvements, space to free) that count to new values.
Protections: grouped rows by area with a state word and a one-click fix. Recommendations for the VPN below.
Rows are built once and then only updated, so the live refresh every couple of seconds moves nothing under the mouse.
"""
from urllib.parse import quote

from PySide6.QtCore import QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import QFrame, QGridLayout, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

import protection_status
from i18n import tr
from interface import C, Waves, fonts, px
from ui import icons, motion, tokens
from ui.components import Badge, EggArt, color_q
from widgets import Grouped, label, wrapped

STATUS = {"on": "ok", "off": None, "warn": "attention", "info": "accent"}
SYMBOLS = {"server": "server", "power": "power", "shield": "shield", "lock": "lock", "wall": "shield",
           "plug": "bolt", "globe": "globe", "egg": "eye", "block": "tracker", "link": "link", "windows": "windows"}
GROUPS = {"vpn": (("VPN", "VPN"), "sky"), "guard": (("Защита от утечек", "Leak protection"), "mint"),
          "browser": (("Браузеры", "Browsers"), "peach"), "windows": (("Windows", "Windows"), "lavender")}


def state_word(state):
    return {"on": tr("Включено", "On"), "off": tr("Выключено", "Off"), "warn": tr("Внимание", "Check"),
            "info": tr("Сведения", "Info")}[state]


def size_text(size):
    for unit, step in ((tr("ГБ", "GB"), 1 << 30), (tr("МБ", "MB"), 1 << 20)):
        if size >= step:
            return f"{size / step:.1f}".replace(".", tr(",", ".")) + " " + unit
    return tr("0 МБ", "0 MB")


class Plate(QWidget):
    """A symbol on a soft pastel square: the category of a row or tile."""

    def __init__(self, symbol, tint, side=30):
        super().__init__()
        self.symbol, self.tint = symbol, tint
        self.setFixedSize(px(side), px(side))

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        back, ink = tokens.THEME.tint(self.tint)
        r = QRectF(self.rect())
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(back))
        p.drawRoundedRect(r, r.width() * 0.3, r.width() * 0.3)
        icons.paint(p, SYMBOLS.get(self.symbol, self.symbol), r.adjusted(r.width() * .22, r.width() * .22,
                                                                          -r.width() * .22, -r.width() * .22), ink, 1.8)
        p.end()


class StateBadge(Badge):
    """Badge whose word and colour follow a protection state; "off" stays neutral grey, never red."""

    def __init__(self):
        super().__init__("", "ok")
        self.state = None

    def set_state(self, state, text):
        if (state, text) == (self.state, self.text):
            return
        changed = self.state is not None
        self.state, self.text = state, text
        self.status = STATUS[state] or "neutral"
        self.fit()
        self.update()
        if changed:
            motion.fade_in(self, duration=tokens.MOTION["expand"])

    def paintEvent(self, event):
        if self.status != "neutral":
            return super().paintEvent(event)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(color_q("selected"))
        p.drawRoundedRect(QRectF(self.rect()), self.height() / 2, self.height() / 2)
        p.setBrush(color_q("text3"))
        p.drawEllipse(QRectF(px(7.5), self.height() / 2 - px(3.5), px(7), px(7)))
        p.setPen(color_q("text2"))
        p.setFont(self.label_font)
        p.drawText(QRectF(px(19), 0, self.width() - px(19), self.height()), Qt.AlignmentFlag.AlignVCenter, self.text)


class ProtectionRow(QFrame):
    """One protection: category plate, name, what it means now, its state in words and a fix when it's off."""
    fix = Signal(str)

    def __init__(self, item, tint):
        super().__init__(objectName="setRow")
        self.key, self.action, self.shown = item.key, None, None
        line = QHBoxLayout(self)
        line.setContentsMargins(0, px(10), 0, px(10))
        line.setSpacing(px(12))
        line.addWidget(Plate(item.icon, tint), 0, Qt.AlignmentFlag.AlignVCenter)
        text = QVBoxLayout()
        text.setSpacing(px(1))
        self.title = label(item.title, "setLabel")
        self.note = wrapped("", "desc")
        text.addWidget(self.title)
        text.addWidget(self.note)
        line.addLayout(text, 1)
        self.badge = StateBadge()
        line.addWidget(self.badge, 0, Qt.AlignmentFlag.AlignVCenter)
        self.button = QPushButton("")
        self.button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.button.clicked.connect(lambda: self.fix.emit(self.action))
        line.addWidget(self.button, 0, Qt.AlignmentFlag.AlignVCenter)
        self.update_item(item)

    def update_item(self, item):
        signature = (item.state, item.note, item.fix, item.title)
        if signature == self.shown:
            return
        self.shown = signature
        self.title.setText(item.title)
        self.note.setText(item.note)
        self.note.setVisible(bool(item.note))
        self.badge.set_state(item.state, state_word(item.state))
        self.action = item.fix
        wants = bool(item.fix) and item.state != "on"
        self.button.setText({"launch_vpn": tr("Запустить", "Start"), "find_vpn": tr("Найти", "Find"),
                             "browsers": tr("Выбрать", "Choose"), "firewall": tr("Обновить", "Update"),
                             "setup": tr("Настроить", "Set up")}.get(item.fix, tr("Включить", "Turn on")))
        self.button.setVisible(wants)
        self.badge.setVisible(not wants)


class Tile(QFrame):
    """A number that matters (Health-style): category, the number counting to its value, what it means."""
    clicked = Signal()

    def __init__(self, title, symbol, tint):
        super().__init__(objectName="tile")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(px(128))
        column = QVBoxLayout(self)
        column.setContentsMargins(px(18), px(16), px(18), px(16))
        column.setSpacing(px(2))
        head = QHBoxLayout()
        head.setSpacing(px(8))
        head.addWidget(Plate(symbol, tint, 24))
        head.addWidget(label(title, "cardTitle"), 1)
        chevron = QLabel()
        chevron.setPixmap(icons.pixmap("chevron", tokens.color("text3"), px(14)))
        head.addWidget(chevron)
        column.addLayout(head)
        column.addStretch()
        self.value = QLabel("—")
        column.addWidget(self.value)
        self.caption = wrapped("", "desc")
        column.addWidget(self.caption)
        self.counter = None

    def show_value(self, text=None, number=None, fmt=None, caption="", tone="text"):
        """Text, or a number that counts from the previous one (fmt turns it into words)."""
        self.value.setStyleSheet(f"color: {tokens.color(tone)}; font-size: {px(28 if number is not None else 20)}px; "
                                 f"font-weight: 650; font-family: '{fonts()['TITLE_FAMILY']}';")
        self.caption.setText(caption)
        if number is None:
            self.counter = None
            self.value.setText(text or "—")
            return
        if self.counter is None:
            self.counter = motion.Counter(self.value, fmt or (lambda v: str(round(v))))
        self.counter.fmt = fmt or (lambda v: str(round(v)))
        self.counter.set(number)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()


class Overview(QWidget):
    fix = Signal(str)
    check = Signal()
    protect_all = Signal()
    open_privacy = Signal()
    open_place = Signal(object)

    def __init__(self):
        super().__init__()
        column = QVBoxLayout(self)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(px(16))
        # hero
        self.hero = QFrame(objectName="card")
        self.hero.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        hero = QHBoxLayout(self.hero)
        hero.setContentsMargins(px(28), px(24), px(28), px(24))
        hero.setSpacing(px(28))
        self.egg = EggArt("calm", px(112))
        hero.addWidget(self.egg, 0, Qt.AlignmentFlag.AlignVCenter)
        words = QVBoxLayout()
        words.setSpacing(px(6))
        words.addStretch()
        self.badge = StateBadge()
        words.addWidget(self.badge, 0, Qt.AlignmentFlag.AlignLeft)
        self.headline = label("", "heroTitle")
        self.headline.setWordWrap(True)
        words.addWidget(self.headline)
        self.sub = wrapped("", "pageSub")
        words.addWidget(self.sub)
        actions = QHBoxLayout()
        actions.setSpacing(px(8))
        actions.setContentsMargins(0, px(8), 0, 0)
        # the one big button: everything that can be turned on, turned on (one confirmation)
        self.protect_button = QPushButton(icons.qicon("shield", "#ffffff", 16), "  " + tr("Включить всю защиту",
                                                                                         "Turn on all protection"),
                                          objectName="primary")
        self.protect_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.protect_button.setMinimumHeight(px(44))
        self.protect_button.setStyleSheet(f"font-size: {px(15)}px; padding: {px(11)}px {px(22)}px; border-radius: {px(12)}px;")
        self.protect_button.clicked.connect(self.protect_all.emit)
        self.protect_button.hide()
        actions.addWidget(self.protect_button)
        self.check_button = QPushButton(icons.qicon("sparkles", "#ffffff", 16), "  " + tr("Проверить", "Check"),
                                        objectName="primary")
        self.check_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.check_button.setMinimumHeight(px(40))
        self.check_button.clicked.connect(self.check.emit)
        actions.addWidget(self.check_button)
        self.explain_button = QPushButton(tr("Что проверяется", "What is checked"), objectName="quiet")
        self.explain_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.explain_button.clicked.connect(self.toggle_explain)
        actions.addWidget(self.explain_button)
        actions.addStretch()
        words.addLayout(actions)
        self.explain = wrapped(tr(
            "Что видят сайты: страна VPN, часовой пояс, WebRTC, IPv6, DNS и консольные программы. Затем Windows и "
            "программы: телеметрия, автозагрузка, разрешения, сеть. Всё на этом компьютере; ничего не меняется "
            "без твоего нажатия.",
            "What sites see: VPN country, time zone, WebRTC, IPv6, DNS and console programs. Then Windows and apps: "
            "telemetry, autostart, permissions, network. All on this computer; nothing changes until you press."),
            "desc")
        self.explain.hide()
        words.addWidget(self.explain)
        words.addStretch()
        hero.addLayout(words, 1)
        column.addWidget(self.hero)
        # tiles
        self.grid = QGridLayout()
        self.grid.setHorizontalSpacing(px(14))
        self.grid.setVerticalSpacing(px(14))
        self.tiles = {}
        for key, title, symbol, tint, place in (
                ("internet", tr("Интернет", "Internet"), "globe", "sky", ("internet", 2)),
                ("apps", tr("Программы", "Apps"), "apps", "lavender", ("apps", None)),
                ("windows", "Windows", "windows", "mint", ("windows", None)),
                ("space", tr("Место", "Space"), "drive", "peach", ("apps", None))):
            tile = Tile(title, symbol, tint)
            tile.clicked.connect(lambda place=place: self.open_place.emit(place))
            self.tiles[key] = tile
        self.columns = 0
        self.set_columns(2)
        column.addLayout(self.grid)
        # protections, grouped by area
        self.protection_title = label(tr("Защита", "Protection"), "section")
        column.addWidget(self.protection_title)
        self.groups_box = QVBoxLayout()
        self.groups_box.setSpacing(px(10))
        column.addLayout(self.groups_box)
        self.privacy_holder = QVBoxLayout()
        column.addLayout(self.privacy_holder)
        self.privacy_signature = None
        self.vpn_title = label(tr("Твой VPN", "Your VPN"), "section")
        column.addWidget(self.vpn_title)
        self.findings_group = Grouped()
        column.addWidget(self.findings_group)
        self.search = QPushButton(icons.qicon("search", tokens.color("text2"), 16),
                                  "  " + tr("Подобрать VPN надёжнее", "Find a more reliable VPN"), objectName="quiet")
        self.search.setCursor(Qt.CursorShape.PointingHandCursor)
        self.search.clicked.connect(self.search_vpn)
        self.search.hide()
        column.addWidget(self.search, 0, Qt.AlignmentFlag.AlignLeft)
        column.addStretch()
        self.rows = {}
        self.finding_signature = None
        self.last_good = None
        self.waves = None
        self.appeared = False
        self.stats = {}
        self.vpn_title.hide()
        self.findings_group.hide()
        self.show_stats({})

    def showEvent(self, event):
        super().showEvent(event)
        if not self.appeared:      # the first time: hero, tiles and groups arrive one after another
            self.appeared = True
            motion.stagger([self.hero, *self.tiles.values()], step=45)

    def toggle_explain(self):
        motion.expand(self.explain, not self.explain.isVisible())

    def celebrate(self):
        """AirDrop-like rings from the egg when protection grows (once per change, never on its own)."""
        window = self.window()
        if window is None or not self.isVisible():
            return
        if self.waves is None or self.waves.parent() is not window:
            self.waves = Waves(window, C["green"], rings=3, duration=1400, loops=1)
        side = px(260)
        center = self.egg.mapTo(window, self.egg.rect().center())
        self.waves.setGeometry(center.x() - side // 2, center.y() - side // 2, side, side)
        self.waves.color = QColor(C["green"])
        self.waves.raise_()
        self.waves.show()
        self.waves.play()

    def search_vpn(self):
        import webbrowser
        webbrowser.open("https://duckduckgo.com/?q=" + quote(protection_status.search_hint()))

    def set_columns(self, count):
        if count == self.columns:
            return
        self.columns = count
        for index, tile in enumerate(self.tiles.values()):
            self.grid.addWidget(tile, index // count, index % count)

    # ------------------------------------------------------------ data

    def show_items(self, items):
        keys = [item.key for item in items]
        if keys != list(self.rows):
            while self.groups_box.count():
                widget = self.groups_box.takeAt(0).widget()
                if widget is not None:
                    widget.hide()
                    widget.deleteLater()
            self.rows, groups = {}, {}
            for item in items:
                name, tint = GROUPS.get(item.group, ((item.group, item.group), "stone"))
                if item.group not in groups:
                    groups[item.group] = Grouped()
                    caption = label(tr(*name), "desc")
                    caption.setContentsMargins(px(4), px(4), 0, 0)
                    self.groups_box.addWidget(caption)
                    self.groups_box.addWidget(groups[item.group])
                row = ProtectionRow(item, tint)
                row.fix.connect(self.fix.emit)
                groups[item.group].add(row)
                self.rows[item.key] = row
        for item in items:
            self.rows[item.key].update_item(item)
        good, total = protection_status.score(items)
        self.items = list(items)
        missing = bool(protection_status.to_turn_on(items))
        self.protect_button.setVisible(missing)
        self.check_button.setObjectName("" if missing else "primary")   # one blue button at a time
        self.check_button.setIcon(icons.qicon("sparkles", C["text"] if missing else "#ffffff", 16))
        self.check_button.style().unpolish(self.check_button)
        self.check_button.style().polish(self.check_button)
        if self.last_good is not None and good > self.last_good:
            self.celebrate()
        self.last_good = good
        self.stats["protections"] = (good, total)
        self.show_stats({})
        if total and good == total:
            self.headline.setText(tr("Ты под защитой", "You're protected"))
            self.sub.setText(tr("Всё важное включено. Можно спокойно пользоваться интернетом.",
                                "Everything important is on. Enjoy the internet."))
            self.badge.set_state("on", tr("Защита работает", "Protection is on"))
        elif good >= total - 2:
            self.headline.setText(tr("Почти под защитой", "Almost protected"))
            self.sub.setText(tr(f"Осталось включить: {total - good}. Кнопки — в списке «Защита» ниже.",
                                f"Left to turn on: {total - good}. The buttons are in “Protection” below."))
            self.badge.set_state("warn", tr("Можно лучше", "Could be better"))
        else:
            self.headline.setText(tr("Защиту стоит включить", "Protection is mostly off"))
            self.sub.setText(tr(f"Включено {good} из {total}. Каждая защита включается одной кнопкой.",
                                f"{good} of {total} on. Each protection turns on with one button."))
            self.badge.set_state("off", tr("Защита почти выключена", "Protection is mostly off"))
        self.update_egg()

    def update_egg(self):
        good, total = self.stats.get("protections", (0, 0))
        important = self.stats.get("important", 0)
        mood = "happy" if total and good == total and not important else "worried" if good < total - 2 or important \
            else "calm"
        if mood != self.egg.mood:
            self.egg.mood = mood
            self.egg.update()

    def show_stats(self, stats):
        """Real numbers for the tiles. stats: apps (checked, with_data) | None, improve (count) | None,
        space (bytes) | None, audit_at."""
        self.stats.update(stats)
        good, total = self.stats.get("protections", (0, 0))
        if total:
            self.tiles["internet"].show_value(number=good, fmt=lambda v: tr(f"{round(v)} из {total}",
                                                                           f"{round(v)} of {total}"),
                                              caption=tr("защит включено", "protections on"),
                                              tone="text" if good == total else "attention")
        else:
            self.tiles["internet"].show_value(tr("Проверяю…", "Checking…"), caption=tr("состояние защиты",
                                                                                     "protection state"))
        apps = self.stats.get("apps")
        if apps:
            self.tiles["apps"].show_value(number=apps[0], caption=tr(f"проверено · с данными о тебе: {apps[1]}",
                                                                     f"checked · keeping data about you: {apps[1]}"))
        else:
            self.tiles["apps"].show_value(tr("Не проверены", "Not checked"),
                                          caption=tr("поиск по кнопке, около минуты", "on request, about a minute"),
                                          tone="text2")
        improve = self.stats.get("improve")
        if improve is None:
            self.tiles["windows"].show_value(tr("Не проверено", "Not checked"),
                                             caption=tr("около 5 секунд", "about 5 seconds"), tone="text2")
        else:
            self.tiles["windows"].show_value(number=improve, caption=tr("можно улучшить", "can be improved")
                                             if improve else tr("замечаний нет", "nothing to improve"),
                                             tone="attention" if improve else "ok")
        space = self.stats.get("space")
        if space is None:
            self.tiles["space"].show_value("—", caption=tr("станет известно после проверки программ",
                                                          "known after checking apps"), tone="text2")
        else:
            self.tiles["space"].show_value(number=space, fmt=size_text,
                                           caption=tr("кэш и временные файлы, без потери данных",
                                                      "cache and temporary files, no data lost"))

    def show_privacy(self, summary):
        """The last privacy audit: the Windows tile and one recommendation row when something matters."""
        import privacy_audit
        counts = (summary or {}).get("counts", {})
        important, fixable = counts.get("high", 0), counts.get("medium", 0)
        stale = privacy_audit.stale(summary)
        self.stats["important"] = important
        self.show_stats({"improve": (important + fixable) if summary else None})
        self.update_egg()
        signature = (important, fixable, stale, bool(summary))
        if signature == self.privacy_signature:
            return
        self.privacy_signature = signature
        while self.privacy_holder.count():
            widget = self.privacy_holder.takeAt(0).widget()
            if widget:
                widget.hide()
                widget.deleteLater()
        if not (important or fixable or stale):
            return
        if important or fixable:
            text = tr(f"Важных замечаний: {important}, стоит исправить: {fixable}",
                      f"Important: {important}, worth fixing: {fixable}")
        else:
            text = tr("Последней проверке больше недели", "The last check is over a week old")
        go = QPushButton(tr("Открыть", "Open"))
        go.setCursor(Qt.CursorShape.PointingHandCursor)
        go.clicked.connect(self.open_privacy.emit)
        box = Grouped()
        row = QFrame(objectName="setRow")
        line = QHBoxLayout(row)
        line.setContentsMargins(0, px(10), 0, px(10))
        line.setSpacing(px(12))
        line.addWidget(Plate("windows", "rose" if important else "butter"))
        words = QVBoxLayout()
        words.setSpacing(px(1))
        words.addWidget(label(tr("Рекомендации для Windows", "Recommendations for Windows"), "setLabel"))
        words.addWidget(wrapped(text, "desc"))
        line.addLayout(words, 1)
        line.addWidget(go)
        box.add(row)
        self.privacy_holder.addWidget(box)
        motion.fade_in(box)

    def show_findings(self, findings, _kinds=None):
        signature = tuple(findings)
        if signature == self.finding_signature:
            return
        self.finding_signature = signature
        while self.findings_group.column.count():
            widget = self.findings_group.column.takeAt(0).widget()
            if widget is not None:
                widget.deleteLater()
        import v2rayn_dns
        for state, title, note, *rest in findings:
            row = QFrame(objectName="setRow")
            line = QHBoxLayout(row)
            line.setContentsMargins(0, px(10), 0, px(10))
            line.setSpacing(px(12))
            line.addWidget(Plate({"on": "check", "warn": "eye", "info": "server", "off": "tracker"}[state],
                                 {"on": "mint", "warn": "butter", "info": "sky", "off": "stone"}[state]))
            text = QVBoxLayout()
            text.setSpacing(px(1))
            text.addWidget(label(title, "setLabel"))
            if note:
                text.addWidget(wrapped(note, "desc"))
            line.addLayout(text, 1)
            if rest and rest[0] == "dns" and v2rayn_dns.waiting():
                text.addWidget(wrapped(tr(f"Выбран {v2rayn_dns.waiting()}: пропишется при следующем запуске Windows.",
                                          f"{v2rayn_dns.waiting()} chosen: written at the next Windows start."), "desc"))
            elif rest and rest[0] == "dns":
                button = QPushButton(tr("Поставить надёжный DNS", "Set a trusted DNS"))
                button.setCursor(Qt.CursorShape.PointingHandCursor)
                button.clicked.connect(lambda: self.fix.emit("dns"))
                line.addWidget(button, 0, Qt.AlignmentFlag.AlignVCenter)
            self.findings_group.add(row)
        self.vpn_title.setVisible(bool(findings))
        self.findings_group.setVisible(bool(findings))
        self.search.setVisible(any(state == "warn" and tr("Слабые", "Weak") in title for state, title, *_ in findings))


def offer_dialog(window, items, snoozed):
    """At start: the important protections that are off, each with a switch, turned on in one go."""
    from interface import Switch
    from widgets import set_row, show_dialog
    reasons = {
        "vpn_start": tr("VPN сам включится после перезагрузки — не забудешь.",
                        "The VPN starts by itself after a restart, so you won't forget."),
        "setup": tr("Яйцегейт будет следить за защитой в фоне. Windows один раз спросит разрешение администратора: "
                    "оно нужно для брандмауэра.",
                    "Yaytsegate watches over protection in the background. Windows asks for administrator "
                    "permission once: the firewall needs it."),
        "strict": tr("Если VPN отключится, сайты из правил не откроются с настоящего адреса.",
                     "If the VPN drops, rule sites won't open from your real address."),
        "firewall": tr("Программы из правил не смогут обойти VPN.", "Rule apps can't bypass the VPN."),
        "guard": tr("Браузеры не выдадут настоящий адрес и место.", "Browsers won't give away your real address and place."),
        "private": tr("Отдельный браузер для того, что не должно связываться с тобой.",
                      "A separate browser for what mustn't be tied to you."),
        "trackers": tr("Реклама и счётчики не узнают, где ты бываешь.", "Ads and counters won't learn where you go."),
        "windows": tr("Windows перестанет выдавать рекламный ID и список языков.",
                      "Windows stops giving out its advertising ID and language list."),
    }
    wanted = [item for item in items if item.important and item.state != "on" and item.fix
              and item.key in reasons and item.key not in snoozed]
    if not wanted:
        return None
    holder = QWidget()
    column = QVBoxLayout(holder)
    column.setContentsMargins(0, 0, 0, 0)
    column.setSpacing(0)
    switches = {}
    for item in wanted:
        switch = Switch()
        switch.setChecked(True)
        switches[item.key] = (switch, item.fix)
        column.addWidget(set_row(item.title, reasons[item.key], switch))
    from ui.components import EggArt
    picture = EggArt("worried", px(64))
    column.insertWidget(0, picture, 0, Qt.AlignmentFlag.AlignLeft)
    choice = show_dialog(window, tr("Защита", "Protection"), tr("Давай защитим тебя лучше", "Let's protect you better"),
                         tr("Отмеченное включится сразу. Всё можно выключить на странице «Интернет» → «Защита».",
                            "Ticked items turn on now. Anything can be turned off on the Overview tab."),
                         extra=holder, actions=(("cancel", tr("Позже", "Later")), ("yes", tr("Включить", "Turn on"))),
                         default="yes")
    if choice != "yes":
        return {"later": [item.key for item in wanted]}
    return {"fix": [fix for switch, fix in switches.values() if switch.isChecked()],
            "later": [key for key, (switch, _fix) in switches.items() if not switch.isChecked()]}


def queue(window, fixes):
    """Apply fixes one after another, so dialogs from different fixes don't stack up."""
    pending = list(fixes)

    def step():
        if pending:
            window.apply_fix(pending.pop(0))
            QTimer.singleShot(250, step)
    step()
