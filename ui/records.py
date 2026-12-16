"""Сайты и приложения (docs/design/v2/HANDOFF.md, section 7): a list of short two-line records. A press
opens a card over the window with the record's fields; changes are saved at once. One card is open at a time.

The window gives each record an `Entry` and the choices (servers, browsers); every change comes back as a signal
and the window stores it (settings_app.Window.change_record), so this module never writes files itself.
"""
from dataclasses import dataclass, field
import hashlib

from PySide6.QtCore import QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPainterPath, QPixmap
from PySide6.QtWidgets import (QCheckBox, QFrame, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton,
                               QSizePolicy, QVBoxLayout, QWidget)

from i18n import tr
from interface import C, Dialog, Select, px
from ui import icons, motion
from ui.components import semibold
from ui.shell import Short
from ui.text import Paragraph

ROUTES = (("vpn", ("Через VPN", "Through VPN")), ("direct", ("Без VPN", "Without VPN")))
CACHE_WORDS = {0: ("Никогда", "Never"), 1: ("Раз в день", "Daily"), 7: ("Раз в неделю", "Weekly"),
               30: ("Раз в месяц", "Monthly")}


@dataclass
class Entry:
    rule: object                     # routing_rules.Rule (site, or an app without a site)
    picture: object = None           # QPixmap / QIcon of the site or app, None: the letter tile
    apps: list = field(default_factory=list)   # [(rule, picture)] apps tied to the site
    server_name: str = ""            # the chosen server's name, "" for "any"
    browser_name: str = ""
    browser_picture: object = None
    cookies: str = "keep"            # the site's cleanup: keep (sign-in stays) / clear (everything goes)
    steel: bool = False
    access: str = ""
    suggestion: tuple | None = None
    needs_windows: bool = False
    conflicts: tuple = ()
    choices: tuple = ()
    blocked: bool = False


def letter_color(text):
    """A calm colour from the address, for the letter tile while the real icon loads or when there is none."""
    palette = ("#5B7CBF", "#4F9A7A", "#B4783F", "#8A6FC4", "#C05B6E", "#5E8C3A", "#3E7CB1", "#9A7B2E")
    return palette[int(hashlib.md5(text.encode("utf-8")).hexdigest(), 16) % len(palette)]


class IconTile(QWidget):
    """A square with rounded corners and the icon (38/10 in a record, 26/7 in a row, 22/6 at a browser choice,
    16/4 in a chip). Without a picture: the first letter on a colour."""

    def __init__(self, picture=None, name="", size=38, radius=10):
        super().__init__()
        self.picture, self.name, self.radius = picture, name, radius
        self.setFixedSize(px(size), px(size))

    def set_picture(self, picture, name=None):
        self.picture = picture
        if name is not None:
            self.name = name
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        r = QRectF(self.rect())
        clip = QPainterPath()
        clip.addRoundedRect(r, px(self.radius), px(self.radius))
        picture = self.picture
        if isinstance(picture, QIcon):
            picture = picture.pixmap(QSize(int(r.width() * 2), int(r.height() * 2)))
        if isinstance(picture, str):
            picture = QPixmap(picture)
        if isinstance(picture, QPixmap) and not picture.isNull():
            p.setClipPath(clip)
            p.fillRect(r, QColor(C["surface"]))
            p.drawPixmap(r.toRect(), picture)
            p.setClipping(False)
            p.setPen(QColor(0, 0, 0, 20))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawPath(clip)
            return
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(letter_color(self.name or "?")))
        p.drawPath(clip)
        f = QFont()
        f.setPixelSize(max(8, int(r.height() * .46)))
        semibold(f)
        p.setFont(f)
        p.setPen(QColor("#FFFFFF"))
        p.drawText(r, Qt.AlignmentFlag.AlignCenter, (self.name or "?")[:1].upper())


class Chip(QFrame):
    """A tag in a record: route, browser, app, «Только приватно», steel. May carry a 16 px icon."""
    TONES = {"vpn": ("greensoft", "green"), "direct": ("sunken", "text2"), "block": ("greensoft", "green"),
             "browser": ("sunken", "text"), "app": ("appbg", "apptx"), "private": ("privbg", "privtx"),
             "steel": ("steelsoft", "steel")}

    def __init__(self, text, kind="browser", picture=None, symbol=None):
        super().__init__()
        back, ink = self.TONES.get(kind, self.TONES["browser"])
        colors = dict(C, appbg=C.get("appbg", "#EEF0FA"), apptx=C.get("apptx", "#3D4A9E"),
                      privbg=C.get("privbg", "#F2ECF8"), privtx=C.get("privtx", "#6A3F96"))
        self.setStyleSheet(f"QFrame {{ background: {colors[back]}; border-radius: {px(6)}px; }} "
                           f"QLabel {{ color: {colors[ink]}; background: transparent; font-size: {px(12)}px; }}")
        line = QHBoxLayout(self)
        line.setContentsMargins(px(6), px(2), px(8), px(2))
        line.setSpacing(px(5))
        if picture is not None or kind == "app" and symbol is None:
            line.addWidget(IconTile(picture, text, 16, 4))
        elif symbol:
            mark = QLabel()
            mark.setPixmap(icons.pixmap(symbol, colors[ink], 12))
            line.addWidget(mark)
        caption = QLabel(text)
        line.addWidget(caption)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)


class Toggle(QCheckBox):
    """A checkbox field of a card."""

    def __init__(self, text, checked=False, hint=""):
        super().__init__(text)
        self.setChecked(bool(checked))
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        if hint:
            self.setToolTip(hint)


class Routes(QWidget):
    """Through VPN / Without VPN as a segmented choice."""

    def __init__(self, current, on_change, locked_vpn=False):
        super().__init__()
        from ui.shell import Segmented
        line = QHBoxLayout(self)
        line.setContentsMargins(0, 0, 0, 0)
        self.keys = [key for key, _words in ROUTES]
        self.control = Segmented([tr(*words) for _key, words in ROUTES], self.keys.index(current)
                                 if current in self.keys else 0)
        self.control.changed.connect(lambda index: on_change(self.keys[index]))
        line.addWidget(self.control)
        line.addStretch()


class Arrow(QWidget):
    """The chevron of a record: there is a card behind it."""

    def __init__(self):
        super().__init__()
        self.setFixedSize(px(16), px(16))

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        icons.paint(p, "chevron", QRectF(self.rect()), C["text3"], 1.8)


class SiteRecord(QFrame):
    """One record: icon, name and chips. A press opens its card."""
    pressed = Signal(str)            # the record's id

    def __init__(self, entry, catalog):
        super().__init__(objectName="record")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.entry, self.catalog = entry, catalog
        self.column = QVBoxLayout(self)
        self.column.setContentsMargins(0, 0, 0, 0)
        self.column.setSpacing(0)
        self.head = QWidget()
        self.head.setCursor(Qt.CursorShape.PointingHandCursor)
        self.head.mouseReleaseEvent = lambda event: self.pressed.emit(self.entry.rule.id)
        head = QHBoxLayout(self.head)
        head.setContentsMargins(px(14), px(16), px(14), px(16))
        head.setSpacing(px(12))
        self.tile = IconTile(entry.picture, entry.rule.name, 38, 10)
        head.addWidget(self.tile, 0, Qt.AlignmentFlag.AlignTop)
        words = QVBoxLayout()
        words.setSpacing(px(5))
        self.name = Short(objectName="setLabel")
        words.addWidget(self.name)
        self.chips = QHBoxLayout()
        self.chips.setSpacing(px(6))
        words.addLayout(self.chips)
        head.addLayout(words, 1)
        self.arrow = Arrow()
        head.addWidget(self.arrow, 0, Qt.AlignmentFlag.AlignVCenter)
        self.head.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)     # never stretched
        self.column.addWidget(self.head)
        self.fill_head()

    def fill_head(self):
        entry = self.entry
        rule = entry.rule
        self.name.setText(rule.name if rule.kind == "app" else rule.target if "." in rule.name else rule.name)
        if rule.kind == "site":
            self.name.setText(_site(rule))
        self.tile.set_picture(entry.picture, _site(rule) if rule.kind == "site" else rule.name)
        while self.chips.count():
            item = self.chips.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        if rule.route == "direct":
            self.chips.addWidget(Chip(tr("Без VPN", "Without VPN"), "direct", symbol="arrow"))
        else:
            self.chips.addWidget(Chip(tr("Только через VPN", "VPN only"),
                                      "block" if entry.blocked else "vpn" if entry.steel else "browser",
                                      symbol="lock" if entry.blocked else "shield16"))
        if rule.kind == "site" and (rule.private_only or entry.browser_name):
            name = entry.browser_name or tr("Приватный браузер", "Private browser")
            self.chips.addWidget(Chip(name, "browser", entry.browser_picture or None))
        for app, picture in entry.apps:
            self.chips.addWidget(Chip(app.name, "app", picture))
        if rule.kind == "site" and rule.private_only:
            self.chips.addWidget(Chip(tr("Только приватно", "Private only"), "private"))
        if rule.kind == "app":
            self.chips.addWidget(Chip(tr("Приложение", "App"), "app", symbol="app"))
        self.chips.addStretch()

    def update_entry(self, entry):
        self.entry = entry
        self.fill_head()

    def leave(self, done):
        """Delete: the record fades (180 ms) and is gone."""
        if not motion.enabled():
            done()
            return
        from PySide6.QtWidgets import QGraphicsOpacityEffect
        effect = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(effect)
        motion.tween(self, 1.0, 0.0, 180, effect.setOpacity, done=done)


class RecordCard(Dialog):
    """A record's own card over the window: every field in one place, the buttons pinned below. It blocks nothing:
    a press beside it closes it."""

    def __init__(self, entry, catalog):
        super().__init__(catalog.window())
        self.entry, self.catalog = entry, catalog
        self.details_open = False
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        self.dismiss = True
        self.setMinimumWidth(px(560))
        self.resize(px(560), 0)
        box = self.content()
        box.setContentsMargins(px(14), 0, px(14), px(6))
        box.setSpacing(0)
        head = QHBoxLayout()
        head.setContentsMargins(px(14), 0, px(14), px(18))
        head.setSpacing(px(14))
        self.tile = IconTile(entry.picture, entry.rule.name, 48, 13)
        head.addWidget(self.tile, 0, Qt.AlignmentFlag.AlignVCenter)
        words = QVBoxLayout()
        words.setSpacing(px(4))
        self.name = Short(objectName="sheetTitle")
        words.addWidget(self.name)
        self.about = QLabel(objectName="desc")
        words.addWidget(self.about)
        head.addLayout(words, 1)
        box.addLayout(head)
        self.fields = None
        self.build_body()
        foot = QHBoxLayout()
        foot.setSpacing(px(8))
        foot.setContentsMargins(px(28), px(14), px(28), px(22))
        remove = QPushButton(tr("Удалить", "Delete"), objectName="danger")
        remove.setCursor(Qt.CursorShape.PointingHandCursor)
        remove.clicked.connect(lambda: catalog.remove.emit(entry.rule.id))
        foot.addWidget(remove)
        foot.addStretch(1)
        launch = QPushButton(tr("Открыть", "Open"), objectName="primary")
        launch.setCursor(Qt.CursorShape.PointingHandCursor)
        launch.clicked.connect(lambda: (catalog.launch.emit(entry.rule.id), self.close()))
        launch.setDefault(True)
        foot.addWidget(launch)
        self.footer(foot)

    def update_entry(self, entry):
        def fields(e):
            return (e.rule, e.blocked, [a for a, _ in e.apps], e.browser_name, e.cookies, e.access,
                    e.suggestion, e.needs_windows, e.conflicts, e.choices)
        rebuild = fields(self.entry) != fields(entry)
        self.entry = entry
        if rebuild:
            self.build_body()

    def fill_head(self):
        entry, rule = self.entry, self.entry.rule
        name = _site(rule) if rule.kind == "site" else rule.name
        self.setWindowTitle(name)
        self.name.setText(name)
        self.tile.set_picture(entry.picture, name)
        self.about.setText(tr("Открывается без VPN", "Opens without the VPN") if rule.route == "direct" else
                           tr("Открывается только через VPN", "Opens only through the VPN"))

    def build_body(self):
        entry, catalog, rule = self.entry, self.catalog, self.entry.rule
        self.fill_head()
        old, self.fields = self.fields, QWidget()
        column = QVBoxLayout(self.fields)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(0)

        def line():
            rule_line = QFrame(objectName="recordLine")
            column.addWidget(rule_line)

        def field_row(caption, dot=False):
            line()
            holder = QWidget()
            grid = QHBoxLayout(holder)
            grid.setContentsMargins(px(14), px(16), px(14), px(16))
            grid.setSpacing(px(12))
            title = QHBoxLayout()
            title.setContentsMargins(0, px(7), 0, 0)
            title.setSpacing(px(6))
            if dot:
                yolk = QLabel()
                yolk.setPixmap(_yolk(px(14)))
                title.addWidget(yolk, 0, Qt.AlignmentFlag.AlignTop)
            name = QLabel(caption, objectName="desc")
            name.setStyleSheet(f"color: {C['text2']}; font-size: {px(13)}px;")
            title.addWidget(name, 0, Qt.AlignmentFlag.AlignTop)
            title.addStretch()
            left = QWidget()
            left.setLayout(title)
            left.setFixedWidth(px(150))
            grid.addWidget(left, 0, Qt.AlignmentFlag.AlignTop)
            right = QVBoxLayout()
            right.setSpacing(px(8))
            grid.addLayout(right, 1)
            column.addWidget(holder)
            return right

        def change(**values):
            catalog.changed.emit(rule.id, values)

        # Подключение
        right = field_row(tr("Подключение", "Connection"))
        routes = Routes(rule.route, lambda key: change(route=key))
        right.addWidget(routes)
        def hint(text):
            message = Paragraph(text, objectName="desc")
            right.addWidget(message)

        if entry.access:
            hint(entry.access)
        if rule.kind == "site":
            if rule.target.lower().startswith("http://"):
                hint(tr("Этот сайт без шифрования. Пароли и карты на нём лучше не вводить.",
                        "This site has no encryption. Better not to enter passwords or cards there."))
            # Браузер
            right = field_row(tr("Браузер", "Browser"))
            choose = QHBoxLayout()
            choose.setSpacing(px(8))
            browser = Select("field")
            browser.addItem(tr("Как обычно", "As usual"), None)
            if rule.private_only:
                browser.addItem(entry.browser_name or tr("Выберите приватный браузер", "Choose private browser"), "private")
            for name, exe, picture in catalog.browsers:
                browser.addItem(QIcon(picture) if isinstance(picture, QPixmap) else picture or QIcon(), name, exe)
            if rule.browser and browser.findData(rule.browser) < 0:
                browser.addItem(rule.browser.rsplit("\\", 1)[-1], rule.browser)
            browser.setCurrentIndex(max(0, browser.findData("private" if rule.private_only else rule.browser)))
            browser.activated.connect(lambda _i: change(browser=browser.currentData()))
            browser.setEnabled(not rule.private_only)
            choose.addWidget(browser)
            choose.addStretch()
            right.addLayout(choose)
            if entry.needs_windows:
                setup = QPushButton(tr("Настроить ссылки в Windows", "Set up links in Windows"), objectName="link")
                setup.clicked.connect(lambda: catalog.router.emit(rule.id))
                right.addWidget(setup, 0, Qt.AlignmentFlag.AlignLeft)
            # Приложения
            right = field_row(tr("Приложения", "Apps"))
            for app, picture in entry.apps:
                app_line = QHBoxLayout()
                app_line.setSpacing(px(8))
                app_line.addWidget(Chip(app.name, "app", picture))
                if app.id in entry.conflicts:
                    match = QPushButton(tr("Подключение своё · Изменить", "Its own connection · Change"), objectName="link")
                    match.clicked.connect(lambda _c=False, app=app: catalog.propose.emit(rule.id, app.target))
                    app_line.addWidget(match)
                else:
                    app_line.addWidget(QLabel(tr("Как у сайта", "Same as site"), objectName="desc"))
                unbind = QPushButton(tr("Отвязать", "Unlink"), objectName="link")
                unbind.setCursor(Qt.CursorShape.PointingHandCursor)
                unbind.clicked.connect(lambda _c=False, app=app: catalog.unbind.emit(app.id))
                app_line.addWidget(unbind)
                app_line.addStretch()
                right.addLayout(app_line)
            if entry.suggestion:
                name, exe = entry.suggestion
                accept = QPushButton(tr(f"Привязать {name}", f"Link {name}"), objectName="link")
                accept.setToolTip(exe)
                accept.clicked.connect(lambda: catalog.propose.emit(rule.id, exe))
                right.addWidget(accept, 0, Qt.AlignmentFlag.AlignLeft)
            bind = QPushButton("+ " + tr("Выбрать приложение", "Choose app"), objectName="link")
            bind.setCursor(Qt.CursorShape.PointingHandCursor)
            bind.clicked.connect(lambda: catalog.bind.emit(rule.id))
            right.addWidget(bind, 0, Qt.AlignmentFlag.AlignLeft)

        if rule.kind == "site" or rule.route != "direct":
            line()
            details = QPushButton(tr("Подробнее", "Details"), objectName="link")
            details.setStyleSheet(f"min-height: {px(36)}px; padding: 0;")     # the link style alone would squeeze it
            column.addWidget(details)
            panel = QWidget()
            outer = column
            column = QVBoxLayout(panel)
            column.setContentsMargins(0, 0, 0, 0)
            column.setSpacing(0)
            outer.addWidget(panel)

            def toggle_details(on):
                panel.setVisible(on)        # at once: the card would otherwise change its size on every frame
                self.details_open = on
                details.setText(tr("Скрыть подробности", "Hide details") if on else tr("Подробнее", "Details"))
            details.clicked.connect(lambda: toggle_details(not self.details_open))
            toggle_details(self.details_open)
        if rule.route != "direct":
            right = field_row(tr("Сервер VPN", "VPN server"))
            server_line = QHBoxLayout()
            server_line.setSpacing(px(8))
            server = Select("field")
            server.addItem(tr("Автоматически", "Pick automatically"), None)
            for server_id, name in catalog.servers:
                server.addItem(name, server_id)
            if rule.profile and server.findData(rule.profile) < 0:
                server.addItem(tr("Сервер недоступен", "Server unavailable"), rule.profile)
            server.setCurrentIndex(max(0, server.findData(rule.profile)))
            server.activated.connect(lambda _i: change(profile=server.currentData()))
            server_line.addWidget(server)
            server_line.addStretch()
            right.addLayout(server_line)
            keep = Toggle(tr("Сохранять первый сервер",
                             "Keep the server — there's a sign-in here"), rule.keep_server,
                          tr("Сайт всегда увидит вход из одной страны и не заподозрит взлом",
                             "The site always sees sign-ins from one country and doesn't suspect a break-in"))
            keep.toggled.connect(lambda on: change(keep_server=on))
            right.addWidget(keep)
        if rule.kind == "app" and rule.route != "direct":
            zone = Toggle(tr("Часы по стране VPN, пока приложение открыто", "Clock in the VPN's country while open"),
                          rule.zone, tr("Пока приложение открыто, часы Windows показывают время страны VPN. Ваше "
                                        "время останется на панели задач",
                                        "While the app is open the Windows clock shows the VPN country's time. Your "
                                        "own stays on the taskbar"))

            def follow(on):
                from ui import timecard
                import privacy_guard
                data = privacy_guard.settings()
                seen = data["zone_seen"]
                if on and seen.get("iana") and not timecard.ask(self, seen["iana"], seen.get("country", "")):
                    zone.blockSignals(True)
                    zone.setChecked(False)
                    zone.blockSignals(False)
                    return
                if on and data["zone_follow"] == "off":
                    privacy_guard.update(zone_follow="apps")
                change(zone=on)
            zone.toggled.connect(follow)
            right.addWidget(zone)
        if rule.kind == "site":
            right = field_row(tr("Приватность", "Privacy"))
            isolated = Toggle(tr("Отдельный вход для сайта", "Separate sign-in for this site"),
                              rule.isolated, tr("Другие сайты не узнают, что вы здесь бываете.", "Other sites won't know "
                                                                                           "you come here."))
            isolated.toggled.connect(lambda on: change(isolated=on))
            right.addWidget(isolated)
            private = Toggle(tr("Только приватный браузер", "Private browser only"),
                             rule.private_only, tr("В обычном браузере сайт не откроется.", "The site won't open "
                                                                                                "in the usual "
                                                                                                "browser."))
            private.toggled.connect(lambda on: change(private_only=on))
            right.addWidget(private)
            # Мои данные
            right = field_row(tr("Очистка", "Cleaning"))
            grid = QGridLayout()
            grid.setHorizontalSpacing(px(10))
            grid.setVerticalSpacing(px(8))
            grid.addWidget(QLabel(tr("При очистке", "When cleaning"), objectName="desc"), 0, 0)
            keep_login = Select("field")
            keep_login.addItem(tr("Оставить вход", "Keep sign-in"), "keep")
            keep_login.addItem(tr("Удалить всё", "Delete everything"), "clear")
            keep_login.setCurrentIndex(max(0, keep_login.findData(entry.cookies)))
            keep_login.activated.connect(lambda _i: change(cookies=keep_login.currentData()))
            grid.addWidget(keep_login, 0, 1, Qt.AlignmentFlag.AlignLeft)
            grid.addWidget(QLabel(tr("Чистить кэш", "Clear cache"), objectName="desc"), 1, 0)
            cache = Select("field")
            for days, words in CACHE_WORDS.items():
                cache.addItem(tr(*words), days)
            if cache.findData(rule.cache_days) < 0:
                cache.addItem(tr(f"Раз в {rule.cache_days} дн.", f"Every {rule.cache_days} days"), rule.cache_days)
            cache.setCurrentIndex(max(0, cache.findData(rule.cache_days)))
            cache.activated.connect(lambda _i: change(cache_days=cache.currentData()))
            grid.addWidget(cache, 1, 1, Qt.AlignmentFlag.AlignLeft)
            grid.setColumnStretch(2, 1)
            right.addLayout(grid)
            fresh = Toggle(tr("Чистые cookies перед каждым открытием", "Fresh cookies before each opening"),
                           rule.clean_before, tr("Сайт откроется как в первый раз и не узнает вас", "The site opens as if for the "
                                                                                    "first time and doesn't "
                                                                                    "recognise you"))
            fresh.toggled.connect(lambda on: change(clean_before=on))
            right.addWidget(fresh)
            fresh.setVisible(rule.clean_before)     # rare: shown to the one who uses it, to turn it off
        if rule.kind == "site" or rule.route != "direct":
            column = outer
        place = self.content()
        if old is not None:
            place.replaceWidget(old, self.fields)
            old.hide()
            old.deleteLater()
        else:
            place.addWidget(self.fields)


def _site(rule):
    import routing_rules
    try:
        return routing_rules.site_domain(rule.target) or rule.name
    except (ValueError, AttributeError):
        return rule.name


def _yolk(size):
    """The «Мои данные» mark: a white shell with the yolk."""
    image = QPixmap(size * 2, size * 2)
    image.fill(Qt.GlobalColor.transparent)
    p = QPainter(image)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.scale(size * 2 / 16, size * 2 / 16)
    p.setPen(QColor("#E6DCCB"))
    p.setBrush(QColor("#FFFFFF"))
    p.drawEllipse(QRectF(1.5, 1.5, 13, 13))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#F2B233"))
    p.drawEllipse(QRectF(4.7, 5.1, 6.6, 6.6))
    p.end()
    image.setDevicePixelRatio(2)
    return image


class Catalog(QWidget):
    """The list: add bar, search and the records."""
    changed = Signal(str, dict)      # rule id, {field: value}
    remove = Signal(str)
    propose = Signal(str, str)
    encryption = Signal(str)
    router = Signal(str)
    bind = Signal(str)               # a site's id: link an app to it
    unbind = Signal(str)             # an app's id
    launch = Signal(str)
    add = Signal(str)                # what was typed in the add bar
    typed = Signal(str)              # the add bar's text changed (to look for a matching app)

    def __init__(self):
        super().__init__()
        from interface import SearchField
        self.servers, self.browsers = [], []
        self.entries, self.records = [], {}
        self.card = None                 # the open record's card
        column = QVBoxLayout(self)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(px(12))
        self.add_bar = QFrame(objectName="record")
        self.add_bar.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        add = QVBoxLayout(self.add_bar)
        add.setContentsMargins(px(14), px(16), px(14), px(16))
        add.setSpacing(px(6))
        add_line = QHBoxLayout()
        add_line.setSpacing(px(8))
        self.address = QLineEdit(placeholderText=tr("Адрес сайта", "Site address"))
        self.address.returnPressed.connect(self.submit)
        self.address.textChanged.connect(lambda text: self.typed.emit(text.strip()))
        add_line.addWidget(self.address, 1)
        ok = QPushButton(tr("Добавить", "Add"), objectName="primary")
        ok.setCursor(Qt.CursorShape.PointingHandCursor)
        ok.clicked.connect(self.submit)
        add_line.addWidget(ok)
        cancel = QPushButton(tr("Отмена", "Cancel"), objectName="quiet")
        cancel.clicked.connect(lambda: self.show_add(False))
        add_line.addWidget(cancel)
        add.addLayout(add_line)
        self.add_hint = Paragraph(tr("Например, spotify.com. Подключение и браузер выберете потом.",
                                  "For example, spotify.com. You choose the connection and browser later."),
                               objectName="desc")
        self.add_hint.setWordWrap(True)
        add.addWidget(self.add_hint)
        self.add_bar.hide()
        column.addWidget(self.add_bar)
        self.search = SearchField(tr("Найти сайт или приложение", "Find a site or app"))
        self.search.textChanged.connect(lambda _t: self.render(animate=True))
        column.addWidget(self.search)
        self.list = QVBoxLayout()
        self.list.setSpacing(px(8))
        column.addLayout(self.list)
        self.empty = QWidget()
        empty = QVBoxLayout(self.empty)
        empty.setContentsMargins(0, px(18), 0, px(18))
        self.empty_text = QLabel(tr("Ничего не нашлось.", "Nothing found."), objectName="desc")
        self.empty_text.setAlignment(Qt.AlignmentFlag.AlignCenter)
        empty.addWidget(self.empty_text)
        self.empty_add = QPushButton(objectName="link")
        self.empty_add.setCursor(Qt.CursorShape.PointingHandCursor)
        self.empty_add.clicked.connect(lambda: (self.show_add(True, self.search.text().strip())))
        empty.addWidget(self.empty_add, 0, Qt.AlignmentFlag.AlignHCenter)
        self.empty.hide()
        column.addWidget(self.empty)
        column.addStretch()

    # -- the window feeds these

    def minimumSizeHint(self):
        return QSize(px(240), super().minimumSizeHint().height())

    def set_choices(self, servers, browsers):
        self.servers, self.browsers = list(servers), list(browsers)

    def show_entries(self, entries, open_id=None):
        self.entries = list(entries)
        if open_id is not None:
            selected = next((e for e in self.entries if e.rule.id == open_id), None)
            if selected and not self.visible(selected):
                self.search.blockSignals(True)
                self.search.clear()
                self.search.blockSignals(False)
        ids = {entry.rule.id for entry in self.entries}
        for key in [key for key in self.records if key not in ids]:
            self.records.pop(key).deleteLater()
        choices = (tuple(self.servers), tuple((name, path) for name, path, _ in self.browsers))
        for entry in self.entries:
            entry.choices = choices
            record = self.records.get(entry.rule.id)
            if record is None:
                record = SiteRecord(entry, self)
                record.pressed.connect(self.open_card)
                self.records[entry.rule.id] = record
            else:
                record.update_entry(entry)
        self.render()
        if self.card is not None:
            entry = next((entry for entry in self.entries if entry.rule.id == self.card.entry.rule.id), None)
            if entry is None:
                self.close_card()
            else:
                self.card.update_entry(entry)
        if open_id is not None and open_id in self.records and self.window().isVisible():
            self.open_card(open_id)

    def show_add(self, on=True, text=""):
        if on:
            self.address.setText(text)
            motion.expand(self.add_bar, True)
            self.address.setFocus()
        else:
            self.address.clear()
            motion.expand(self.add_bar, False)

    def show_found_app(self, name):
        if name:
            self.add_hint.setText(tr(f"Потом сюда же можно добавить {name}.",
                                     f"You can add {name} here afterwards."))
        else:
            self.add_hint.setText(tr("Например, spotify.com. Подключение и браузер выберете потом.",
                                     "For example, spotify.com. You choose the connection and browser later."))

    def leave(self, rule_id, done):
        self.close_card()
        record = self.records.get(rule_id)
        if record is None:
            done()
        else:
            record.leave(done)

    # -- inside

    def submit(self):
        text = self.address.text().strip()
        if text:
            self.add.emit(text)

    def open_card(self, rule_id):
        if self.card is not None:
            if self.card.entry.rule.id == rule_id:
                return
            self.close_card()
        entry = next(entry for entry in self.entries if entry.rule.id == rule_id)
        card = self.card = RecordCard(entry, self)

        def closed(_result):
            if self.card is card:
                self.card = None
        card.finished.connect(closed)
        self.destroyed.connect(card.reject)         # the window was rebuilt in another theme or size
        card.show()

    def close_card(self):
        card, self.card = self.card, None
        if card is not None:
            card.close()

    def visible(self, entry):
        rule = entry.rule
        query = self.search.text().strip().casefold()
        if query:
            words = [rule.name, rule.target, *(app.name for app, _p in entry.apps)]
            if not any(query in str(word).casefold() for word in words):
                return False
        return True

    def render(self, animate=False):
        wanted = [self.records[entry.rule.id] for entry in self.entries if self.visible(entry)]
        if [self.list.itemAt(i).widget() for i in range(self.list.count())] != wanted:
            # removeWidget, not takeAt: an item taken out but still alive keeps the widget's size cache to itself, and
            # the list then doesn't follow the record while it unfolds
            for record in self.records.values():
                self.list.removeWidget(record)
            for record in wanted:
                self.list.addWidget(record)
        shown = []
        for entry in self.entries:
            record = self.records[entry.rule.id]
            if self.visible(entry):
                record.show()
                shown.append(record)
            else:
                record.hide()
        query = self.search.text().strip()
        self.empty.setVisible(not shown)
        if not self.entries and not query:
            self.empty_text.setText(tr("Пока пусто. Добавьте сайт, например youtube.com.",
                                       "Empty for now. Add a site such as youtube.com."))
            self.empty_add.hide()
        else:
            self.empty_text.setText(tr("Ничего не нашлось.", "Nothing found."))
            self.empty_add.setVisible(bool(query))
            self.empty_add.setText(tr(f"Добавить «{query}»", f"Add “{query}”"))
        if animate:
            motion.stagger(shown, step=28, limit=8)
