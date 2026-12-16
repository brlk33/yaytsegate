"""Сайты и приложения (docs/design/v2/HANDOFF.md, section 7): a card index. A short two-line record opens in place
into a card with fields; changes are saved at once. One record is open at a time.

The window gives each record an `Entry` and the choices (servers, browsers); every change comes back as a signal
and the window stores it (settings_app.Window.change_record), so this module never writes files itself.
"""
from dataclasses import dataclass, field
import hashlib

from PySide6.QtCore import QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QFontMetrics, QIcon, QPainter, QPainterPath, QPixmap
from PySide6.QtWidgets import (QBoxLayout, QCheckBox, QFrame, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton,
                               QSizePolicy, QVBoxLayout, QWidget)

from i18n import tr
from interface import C, Select, px
from ui import icons, motion
from ui.shell import Paragraph, Short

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
        f.setWeight(QFont.Weight(600))
        p.setFont(f)
        p.setPen(QColor("#FFFFFF"))
        p.drawText(r, Qt.AlignmentFlag.AlignCenter, (self.name or "?")[:1].upper())


class Chip(QFrame):
    """A tag in a record: route, browser, app, «Только приватно», steel. May carry a 16 px icon."""
    TONES = {"vpn": ("greensoft", "green"), "direct": ("sunken", "text2"), "block": ("redsoft", "red"),
             "browser": ("sunken", "text"), "app": ("appbg", "apptx"), "private": ("privbg", "privtx"),
             "steel": ("steelsoft", "steel")}

    def __init__(self, text, kind="browser", picture=None, symbol=None):
        super().__init__()
        back, ink = self.TONES.get(kind, self.TONES["browser"])
        colors = dict(C, appbg=C.get("appbg", "#EEF0FA"), apptx=C.get("apptx", "#3D4A9E"),
                      privbg=C.get("privbg", "#F2ECF8"), privtx=C.get("privtx", "#6A3F96"))
        self.setStyleSheet(f"QFrame {{ background: {colors[back]}; border-radius: {px(6)}px; }} "
                           f"QLabel {{ color: {colors[ink]}; background: transparent; font-size: 12px; }}")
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


class SiteRecord(QFrame):
    """One record: icon, name and chips; opens in place into the card."""
    toggled = Signal(str)            # the record's id: open me (or close me)

    def __init__(self, entry, catalog):
        super().__init__(objectName="record")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.entry, self.catalog = entry, catalog
        self.column = QVBoxLayout(self)
        self.column.setContentsMargins(0, 0, 0, 0)
        self.column.setSpacing(0)
        self.head = QWidget()
        self.head.setCursor(Qt.CursorShape.PointingHandCursor)
        self.head.mouseReleaseEvent = lambda event: self.toggled.emit(self.entry.rule.id)
        self.head.enterEvent = lambda event: QTimer.singleShot(60, self.prepare)
        head = QHBoxLayout(self.head)
        head.setContentsMargins(px(14), px(12), px(14), px(12))
        head.setSpacing(px(12))
        self.tile = IconTile(entry.picture, entry.rule.name, 38, 10)
        head.addWidget(self.tile, 0, Qt.AlignmentFlag.AlignTop)
        words = QVBoxLayout()
        words.setSpacing(px(5))
        self.name = Short(objectName="setLabel")
        f = self.name.font()
        f.setWeight(QFont.Weight(600))
        self.name.setFont(f)
        words.addWidget(self.name)
        self.chips = QHBoxLayout()
        self.chips.setSpacing(px(6))
        words.addLayout(self.chips)
        head.addLayout(words, 1)
        self.arrow = QLabel()
        head.addWidget(self.arrow, 0, Qt.AlignmentFlag.AlignVCenter)
        self.column.addWidget(self.head)
        self.body = None
        self.open = False
        self.details_open = False
        self.cleaning_open = False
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
            if entry.steel:
                self.chips.addWidget(Chip(tr("Шлюз проверен", "Gateway checked"), "steel", symbol="lock"))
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
        self.paint_arrow()

    def paint_arrow(self):
        picture = icons.pixmap("chevron", C["text3"], 16)
        if self.open:
            from PySide6.QtGui import QTransform
            picture = picture.transformed(QTransform().rotate(90), Qt.TransformationMode.SmoothTransformation)
        self.arrow.setPixmap(picture)

    def update_entry(self, entry):
        def fields(e):
            return (e.rule, [a for a, _ in e.apps], e.browser_name, e.cookies, e.access,
                    e.suggestion, e.needs_windows, e.conflicts, e.choices)
        rebuild = self.body is not None and fields(self.entry) != fields(entry)
        self.entry = entry
        self.fill_head()
        if rebuild:
            self.body.hide()
            self.column.removeWidget(self.body)
            self.body.deleteLater()
            self.body = None
            if self.open:
                self.build_body()
                self.body.show()

    def set_open(self, open_):
        if open_ == self.open:
            return
        self.open = open_
        self.paint_arrow()
        if open_:
            if self.body is None:
                self.build_body()
            motion.expand(self.body, True, fade=False, duration=200)
        elif self.body is not None:
            motion.expand(self.body, False, fade=False, duration=200)

    def prepare(self):
        """Build the card's fields while the pointer rests on it, so a click only animates."""
        import shiboken6
        if self.body is None and not self.open and shiboken6.isValid(self):
            self.build_body()
            self.body.hide()

    def build_body(self):
        entry, catalog, rule = self.entry, self.catalog, self.entry.rule
        self.body = QWidget()
        column = QVBoxLayout(self.body)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(0)

        def line():
            rule_line = QFrame(objectName="recordLine")
            column.addWidget(rule_line)

        def field_row(caption, dot=False):
            line()
            holder = QWidget()
            grid = QHBoxLayout(holder)
            grid.setContentsMargins(px(14), px(12), px(14), px(12))
            grid.setSpacing(px(12))
            title = QHBoxLayout()
            title.setSpacing(px(6))
            if dot:
                yolk = QLabel()
                yolk.setPixmap(_yolk(px(14)))
                title.addWidget(yolk, 0, Qt.AlignmentFlag.AlignTop)
            name = QLabel(caption, objectName="desc")
            name.setStyleSheet(f"color: {C['text2']}; font-size: 13px;")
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
            # Браузер
            right = field_row(tr("Браузер", "Browser"))
            choose = QHBoxLayout()
            choose.setSpacing(px(8))
            browser = Select("field")
            browser.addItem(tr("Как обычно", "As usual"), None)
            if rule.private_only:
                browser.addItem(entry.browser_name or tr("Выбери приватный браузер", "Choose private browser"), "private")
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
        else:
            right = field_row(tr("Сайт", "Site"))
            hint(tr("Настройки приложения лежат в карточке сайта.", "The app's settings are in the site's card."))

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
                self.details_open = on
                panel.setVisible(on)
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
                          rule.zone, tr("Пока приложение открыто, часы Windows показывают время страны VPN. Твоё "
                                        "время видно рядом",
                                        "While the app is open the Windows clock shows the VPN country's time. Yours "
                                        "is next to it"))
            zone.toggled.connect(lambda on: change(zone=on))
            right.addWidget(zone)
        if rule.kind == "site":
            right = field_row(tr("Шифрование", "Encryption"))
            if rule.target.lower().startswith("http://"):
                hint(tr("Сайт без HTTPS: всё, что ты введёшь, могут прочитать по дороге. Не вводи пароли.", "The site has no HTTPS: what you type can be read "
                                                                   "on the way. Don't enter passwords."))
            test = QPushButton(tr("Проверить соединение", "Check connection"), objectName="link")
            test.clicked.connect(lambda: catalog.encryption.emit(rule.id))
            right.addWidget(test, 0, Qt.AlignmentFlag.AlignLeft)
            right = field_row(tr("Профиль", "Profile"))
            isolated = Toggle(tr("Отдельный вход для сайта", "Separate sign-in for this site"),
                              rule.isolated, tr("Другие сайты не узнают, что ты здесь бываешь.", "Other sites won't know "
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
            right = field_row(tr("Мои данные", "My data"), dot=True)
            # folded by default: the card shows the main things, the cleaning details open on a click
            summary_words = (tr("вход остаётся", "sign-in kept") if entry.cookies == "keep" else
                             tr("стирается всё", "everything erased"))
            more_link = QPushButton(tr(f"Очистка: {summary_words}  ›", f"Cleaning: {summary_words}  ›"),
                                    objectName="link")
            more_link.setCursor(Qt.CursorShape.PointingHandCursor)
            right.addWidget(more_link, 0, Qt.AlignmentFlag.AlignLeft)
            more = QWidget()
            more_box = QVBoxLayout(more)
            more_box.setContentsMargins(0, 0, 0, 0)
            more_box.setSpacing(px(8))
            right.addWidget(more)
            def toggle_cleaning(on):
                self.cleaning_open = on
                more.setVisible(on)
                more_link.setText(more_link.text()[:-1] + ("˅" if on else "›"))
            toggle_cleaning(self.cleaning_open)
            more_link.clicked.connect(lambda: toggle_cleaning(not self.cleaning_open))
            right = more_box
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
                           rule.clean_before, tr("Сайт откроется как в первый раз и не узнает тебя", "The site opens as if for the "
                                                                                    "first time and doesn't "
                                                                                    "recognise you"))
            fresh.toggled.connect(lambda on: change(clean_before=on))
            right.addWidget(fresh)
        if rule.kind == "site" or rule.route != "direct":
            column = outer
        line()
        foot = QHBoxLayout()
        foot.setSpacing(px(8))
        foot.setContentsMargins(px(14), px(10), px(14), px(12))
        saved = QLabel(tr("Изменения сохраняются сразу", "Changes are saved at once"), objectName="small")
        saved.setWordWrap(True)
        foot.addWidget(saved, 1)
        launch = QPushButton(tr("Открыть", "Open"))
        launch.setCursor(Qt.CursorShape.PointingHandCursor)
        launch.clicked.connect(lambda: catalog.launch.emit(rule.id))
        foot.addWidget(launch)
        remove = QPushButton(tr("Удалить запись", "Delete record"), objectName="danger")
        remove.setCursor(Qt.CursorShape.PointingHandCursor)
        remove.clicked.connect(lambda: catalog.remove.emit(rule.id))
        foot.addWidget(remove)
        column.addLayout(foot)
        self.column.addWidget(self.body)
        self.body.hide()

    def leave(self, done):
        """Delete: the record fades (180 ms) and is gone."""
        if not motion.enabled():
            done()
            return
        from PySide6.QtWidgets import QGraphicsOpacityEffect
        effect = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(effect)
        motion.tween(self, 1.0, 0.0, 180, effect.setOpacity, done=done)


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
    """The list: add bar, search, filter (All / Through VPN / Without VPN / Apps only) and the records."""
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
        from ui.shell import Segmented
        from interface import SearchField
        self.servers, self.browsers = [], []
        self.entries, self.records = [], {}
        self.open_id = None
        self.filter = 0
        column = QVBoxLayout(self)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(px(12))
        self.add_bar = QFrame(objectName="record")
        self.add_bar.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        add = QVBoxLayout(self.add_bar)
        add.setContentsMargins(px(14), px(12), px(14), px(12))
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
        self.add_hint = QLabel(tr("Например, spotify.com. Подключение и браузер выберешь потом.",
                                  "For example, spotify.com. You choose the connection and browser later."),
                               objectName="desc")
        self.add_hint.setWordWrap(True)
        add.addWidget(self.add_hint)
        self.add_bar.hide()
        column.addWidget(self.add_bar)
        self.tools = tools = QBoxLayout(QBoxLayout.Direction.LeftToRight)
        tools.setSpacing(px(10))
        self.search = SearchField(tr("Найти сайт или приложение", "Find a site or app"))
        self.search.textChanged.connect(lambda _t: self.render(animate=True))
        tools.addWidget(self.search, 1)
        self.filters = Segmented([tr("Все", "All"), tr("Через VPN", "Through VPN"), tr("Без VPN", "Without VPN"),
                                  tr("Только приложения", "Apps only")])
        self.filters.changed.connect(self.choose_filter)
        tools.addWidget(self.filters, 0, Qt.AlignmentFlag.AlignLeft)
        column.addLayout(tools)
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

    def resizeEvent(self, event):
        """In a narrow window the filter goes under the search instead of out of sight."""
        super().resizeEvent(event)
        room = event.size().width()
        beside = room >= self.filters.full_width() + px(10) + px(180)
        way = QBoxLayout.Direction.LeftToRight if beside else QBoxLayout.Direction.TopToBottom
        if self.tools.direction() != way:
            self.tools.setDirection(way)
        self.filters.fit(10 ** 6 if beside else room)

    def set_choices(self, servers, browsers):
        self.servers, self.browsers = list(servers), list(browsers)

    def show_entries(self, entries, open_id=None):
        self.entries = list(entries)
        if open_id is not None:
            if self.open_id != open_id and self.open_id in self.records:
                self.records[self.open_id].set_open(False)
            self.open_id = open_id
            selected = next((e for e in self.entries if e.rule.id == open_id), None)
            if selected and not self.visible(selected):
                self.filter = 0
                self.filters.set_current(0)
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
                record.toggled.connect(self.toggle)
                self.records[entry.rule.id] = record
            else:
                record.update_entry(entry)
        self.render()
        if open_id is not None and open_id in self.records:
            self.records[open_id].set_open(True)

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
            self.add_hint.setText(tr("Например, spotify.com. Подключение и браузер выберешь потом.",
                                     "For example, spotify.com. You choose the connection and browser later."))

    def leave(self, rule_id, done):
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

    def choose_filter(self, index):
        self.filter = index
        self.render(animate=True)

    def toggle(self, rule_id):
        opening = self.open_id != rule_id
        if self.open_id in self.records:
            self.records[self.open_id].set_open(False)
        self.open_id = rule_id if opening else None
        if opening:
            self.records[rule_id].set_open(True)

    def visible(self, entry):
        rule = entry.rule
        query = self.search.text().strip().casefold()
        if query:
            words = [rule.name, rule.target, *(app.name for app, _p in entry.apps)]
            if not any(query in str(word).casefold() for word in words):
                return False
        if self.filter == 1:
            return rule.route != "direct"
        if self.filter == 2:
            return rule.route == "direct"
        if self.filter == 3:
            return rule.kind == "app" or bool(entry.apps)
        return True

    def render(self, animate=False):
        while self.list.count():
            self.list.takeAt(0)
        shown = []
        for entry in self.entries:
            record = self.records[entry.rule.id]
            if self.visible(entry):
                self.list.addWidget(record)
                record.show()
                shown.append(record)
            else:
                record.hide()
        query = self.search.text().strip()
        self.empty.setVisible(not shown)
        if not self.entries and not query:
            self.empty_text.setText(tr("Пока пусто. Добавь сайт, например youtube.com.",
                                       "Empty for now. Add a site such as youtube.com."))
            self.empty_add.hide()
        else:
            self.empty_text.setText(tr("Ничего не нашлось.", "Nothing found."))
            self.empty_add.setVisible(bool(query))
            self.empty_add.setText(tr(f"Добавить «{query}»", f"Add “{query}”"))
        if animate:
            motion.stagger(shown, step=28, limit=8)
