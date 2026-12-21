"""Settings window, tray and launch entry points of Yaytsegate."""
import ctypes
import hashlib
import os
from dataclasses import replace
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
import time
import webbrowser

if __name__ == "__main__" and sys.argv[1:2] == ["--core-task"]:
    # Jobs for the Rust core: handled before the window code (and Qt) is imported.
    import core_tasks
    raise SystemExit(core_tasks.main(sys.argv[2:]))
if __name__ == "__main__" and sys.argv[1:] == ["--background"]:
    import core_tasks
    _core = core_tasks.core_exe()
    if _core and core_tasks.core_suits():
        raise SystemExit(core_tasks.run_core(_core))

import shiboken6

from PySide6.QtCore import QEasingCurve, QEvent, QFileInfo, QLockFile, QSize, QThread, QTimer, Qt, Signal
from PySide6.QtGui import QColor, QCursor, QFont, QIcon, QKeySequence, QPalette, QShortcut
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import (
    QApplication, QBoxLayout, QCheckBox, QFileDialog, QPlainTextEdit, QFileIconProvider, QFrame, QGridLayout, QHBoxLayout,
    QLabel, QLineEdit,
    QListWidget, QListWidgetItem, QProgressBar, QPushButton, QScrollArea, QSizePolicy,
    QSystemTrayIcon, QVBoxLayout, QWidget,
)

import automatic
import browser_cache
import diagnostics
import client_autostart
import clients
import global_mode
from gate import Closed, ENV
import integration
import link_router
import site_access
from site_access import live_proxy_port, worker_status
from i18n import set_language, tr
from interface import (C, SCALE, WARM, Dialog, Dot, FadeStack, Frameless, Menu, OnlineIndicator,
                       CrossFade, SearchField, Select, SmoothScroll, draw_chevron, Switch, ThemeReveal, WindowControls, dark_frame,
                       icon, icon_button, install_motion, px, tile, reveal, set_scale, styled, use_theme,
                       MOTION, reduce_motion)
import neighbors
from ui import blocks, tools, view_mode
from ui import soft
from ui.clock import Motion
from ui.hub import hub
from ui.tokens import CONTENT_MAX
import privacy_cleanup
import privacy_guard
import product
import protection_status
import routing_rules
import site_icons
import gate
import strict_gate
import updates
from widgets import (TASKS, Disclosure, Grouped, alert, ask_text, confirm, describe, label, regroup, run_task, set_row, show_dialog,
                     wrapped)

DISABLED = ENV / "setup-paused"


PAGE = 50  # servers shown at once; the rest come with "Show more"


def split_flag(name):
    """'🇸🇪 Sweden' -> ('SE', 'Sweden'): Windows draws flag emoji as two loose letters."""
    text = name.lstrip()
    if len(text) >= 2 and all(0x1F1E6 <= ord(char) <= 0x1F1FF for char in text[:2]):
        return "".join(chr(ord(char) - 0x1F1E6 + 65) for char in text[:2]), text[2:].lstrip()
    return "", name


DIRECT = ":direct:"   # the server picker's "Without VPN" entry

class ServerName(QLabel):
    def __init__(self, name):
        super().__init__(objectName="serverName")
        self.name = name
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setAccessibleName(name)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

    def resizeEvent(self, event):
        shown = self.fontMetrics().elidedText(self.name, Qt.TextElideMode.ElideRight, self.width())
        self.setText(shown)
        self.setToolTip(self.name if shown != self.name else "")     # only what the row could not fit
        super().resizeEvent(event)


def save(approved, priority):
    automatic.write_json(automatic.PREFS, {"approved": sorted(approved), "priority": priority})


class PrivacyWorker(QThread):
    finished_cleanup = Signal(object, str)
    finished_cache = Signal(object, str)
    cleanup_progress = Signal(int, int, str)

    def __init__(self, parent, policy, browser=None, only=None):
        super().__init__(parent)
        self.policy = policy
        self.browser = browser
        self.only = only

    def run(self):
        lock = QLockFile(str(automatic.PURGING))
        lock.setStaleLockTime(0)
        finished = self.finished_cache if self.browser else self.finished_cleanup
        if not lock.tryLock(0):
            finished.emit([], tr("Очистка уже выполняется.", "Cleanup is already running."))
            return
        try:
            if self.browser:
                report = browser_cache.clean(*self.browser, self.cleanup_progress.emit, exceptions=self.policy)
            else:
                report = privacy_cleanup.clear_local(self.cleanup_progress.emit, exceptions=self.policy, only=self.only)
        except ValueError as error:
            finished.emit([], str(error))
        except (OSError, RuntimeError, subprocess.SubprocessError):
            finished.emit([], tr("Очистка прервалась. Закройте приложения и запустите её снова.",
                                 "The cleanup was interrupted. Close the apps and run it again."))
        else:
            finished.emit(report, "")
        finally:
            lock.unlock()


def display_running(data):
    """Reuse the worker's observation only for painting. Connection decisions still check live state."""
    return data["client_running"] if "client_running" in data else bool(data.get("client") and data["client"].running)


class Snapshot(QThread):
    """Collects everything the window shows, so the interface never waits on Windows or a client."""
    ready = Signal(dict)

    def __init__(self, parent):
        super().__init__(parent)
        self.wake = threading.Event()
        self.alive = True
        self.firewall_checked = 0.0
        self.firewall = None
        self.active = True   # the window is in front: fresh data often; behind other windows: rarely

    def refresh(self):
        self.wake.set()

    def stop(self):
        self.alive = False
        self.wake.set()
        self.wait(3000)

    def run(self):
        forced = True
        while self.alive:
            try:
                data = self.collect(forced)
                problem = data.get("client_error")
                if problem != getattr(self, "last_problem", None):
                    self.last_problem = problem
                    if problem:
                        diagnostics.log("servers", problem)
                self.ready.emit(data)
            except Exception as error:  # keep the loop alive; show the problem in the footer
                diagnostics.log_error("snapshot", error)
                self.ready.emit({"error": str(error)})
            self.wake.wait(1.6 if self.active else 8.0)
            forced = self.wake.is_set()
            self.wake.clear()

    def collect(self, forced):
        data = {"at": time.monotonic(), "clients": clients.discover(0 if forced else 5)}
        try:
            client = clients.active(data["clients"])
        except Closed as error:
            client, data["client_error"] = None, str(error)
        data["client"] = client
        data["client_running"] = bool(client and client.running)
        data["client_keys"] = tuple((item.key, data["client_running"] if client and item.key == client.key
                                     else item.running) for item in data["clients"])
        data["servers"], data["selected"], data["delays"], data["groups"], data["group"] = [], None, {}, [], None
        if client is not None:
            try:
                data["servers"] = client.servers()
                data["selected"] = client.selected() if data["client_running"] else None
                data["delays"] = client.delays()
                if isinstance(client, clients.Clash):
                    data["groups"], data["group"] = client.groups(), client.group()
            except (Closed, OSError, ValueError, KeyError, TypeError, sqlite3.Error) as error:
                data["client_error"] = str(error)
        data["approved"], data["priority"] = automatic.preferences()
        exe = getattr(getattr(client, "info", None), "exe", None)
        import v2rayn_setup
        data["client_start"] = bool(exe) and (v2rayn_setup.configured(exe) or client_autostart.enabled(exe))
        try:   # TUN, the quiet start and the server, when «Настроить» set up this v2rayN
            data["vpn_start"] = v2rayn_setup.status(exe)
        except Exception as error:
            data["vpn_start"] = None
            diagnostics.log_error("vpn start status", error)
        try:   # what the last check depended on, read live (Home drops a result once it changes)
            import firewall as _firewall
            data["tun"] = _firewall.tun_up()
            if isinstance(client, clients.V2rayN):
                import leak_check
                route = gate.verified_route(client.root)
                data["vpn_port"] = route[-1] if route and route[4] == data["selected"] else None
                data["exit"] = leak_check.known_exit(data["selected"], route)
                data["tun_state"] = v2rayn_setup.tun_state(client.root, route)
            else:
                data["vpn_port"] = live_proxy_port(client)
        except Exception:
            data["tun"], data["vpn_port"] = None, None
        data["neighbors"] = neighbors.scan()
        data["bypass"] = neighbors.bypass_apps(data["neighbors"])
        data["status"] = worker_status()
        try:
            record = integration.state()
            if record and not record.get("ready") and not getattr(self, "healed", False):
                self.healed = True   # a setup cut off earlier, with the background running: finish it quietly
                if integration.heal():
                    record = integration.state()
        except (OSError, ValueError, RuntimeError, KeyError, TypeError):
            record = None
        data["installed"] = bool(record and record.get("ready"))
        data["strict"] = strict_gate.settings()
        try:
            data["gateway"] = site_access.gateway(data)
        except (OSError, ValueError):
            data["gateway"] = None
        import package_watch
        try:
            rules = routing_rules.load()
            missing = set(package_watch.missing(rules))
            if any(r.kind == "app" and package_watch.identity(r.target) for r in rules):
                moves, uncertain = package_watch.plan(automatic.read_json(routing_rules.FILE))
                missing.update(moves)
                missing.update(uncertain)
            data["unresolved_apps"] = sorted(missing)
            data["rules_changed"] = routing_rules.FILE.stat().st_mtime_ns if routing_rules.FILE.exists() else 0
        except (OSError, ValueError, KeyError, TypeError):
            data["unresolved_apps"] = ["unknown"]
        if getattr(self, "rules_changed", None) != data.get("rules_changed"):
            self.rules_changed = data.get("rules_changed")
            self.firewall_checked = 0
            self.firewall = None
        data["configuration"] = site_access.configuration(data)
        data["links_ready"] = link_router.handles_links()
        kill_mode = strict_gate.kill_mode(data["strict"])
        if (data["strict"].get("enabled") or kill_mode != "off") and (forced or not self.firewall_checked or time.monotonic() - self.firewall_checked > 25):
            import firewall
            try:
                wanted = firewall.wanted()
                self.live_kill = firewall.live_state(wanted) if kill_mode != "off" else {}
                synced = self.live_kill.get("apps_verified") if wanted and kill_mode != "off" else firewall.in_sync(wanted)
                self.firewall = (len(wanted), bool(synced))
            except (OSError, ValueError):
                self.firewall = None
                self.live_kill = {}
            self.firewall_checked = time.monotonic()
        data["firewall"] = self.firewall
        try:
            import firewall
            live = getattr(self, "live_kill", {}) if kill_mode != "off" else {}
            data["kill"] = {"requested": firewall.kill_requested(), "status": firewall.kill_status(live),
                            "state": live}
        except (OSError, ValueError):
            data["kill"] = None
        import protection_status
        try:
            data["health"] = protection_status.collect(data)
            if forced or time.monotonic() - getattr(self, "findings_at", -999) > 60:
                self.findings_at = time.monotonic()
                servers = data.get("servers") or []
                self.findings = protection_status.vpn_findings(client, servers)
            data["findings"] = getattr(self, "findings", [])
        except Exception as error:
            diagnostics.log_error("overview", error)
        return data


class Picker(QPushButton):
    """A compact choice: shows the current value, opens a small list with a search field."""

    def __init__(self, title, search):
        super().__init__(objectName="field")
        self.title, self.search_text = title, search
        self.items = []
        self.value = None
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setIconSize(QSize(px(16), px(16)))
        self.clicked.connect(self.open)

    def paintEvent(self, event):
        super().paintEvent(event)
        draw_chevron(self)

    def add(self, text, data, item_icon=None, hint=""):
        self.items.append((text, data, item_icon, hint))

    def has(self, data):
        return any(item[1] == data for item in self.items)

    def current(self):
        return self.value

    def set_data(self, data):
        chosen = next((item for item in self.items if item[1] == data), self.items[0] if self.items else None)
        if chosen is None:
            return
        self.value = chosen[1]
        self.setText(chosen[0])
        self.setIcon(chosen[2] or QIcon())
        self.setToolTip(f"{self.title}: {chosen[0]}")

    def open(self):
        from ui.soft import Popover
        popup = Popover(self)
        column = popup.column
        search = SearchField(self.search_text)
        column.addWidget(search)
        choices = QListWidget(objectName="pickList")
        choices.setIconSize(QSize(px(16), px(16)))
        column.addWidget(choices)

        def fill(text=""):
            choices.clear()
            key = text.strip().casefold()
            for title, data, item_icon, hint in self.items:
                if key and key not in title.casefold():
                    continue
                item = QListWidgetItem(item_icon or QIcon(), f"{title}   {hint}".rstrip())
                item.setData(Qt.ItemDataRole.UserRole, (data,))
                choices.addItem(item)
                if data == self.value:
                    choices.setCurrentItem(item)
            if choices.currentItem() is None and choices.count():
                choices.setCurrentRow(0)

        def choose(item=None):
            item = item or choices.currentItem()
            if item is not None:
                self.set_data(item.data(Qt.ItemDataRole.UserRole)[0])
            popup.close()

        search.textChanged.connect(fill)
        search.returnPressed.connect(choose)
        choices.itemClicked.connect(choose)
        fill()
        rows = min(max(len(self.items), 1), 8)
        popup.drop(self, max(self.width(), px(280)), px(54) + rows * px(32))
        search.setFocus()


# One sidebar holds every section, as in macOS settings. Home, Sites and Servers are pages of their own (numbers);
# the rest are settings sections (ui.settings_area.GROUPS): "group" or "group/page". The older names stay for the
# code that opens a place (guide, privacy center, fixes).
HOME_PAGE, SITES_PAGE, SETTINGS_PAGE, SERVERS_PAGE = range(4)      # SETTINGS_PAGE holds all the settings sections
NAV = ((None, ((HOME_PAGE, "Главная", "Home", "home", "home"),
               (SITES_PAGE, "Сайты и приложения", "Sites and apps", "tab", "sites"), "protect",
               (SERVERS_PAGE, "Серверы", "Servers", "server", "servers"))),
       (("Приватность", "Privacy"), ("check", "browsers", "windows", "mydata")),
       (None, ("app", "help")))


def sections():
    """The sidebar's groups: [(caption, [(place, title, symbol, tile colour)])]."""
    from ui.settings_area import GROUPS
    from ui.tokens import NAV_TILES
    groups = {key: (key, tr(*words), symbol, color) for key, words, symbol, color in GROUPS}
    return [(tr(*caption) if caption else "", [groups[item] if isinstance(item, str) else
                                               (item[0], tr(item[1], item[2]), item[3], NAV_TILES[item[4]])
                                               for item in part]) for caption, part in NAV]



SUMMARY_PAGE, RULES_PAGE = HOME_PAGE, SITES_PAGE
INTERNET_PAGE, PROTECTION_PAGE = "app", "protect"
PROGRAMS_PAGE, SENDING_PAGE, WINDOWS_PAGE, HISTORY_PAGE = "mydata/apps", "mydata/sending", "windows/audit", "app/history"
MOVED = {"conn": INTERNET_PAGE, "history": HISTORY_PAGE, "conn/servers": SERVERS_PAGE}     # places of older versions
PRIVACY_PAGE = WINDOWS_PAGE
LEGACY_TABS = {0: SERVERS_PAGE, 1: SITES_PAGE, 2: PROTECTION_PAGE}   # the old Internet page's tabs
# Privacy center tabs and the place each one lives in now
PRIVACY_PLACES = {0: WINDOWS_PAGE, 1: PROGRAMS_PAGE, 2: PROGRAMS_PAGE, 3: HISTORY_PAGE}


def warm_up():
    """Only browser discovery is safe off the GUI thread. Page imports can initialise PySide."""
    def load():
        try:
            find_browsers()
        except Exception as error:
            diagnostics.log("warm-up", f"browsers: {type(error).__name__}")
    if not WARM_UP:
        WARM_UP.append(threading.Thread(target=load, daemon=True, name="warm-up"))
        WARM_UP[0].start()


WARM_UP = []


def with_help(control, text, title=""):
    """A control with a small «?» before it that explains it in plain words."""
    from ui.help import HelpButton
    holder = QWidget()
    line = QHBoxLayout(holder)
    line.setContentsMargins(0, 0, 0, 0)
    line.setSpacing(px(10))
    line.addWidget(HelpButton(text, title), 0, Qt.AlignmentFlag.AlignVCenter)
    line.addWidget(control, 0, Qt.AlignmentFlag.AlignVCenter)
    return holder


def leak_help(title, strict_on=False):
    """A plain word for a check line that has no button."""
    if strict_on:
        return tr("Kill switch для сайтов уже включается и закроет это. Проверьте ещё раз через минуту.",
                  "The kill switch for sites is turning on and will close this. Check again in a minute.")
    if "IPv6" in title:
        return tr("Провайдер может дать компьютеру второй адрес, IPv6. Приложения из списка могут выйти через него "
                  "мимо VPN. Kill switch для сайтов закрывает этот путь.",
                  "Your provider may give the computer a second address, IPv6. Apps on the list can use it to go "
                  "around the VPN. The kill switch for sites closes that way.")
    return tr("Ничего не сломано, это просто сведения. Делать ничего не нужно.",
              "Nothing is broken, this is just information. You don't need to do anything.")


def steel_reachable(wait=True):
    """After the kill switch for sites is switched on: is the internet still there for ordinary programs? Returns ""
    when it is, otherwise the reason (and the caller turns the protection off again)."""
    import socket
    deadline = time.monotonic() + (8 if wait else 0)
    port = None
    while True:
        try:
            enable, server, _override = strict_gate.read_proxy()
        except OSError:
            enable, server = 0, ""
        local = strict_gate.local_port(server) if enable == 1 else None
        state = strict_gate.settings()
        if local and local == state.get("port"):
            port = local
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(.4)
    if port is None:
        if strict_gate.settings().get("claimed"):
            return ""
        return tr("Фоновая часть Яйцегейта не ответила", "Yaytsegate's background part did not answer")
    for attempt in range(2):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=6) as sock:
                sock.settimeout(10)
                sock.sendall(b"GET http://www.msftconnecttest.com/connecttest.txt HTTP/1.1\r\n"
                             b"Host: www.msftconnecttest.com\r\nConnection: close\r\n\r\n")
                head = sock.recv(64)
            if head.startswith(b"HTTP/") and b" 200" in head[:16]:
                return ""
        except OSError:
            pass
        time.sleep(1)
    return tr("С ней пропал интернет. Яйцегейт вернул всё как было",
              "The internet went away with it. Yaytsegate put everything back")


def checked_at_text(stamp):
    from ui.home import checked_at
    return checked_at(stamp) if stamp else ""


def normal_address(text):
    """What was typed in «Добавить»: without https://, www. and the path."""
    text = text.strip()
    if "\\" in text or (len(text) > 2 and text[1] == ":"):
        return text
    lowered = text.split("://", 1)[-1]
    lowered = lowered.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if lowered.casefold().startswith("www."):
        lowered = lowered[4:]
    return lowered.strip().casefold() if "." in lowered else text


QWIDGETSIZE_MAX = 16777215
BROWSERS = [0.0, []]
LOOKING = threading.Lock()
PICTURES = {}        # (program, its time, size): the icon, drawn once


def known_browsers(max_age=30.0):
    """Installed browsers. The search reads the registry and the Start menu (over 100 ms), so the window gets the
    last list at once and the search runs beside it; only the very first call waits."""
    if not BROWSERS[0] and not BROWSERS[1]:
        find_browsers(max_age)
    elif time.monotonic() - BROWSERS[0] > max_age and not LOOKING.locked():
        threading.Thread(target=find_browsers, args=(max_age,), daemon=True, name="browsers").start()
    return list(BROWSERS[1])


def find_browsers(max_age=30.0):
    with LOOKING:
        if time.monotonic() - BROWSERS[0] > max_age or not BROWSERS[0]:
            BROWSERS[:] = [time.monotonic(), link_router.browsers(max_age)]


def forget_site(rule, rules):
    """No traces of a deleted site: its saved logo goes too, unless another rule still shows it."""
    host = site_icons.host_of(rule.target)
    if host and not any(site_icons.host_of(item.target) == host for item in rules if item.kind == "site"):
        try:
            site_icons.icon_path(host).unlink(missing_ok=True)
        except OSError:
            pass


def browser_title(executable):
    for name, exe in known_browsers():
        if os.path.normcase(exe) == os.path.normcase(executable or ""):
            return name
    return Path(executable or "browser").stem.capitalize()


def cache_period(days):
    return {0: tr("Никогда", "Never"), 1: tr("Каждый день", "Every day"), 3: tr("Раз в 3 дня", "Every 3 days"),
            7: tr("Раз в неделю", "Every week"), 30: tr("Раз в месяц", "Every month")}.get(days, str(days))


class RuleLine(QFrame):
    """One site or app inside a rule card: its logo, its name and one quiet line about what it does.
    Everything else is in the card that opens on a click."""

    def __init__(self, rule, picture, summary, open_card, launch):
        super().__init__(objectName="row")
        self.open_card = open_card
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(px(60))
        self.setToolTip(rule.target)
        line = QHBoxLayout(self)
        line.setContentsMargins(px(12), px(11), px(8), px(11))
        line.setSpacing(px(14))
        logo = QLabel()
        logo.setFixedSize(px(36), px(36))
        logo.setPixmap(picture)
        line.addWidget(logo)
        text = QVBoxLayout()
        text.setSpacing(px(4))
        name = label(rule.name, "serverName")
        name.setMinimumWidth(px(60))
        text.addWidget(name)
        if summary:
            about = label(summary, "ruleSub")
            about.setMinimumWidth(px(60))
            text.addWidget(about)
        line.addLayout(text, 1)
        start = icon_button("open", tr("Открыть", "Open"), style="tool")
        start.clicked.connect(launch)
        line.addWidget(start)
        chevron = QLabel()
        chevron.setPixmap(icon("chevron", C["text3"]).pixmap(px(16), px(16)))
        line.addWidget(chevron)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.open_card()
        super().mouseReleaseEvent(event)


SIZES = (.9, 1.0, 1.1, 1.25, 1.5)          # the stops of «Размер интерфейса»


def nearest_size():
    return min(SIZES, key=lambda size: abs(size - SCALE[0]))


class RuleCard(QFrame):
    """A site together with its apps (or a lone site or app) as one rounded plate."""

    def __init__(self, lines):
        super().__init__(objectName="ruleCard")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        column = QVBoxLayout(self)
        column.setContentsMargins(px(4), px(4), px(4), px(4))
        column.setSpacing(0)
        for number, line in enumerate(lines):
            if number:
                column.addWidget(QFrame(objectName="ruleLine"))
            column.addWidget(line)


class Window(Frameless, QWidget):
    language_changed = Signal(str)

    def paintEvent(self, event):
        from interface import paint_glow
        paint_glow(self)

    def __init__(self):
        super().__init__()
        self.setObjectName("window")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.make_frameless()
        self.setWindowTitle(product.NAME)
        self.resize(px(960), px(700))
        self.setMinimumSize(560, 460)
        self.data = {}
        self.privacy_worker = None
        self.setting_up = False
        self.updating = False
        self.page_index = 0
        self.content = None
        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        for keys, step in ((("Ctrl+=", "Ctrl++", "Ctrl+Shift+="), 1), (("Ctrl+-",), -1), (("Ctrl+0",), 0)):
            for key in keys:
                QShortcut(QKeySequence(key), self, activated=lambda step=step: self.zoom(step))
        self.build()
        self.snapshot = Snapshot(self)
        self.snapshot.ready.connect(self.apply_snapshot)
        self.snapshot.start()

    # ------------------------------------------------------------ building

    def build(self):
        """Create the whole interface; called again in place for a new theme, language or scale."""
        old = self.content
        self.embedded = False
        self.sending_rows, self.background_rows = [], []
        self.shown = None
        self.controls = {}
        self.client_keys = None
        self.neighbor_signature = None
        self.rule_names = None
        self.sites_loaded = False
        self.page_boxes = []
        self.lanes = []
        self.tags = []
        self.shown_ids = []
        self.server_widgets = {}
        self.held_order = None
        self.server_limit = PAGE
        self.more_button = None
        self.home_shown = None
        self.content = QWidget()
        root = QHBoxLayout(self.content)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        from ui import shell
        self.pill = Dot()            # the old header state; the mini status shows it now
        self.sidebar = shell.Sidebar(sections(), tr(f"Версия {product.VERSION}", f"Version {product.VERSION}"),
                                     tr("Поиск настроек", "Search settings"))
        self.sidebar.chosen.connect(self.select_page)
        self.search_wait_settings = QTimer(self.sidebar, singleShot=True, interval=140)
        self.search_wait_settings.timeout.connect(self.search_settings)
        self.sidebar.searched.connect(lambda _text: self.search_wait_settings.start())
        self.sidebar.unfold.connect(self.focus_settings_search)
        self.sidebar.language.clicked.connect(self.switch_language)
        self.sidebar.theme.clicked.connect(lambda _checked=False: self.switch_theme())
        self.sidebar.status.clicked.connect(lambda: self.select_page(HOME_PAGE))
        self.theme_button = self.sidebar.theme
        self.paint_switch_icons(animate=False)
        self.nav = self.sidebar.items
        header = self.sidebar.brand
        self.names = self.sidebar.names
        root.addWidget(self.sidebar)

        main = QWidget()
        column = QVBoxLayout(main)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(0)
        topbar = QWidget()
        topbar.setFixedHeight(px(36))
        top = QHBoxLayout(topbar)
        top.setContentsMargins(px(18), 0, 0, 0)
        top.addStretch()
        self.window_controls = WindowControls(self, height=px(36))
        self.window_controls.sync()
        top.addWidget(self.window_controls, 0, Qt.AlignmentFlag.AlignTop)
        column.addWidget(topbar)

        self.pages = FadeStack()
        self.toast = None
        self.footer = wrapped("", "small")
        for builder in (self.home_page, self.sites_page, self.settings_page, self.servers_page):
            page = QWidget(objectName="page")
            builder(page)
            self.pages.addWidget(page)
        column.addWidget(self.pages, 1)
        self.footer.setMaximumWidth(px(860))
        self.footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.footer_holder = QHBoxLayout()
        self.footer_holder.addStretch(1)
        self.footer_holder.addWidget(self.footer, 100)
        self.footer_holder.addStretch(1)
        column.addLayout(self.footer_holder)
        root.addWidget(main, 1)
        self.drag_areas = [topbar, header]
        self.layout().addWidget(self.content)
        from ui.shell import Toast
        self.toast = Toast(self.content)
        if old is not None:
            old.hide()
            old.deleteLater()
        self.select_page(self.page_index)
        self.refresh_cleanup()
        self.refresh_rules()
        if self.data:
            self.apply_snapshot(self.data)
        self.show_home()
        if getattr(self, "setup_busy", False) and getattr(self, "setup_display", None):
            self.hero.show_state(*self.setup_caption)
            self.sidebar.status.show_state(*self.setup_mini)
            self.hero.progress_value = self.setup_display[1]
            self.hero.show_steps(*self.setup_display)
            self.hero.bar.setValue(round(self.setup_display[1] * 1000))
        self.adapt()
        self.setFocusPolicy(Qt.FocusPolicy.ClickFocus)
        self.setFocus()
        QShortcut(QKeySequence("Ctrl+K"), self.content, activated=self.focus_settings_search)
        QShortcut(QKeySequence("Ctrl+F"), self.content, activated=self.focus_settings_search)
        if self.isVisible():
            self.prepare()

    def focus_settings_search(self):
        if self.pages.currentIndex() == SITES_PAGE:
            self.catalog.search.setFocus()
            return
        self.sidebar.set_compact(False)      # folded: it opens for the search and folds again afterwards
        self.sidebar.search.setFocus()

    def search_settings(self):
        """The sidebar's search: results take the place of the page; an empty field brings the page back."""
        text = self.sidebar.search.text().strip()
        if not text:
            self.select_page(self.page_index)
            return
        self.ensure_settings()
        self.sidebar.set_current(None)
        self.settings_area.find(text, [(place, title) for _caption, part in sections() for place, title, *_rest in part])
        self.pages.show_page(SETTINGS_PAGE)

    def paint_switch_icons(self, animate=True):
        """The icons show what they switch TO: «EN» in Russian, «RU» in English; a moon in light, a sun in dark."""
        english = tr("ru", "en") == "en"
        self.sidebar.language.show_symbol(text="RU" if english else "EN", animate=animate)
        self.sidebar.language.set_tip("Переключить на русский" if english else "Switch to English")
        dark = C["name"] == "dark"
        self.sidebar.theme.show_symbol("sun" if dark else "moon", animate=animate)
        self.sidebar.theme.set_tip(tr("Светлая тема", "Light theme") if dark else tr("Тёмная тема", "Dark theme"))

    def lane(self, page, scroll=True):
        """A page column: content up to 860 px in the middle of the window; returns its layout."""
        outer = QVBoxLayout(page)
        outer.setContentsMargins(0, 0, 0, 0)
        content = QWidget(objectName="list")
        centered = QHBoxLayout(content)
        centered.setContentsMargins(0, 0, 0, 0)
        inner = QWidget(objectName="list")
        inner.setMaximumWidth(px(CONTENT_MAX))
        centered.addWidget(inner)
        box = QVBoxLayout(inner)
        box.setSpacing(px(9))
        self.lanes.append(box)
        if scroll:
            area = QScrollArea(widgetResizable=True)
            area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            area.setFrameShape(QFrame.Shape.NoFrame)
            area.setWidget(content)
            outer.addWidget(area)
        else:
            outer.addWidget(content)
        return box

    def page_head(self, box, title, subtitle, action=None):
        head = QHBoxLayout()
        head.setSpacing(px(12))
        words = QVBoxLayout()
        words.setSpacing(px(4))
        words.addWidget(label(title, "pageTitle"))
        note = wrapped(subtitle, "pageSub")
        words.addWidget(note)
        head.addLayout(words, 1)
        if action is not None:
            head.addWidget(action, 0, Qt.AlignmentFlag.AlignBottom)
        box.addLayout(head)
        box.addSpacing(px(20))
        return note

    def adapt(self):
        """Fit the layout to the window: below 720 px the sidebar folds to icons; margins get tighter."""
        if self.content is None:
            return
        from ui.tokens import COMPACT_BELOW
        width = self.width()
        compact, narrow = width < px(COMPACT_BELOW), width < px(700)
        self.sidebar.set_compact(compact and not self.sidebar.search.hasFocus())
        margin = px(18) if narrow else px(28) if compact else px(40)
        for box in self.lanes:
            box.setContentsMargins(margin, px(4), margin, px(24))
        for box in self.page_boxes:
            box.setContentsMargins(0, 0, 0, 0)
        self.footer.setContentsMargins(margin, 0, margin, px(8))
        for tag in self.tags:
            try:
                tag.setVisible(not narrow)
            except RuntimeError:
                pass
        if getattr(self, "search", None) is not None:
            self.search.setMinimumWidth(px(110))
            tight = width - self.sidebar.width() - 2 * margin < px(660)
            self.servers_line.setDirection(QBoxLayout.Direction.TopToBottom if tight else
                                           QBoxLayout.Direction.LeftToRight)
            self.search.setMaximumWidth(QWIDGETSIZE_MAX if tight else px(210))
            self.count.setVisible(not narrow)

    def select_page(self, index):
        """Open a place: HOME_PAGE, SITES_PAGE, SERVERS_PAGE, or "group" / "group/page" of the settings;
        (1, tab) of the old Internet page."""
        place = "app" if index == SETTINGS_PAGE else MOVED.get(index, index)
        if isinstance(place, tuple):
            page, tab = place
            place = LEGACY_TABS.get(tab, PROTECTION_PAGE) if page == 1 else page
        if self.sidebar.search.text():
            self.sidebar.search.blockSignals(True)
            self.sidebar.search.clear()
            self.sidebar.search.blockSignals(False)
        if isinstance(place, str):
            self.ensure_settings()
        if place == SITES_PAGE and not getattr(self, "sites_loaded", False):
            self.sites_loaded = True
            self.refresh_rules()
        if (place == SITES_PAGE and not getattr(self, "loading_programs", False) and
                (not site_icons.PROGRAMS["time"] or time.monotonic() - site_icons.PROGRAMS["time"] > 600)):
            self.loading_programs = True
            run_task(self, site_icons.installed_programs, self.programs_ready)
        if isinstance(place, str):
            group, _, sub = place.partition("/")
            self.page_index = place
            self.sidebar.set_current(group)
            self.settings_area.show_group(group, sub or None)
            self.pages.show_page(SETTINGS_PAGE)
            return
        self.page_index = place
        self.sidebar.set_current(place)
        self.pages.show_page(place)

    def settings_opened(self, place):
        """A group or one of its pages was opened in Settings."""
        if self.pages.currentIndex() == SETTINGS_PAGE:
            self.page_index = place
        self.host_privacy(place)

    def open_privacy(self, tab):
        """The privacy center asks for one of its parts; it lives on the page for that part."""
        self.privacy_tab = tab
        self.select_page(PRIVACY_PLACES[tab])

    def host_privacy(self, place):
        """Move the one privacy center into the page being opened and show the part that belongs there."""
        holder = getattr(self, "privacy_hosts", {}).get(place)
        if holder is None:
            return
        if self.privacy is None:
            import privacy_center
            self.privacy = privacy_center.PrivacyCenter(self)
        if self.privacy.parentWidget() is not holder:
            holder.layout().addWidget(self.privacy, 1)
        self.privacy.show()
        tab = getattr(self, "privacy_tab", None)
        if tab is None or PRIVACY_PLACES.get(tab) != place:
            tab = {WINDOWS_PAGE: 0, PROGRAMS_PAGE: 1 + getattr(self, "programs_view", 0), HISTORY_PAGE: 3}[place]
        self.privacy_tab = tab
        self.privacy.show_part(tab)
        if tab == 0 and not self.privacy.findings and not self.privacy.working and self.snapshot.isRunning():
            QTimer.singleShot(500, self.privacy.first_look)     # the page answers at once instead of asking to press
        if place == PROGRAMS_PAGE and hasattr(self, "programs_switch"):
            self.programs_switch.set_current(tab - 1)

    def open_place(self, place):
        name, tab = place
        page = {"internet": INTERNET_PAGE, "apps": PROGRAMS_PAGE, "windows": WINDOWS_PAGE}[name]
        self.select_page((1, tab) if name == "internet" and tab is not None else page)

    # ------------------------------------------------------------ Главная

    def home_page(self, page):
        from ui.home import Hero, LinkRow
        box = self.lane(page)
        self.page_head(box, tr("Главная", "Home"), tr("Здесь видно, работает ли VPN и что ещё можно включить.",
                                                     "Shows whether the VPN works and what else you can turn on."))
        self.hero = Hero()
        self.hero.action.connect(self.home_action)
        box.addWidget(self.hero)
        if not privacy_guard.settings()["clock_told"]:
            self.clock_watch = QTimer(page, interval=3000)      # the background program moves the clock
            self.clock_watch.timeout.connect(self.clock_news)
            self.clock_watch.start()
        box.addWidget(label(tr("Ваш VPN", "Your VPN"), "section"))
        self.home_connection = LinkRow(tr("Сервер", "Server"), tr("Ещё не проверен", "Not checked yet"), chevron=True)
        self.home_connection.clicked.connect(lambda: self.select_page(SERVERS_PAGE))
        box.addWidget(self.home_connection)
        self.home_sites = LinkRow(tr("Сайты и приложения", "Sites and apps"), tr(
            "Выберите, что открывать через VPN, а что напрямую", "Choose what opens through the VPN and what directly"))
        self.home_sites.clicked.connect(lambda: self.select_page(SITES_PAGE))
        box.addWidget(self.home_sites)
        box.addWidget(label(tr("Ещё безопаснее", "Even safer"), "section"))
        self.home_kill = LinkRow("Kill switch", tr("Если VPN пропадёт, интернет закроется и ваш адрес никто не увидит",
                                                   "If the VPN drops, the internet closes and nobody sees your address"))
        self.home_kill.clicked.connect(lambda: self.select_page(PROTECTION_PAGE))
        box.addWidget(self.home_kill)
        self.home_steel = Switch(tone="steel")
        self.home_steel.clicked.connect(self.set_steel)
        self.home_steel_row = set_row(tr("Kill switch для сайтов", "Kill switch for sites"), " ", self.home_steel)
        box.addWidget(self.home_steel_row)
        box.addWidget(label(tr("Если что-то не так", "If something's wrong"), "section"))
        leaks = LinkRow(tr("Проверить утечки", "Check for leaks"),
                        tr("Какую страну, время и адрес видят сайты", "Which country, time and address sites see"))
        leaks.clicked.connect(lambda: self.select_page("check"))
        box.addWidget(leaks)
        lost = LinkRow(tr("Пропал интернет", "Internet is gone"), tr("Яйцегейт вернёт всё как было", "Yaytsegate puts everything back"))
        lost.clicked.connect(lambda: self.select_page("help"))
        box.addWidget(lost)
        box.addStretch()
        regroup(box)

    def clock_news(self):
        """One message in the program's life: the clock moves with the VPN country. Home stays for the VPN."""
        if (not self.isActiveWindow() or self.isMinimized() or QApplication.activeModalWidget() is not None
                or QApplication.activePopupWidget() is not None or getattr(self, "setup_busy", False)):
            return
        from ui import timecard
        data = privacy_guard.settings()
        kind, own, there, country = timecard.facts()
        if data["clock_told"]:
            self.clock_watch.stop()
        elif kind == "ask":
            self.clock_watch.stop()
            privacy_guard.update(clock_told=True)
            self.time_choice("on" if timecard.ask(self, there, country, tr(
                "Адрес у вас из одной страны, а часы из другой: так сайт замечает VPN.",
                "Your address is from one country and your clock from another: that's how a site notices a VPN."))
                else "off")
        elif kind == "moved" or data["zone_follow"] == "on" and appearance().get("setup_told"):
            self.clock_watch.stop()
            privacy_guard.update(clock_told=True)
            if timecard.tell(self, own, there, country, kind == "moved"):
                self.time_choice("back")

    def time_choice(self, key):
        """Let the clock follow the VPN, never do it, or bring the person's own time back."""
        import clock
        if key == "off" and clock.changed():
            key = "back"
        if key != "back":
            privacy_guard.update(zone_follow=key, vpn_clock=False)
            self.follow_row_sync()
            self.notify(tr("Готово. Когда часы переведутся, Яйцегейт сообщит.",
                           "Done. Yaytsegate tells you when the clock moves.") if key == "on" else
                        tr("Часы останутся вашими. Поменять решение можно в настройках.",
                           "The clock stays yours. You can change your mind in Settings."))
            return

        def back():
            clock.restore()
            # otherwise the next site from the list would move it again within a minute
            privacy_guard.update(zone_follow="off")

        def done(_result, error):
            self.follow_row_sync()
            if error:
                alert(self, tr("Часы компьютера", "The computer's clock"), str(error))
            else:
                self.notify(tr("Ваше время вернулось. Сайты теперь видят его.",
                               "Your own time is back. Sites see it now."))
        run_task(self, back, done)

    def follow_row_sync(self):
        if hasattr(self, "follow_switch"):
            data = privacy_guard.settings()
            self.follow_switch.setChecked(data["zone_follow"] == "on")
            if hasattr(self, "vpn_clock"):
                import clock
                preview = clock.preview_enabled()
                self.vpn_clock.setChecked(preview)
                self.own_clock.setEnabled(not preview)

    def home_memory(self):
        data = appearance()
        check = data.get("home_check") if isinstance(data.get("home_check"), dict) else None
        steel = data.get("steel_check") if isinstance(data.get("steel_check"), dict) else None
        return check, steel

    def home_state(self):
        """(state, title, text, actions, when, mini title, mini note) from the last checks and the live snapshot.
        Priority as in the design: working → fail → leak → attention → steel → ok → plain."""
        data = self.data or {}
        check, steel = self.home_memory()
        client = data.get("client")
        strict = (data.get("strict") or {}).get("enabled")
        firewall_info = data.get("firewall")
        now = time.time()
        when = checked_at_text(check.get("at") if check else 0)
        if getattr(self, "setup_busy", False) or getattr(self, "steel_busy", False):
            return None
        kill = data.get("kill") or {}
        if kill.get("requested") and kill.get("status") in ("conflict", "overridden", "firewall-off"):
            self.home_live = True
            return ("fail", tr("Kill switch не работает", "The kill switch isn't working"),
                    tr("Правило другой программы пускает в интернет без VPN.", "Another program's rule lets traffic out without "
                                                                  "the VPN.")
                    if kill["status"] == "conflict" else
                    tr("Брандмауэр Windows выключен, или его настройки меняет другая программа.", "Windows Firewall is off, or another program controls its "
                                                      "settings."),
                    [("review_firewall", tr("Открыть настройки", "Open settings"), "big")],
                    "", tr("Проверьте защиту", "Check protection"), tr("Брандмауэр", "Firewall"))
        fresh = check is not None and now - check.get("at", 0) < 7 * 86400
        # a problem seen now (not by the last check): the last check's list would contradict the header
        self.home_live = True
        if (data.get("vpn_start") or {}).get("leftover") or (data.get("vpn_start") or {}).get("pending"):
            # a v2rayN setup cut off in the middle (sleep, a killed process): its saved state is waiting. This
            # window runs no setup now (setup_busy is checked above), so even a fresh pending file is left over
            return ("fail", tr("Настройка v2rayN прервалась", "The v2rayN setup was cut off"),
                    tr("TUN включился не до конца. Яйцегейт сохранил прежние настройки v2rayN и может их вернуть.", "TUN didn't finish turning on. "
                                                                            "Yaytsegate saved v2rayN's old settings "
                                                                            "and can bring them back."),
                    [("recover_vpn", tr("Вернуть как было", "Put it back"), "big")], when,
                    tr("Остался шаг", "One step left"), tr("Настройка прервалась", "Setup cut off"))
        if check is None and not data.get("installed"):
            self.home_live = False
            return ("plain", tr("Давайте настроим Яйцегейт", "Let's set up Yaytsegate"),
                    tr("Нажмите «Настроить», и Яйцегейт всё сделает сам. VPN может перезапуститься, это несколько секунд. "
                       "Что именно настроить, можно выбрать: значок справа от кнопки.",
                       "Press “Set up” and Yaytsegate does everything itself. The VPN may restart, that takes a few "
                       "seconds. To choose what exactly to set up, use the icon to the right of the button."),
                    [("setup", tr("Настроить", "Set up"), "big")], "",
                    tr("Можно начинать", "Ready to start"), tr("Нажмите «Настроить»", "Press “Set up”"))
        if data and client is None:
            return ("fail", tr("VPN-программа не найдена", "No VPN app found"),
                    tr("Яйцегейт не заменяет VPN, а работает вместе с ним, например с v2rayN. Покажите, где стоит ваша "
                       "программа.",
                       "Yaytsegate doesn't replace a VPN, it works with one, such as v2rayN. Show where your app is."),
                    [("find_vpn", tr("Указать программу", "Point to the app"), "big")], when,
                    tr("Выберите программу", "Choose the app"), tr("VPN не найден", "No VPN found"))
        if client is not None and not display_running(data):
            return ("fail", tr("VPN не запущен", "The VPN isn't running"),
                    tr(f"Пока {client.name} не запущен, сайты из списка не откроются.",
                       f"While {client.name} isn't running, sites on the list won't open."),
                    [("launch_vpn", tr("Запустить VPN", "Start the VPN"), "big")], when,
                    tr("VPN не запущен", "The VPN isn't running"), tr("Нажмите «Запустить»", "Press “Start”"))
        vpn_start = data.get("vpn_start") or {}
        if client is not None and vpn_start.get("problem"):
            code, text = vpn_start["problem"]
            return ("attention" if code != "no-tun" else "fail",
                    tr("v2rayN нужно подтвердить", "v2rayN needs confirming") if code == "changed" else
                    tr("TUN не поднялся", "TUN is down"), text,
                    [("setup_start", tr("Подтвердить", "Confirm"), "big")] if code == "changed" else
                    [("restart_vpn", tr("Перезапустить v2rayN", "Restart v2rayN"), "big")], when,
                    tr("Остался шаг", "One step left") if code == "changed" else tr("VPN не отвечает", "The VPN doesn't answer"),
                    tr("TUN не работает", "TUN is down") if code == "no-tun" else when)
        if client is not None and vpn_start.get("server"):
            code, text = vpn_start["server"]
            return ("attention", tr("Проверьте сервер VPN", "Check the VPN server"), text,
                    [("open_vpn", tr("Выбрать сервер в v2rayN", "Pick a server in v2rayN"), "big"),
                     ("check", tr("Проверить снова", "Check again"), "secondary")], when,
                    tr("Остался шаг", "One step left"),
                    tr("Сервер не отвечает", "The server doesn't answer") if code == "down" else
                    tr("Сервера больше нет", "The server is gone") if code == "gone" else
                    tr("Сервер изменился", "The server changed"))
        stale = self.stale_reason(check, data) if fresh else None
        if stale is not None:
            return stale
        self.home_live = False
        if not fresh:
            return ("plain", tr("Проверим VPN ещё раз?", "Check the VPN again?")
                    if check else tr("Проверим, как работает VPN?", "Check how the VPN works?"),
                    tr("Проверка покажет, отвечает ли VPN и какой адрес видят сайты.",
                       "The check shows whether the VPN answers and which address sites see."),
                    [("check", tr("Проверить", "Check"), "big")], when,
                    tr("Можно проверить", "Ready to check"), tr("Нажмите «Проверить»", "Press “Check”"))
        outcome = check.get("outcome", "ok")
        if outcome == "leak" and check.get("title") == tr("VPN не отвечает", "The VPN does not answer"):
            import leak_check       # saved by 1.21.0: it took one silent site for a leak and kept the raw error
            check = dict(check, text=leak_check.silent_text(), action="check",
                         action_text=tr("Проверить снова", "Check again"))
            outcome = "fail"
        if outcome == "fail":
            return ("fail", check.get("title") or tr("VPN не отвечает", "The VPN doesn't answer"),
                    check.get("text", ""), [(check.get("action") or "servers",
                                             check.get("action_text") or tr("Переключить сервер", "Switch server"),
                                             "big")], when, tr("VPN не отвечает", "The VPN doesn't answer"), when)
        if outcome == "leak":
            return ("leak", check.get("title") or tr("Сайты видят ваш адрес", "Sites see your address"),
                    check.get("text", ""),
                    [("leaks", tr("Закрыть утечку", "Close the leak"), "big")], when, tr("Закройте утечку", "Close the leak"), when)
        if outcome == "attention":
            return ("attention", check.get("title") or tr("Остался один шаг", "One step left"), check.get("text", ""),
                    [(check.get("action") or "leaks", check.get("action_text") or tr("Исправить", "Fix"), "big")],
                    when, tr("Остался шаг", "One step left"), when)
        if data.get("unresolved_apps"):
            return ("attention", tr("Проверьте приложение", "Check an app"),
                    tr("Файл программы не нашёлся. Откройте её карточку и выберите файл заново.",
                       "The program's file wasn't found. Open its card and choose the file again."),
                    [("review_apps", tr("Сайты и приложения", "Sites and apps"), "big")], when,
                    tr("Проверьте приложение", "Check an app"), tr("Не подтверждено", "Not confirmed"))
        if strict and firewall_info and firewall_info[0] and not firewall_info[1]:
            return ("attention", tr("Остался один шаг", "One step left"),
                    tr("Чтобы настроить брандмауэр, нужно разрешение Windows. Она спросит один раз.",
                       "Setting up the firewall needs Windows' permission. It asks once."),
                    [("firewall", tr("Разрешить", "Allow"), "big")], when,
                    tr("Остался шаг", "One step left"), tr("Разрешить брандмауэр", "Allow the firewall"))
        if strict:
            # steel only while the block of direct exit is in force now (the firewall has exactly the wanted
            # rules) and was confirmed by its check; an unknown firewall state is not a confirmation
            if site_access.verified(data, steel):
                steel_when = checked_at_text(steel.get("at", 0))
                return ("steel", tr("VPN работает, сайты под защитой", "The VPN works, sites are protected"),
                        tr("Сайты и приложения из списка без VPN не откроются. Это касается браузеров, которые "
                           "используют прокси Windows.",
                           "Sites and apps on the list won't open without the VPN. This covers browsers that use the "
                           "Windows proxy."),
                        [("check", tr("Проверить снова", "Check again"), "secondary")], steel_when,
                        tr("Полная защита", "Full protection"), steel_when)
            return ("attention", tr("Проверьте kill switch для сайтов", "Check the kill switch for sites"),
                    (steel or {}).get("why") or tr("Яйцегейт ещё не проверял, закрыт ли выход без VPN.",
                                                   "Yaytsegate hasn't checked yet that the way out without the VPN "
                                                   "is closed."),
                    [("steel", tr("Проверить", "Check"), "big")], when,
                    tr("Остался шаг", "One step left"), tr("Не подтверждено", "Not confirmed"))
        return ("ok", tr("VPN работает", "The VPN works"),
                tr("Весь компьютер выходит в интернет через VPN. Сайты видят адрес VPN, а не ваш.",
                   "The whole computer goes online through the VPN. Sites see the VPN's address, not yours.")
                if check.get("mode") == "tun" else
                tr("Сайты видят адрес VPN, а не ваш.", "Sites see the VPN's address, not yours."),
                [("check", tr("Проверить снова", "Check again"), "secondary")], when,
                tr("VPN работает", "The VPN works"), when)

    def stale_reason(self, check, data):
        """The last check no longer holds when what it depended on changed since: TUN turned off or on, another
        VPN app, another proxy port. Then Home says what changed instead of the old result."""
        client = data.get("client")
        if not check or client is None:
            return None
        when = checked_at_text(check.get("at", 0))
        vpn_start = data.get("vpn_start") or {}
        tun_now = vpn_start.get("tun") if vpn_start else data.get("tun")
        mode = check.get("mode")
        if mode is None:   # a check saved by 1.17.0 and older: it said TUN works in one of its lines
            mode = "tun" if any(len(item) > 1 and item[0] == "ok" and ("TUN включён" in item[1] or "TUN is on" in item[1])
                                for item in check.get("items") or []) else None
        if mode == "tun" and tun_now is False:
            return ("attention", tr("TUN выключен", "TUN is off"),
                    tr("TUN выключили после проверки. Игры, консоль и другие программы без прокси теперь выходят "
                       "мимо VPN.", "TUN was turned off after the check. Games, the console and other "
                                               "programs without a proxy now go around the VPN."),
                    [("setup_tun", tr("Включить TUN", "Turn on TUN"), "big")], when,
                    tr("Остался шаг", "One step left"), tr("TUN выключен", "TUN is off"))
        port = data.get("vpn_port")
        success = check.get("outcome", "ok") == "ok"
        if success and (not port or tun_now is None):
            return ("attention", tr("Проверьте VPN", "Check the VPN"),
                    tr("VPN не отвечает. Проверьте, запущен ли он и работает ли сервер.", "The VPN isn't answering. Check that it's running "
                                                                "and the server works.")
                    if not port else tr("Яйцегейт не смог узнать, включён ли TUN.", "Yaytsegate couldn't tell whether TUN is on."),
                    [("check", tr("Проверить снова", "Check again"), "big")], when,
                    tr("Не проверено", "Not checked"), tr("Проверьте VPN", "Check the VPN"))
        changed = ((check.get("client") and check["client"] != client.name) or (mode == "proxy" and tun_now) or
                   (check.get("port") and (port or success) and port != check["port"]) or
                   (success and (not check.get("port") or not check.get("client") or
                                 (mode == "tun" and check.get("route_version") != 2))))
        if changed:
            return ("plain", tr("Настройки VPN поменялись", "The VPN's settings changed"),
                    tr("Проверьте ещё раз, это меньше минуты.", "Check again, it takes less than a minute."),
                    [("check", tr("Проверить снова", "Check again"), "big")], when,
                    tr("Можно проверить", "Ready to check"), tr("Настройки поменялись", "Settings changed"))
        return None

    def show_home(self):
        if getattr(self, "hero", None) is None:
            return
        state = self.home_state()
        if state is not None:
            egg_state, title, text, actions, when, mini_title, mini_note = state
            for long in ("Проверено ", "Checked "):     # the mini status is narrow: «Сегодня в 14:20»
                if mini_note.startswith(long):
                    mini_note = mini_note[len(long):][:1].upper() + mini_note[len(long):][1:]
            if (self.data.get("installed") and egg_state in ("attention", "leak", "fail")
                    and len(actions) == 1 and actions[0][0] not in ("check", "recover_vpn", "allow")):
                actions = [*actions, ("check", tr("Проверить снова", "Check again"), "secondary")]
            self.hero.show_state(egg_state, title, text, actions, when)
            self.hero.show_steps([])
            check, _steel = self.home_memory()
            items = (check or {}).get("items") or []
            self.hero.show_details([(title_, {"ok": "done", "warn": "warn", "bad": "fail",
                                              "unknown": "unknown"}.get(state_, "done"))
                                    for state_, title_ in items]
                                   if egg_state not in ("plain",) and not getattr(self, "home_live", False) else [])
            self.sidebar.status.show_state(egg_state, mini_title, mini_note)
            self.sidebar.brand_egg.set_state(egg_state)
        data = self.data or {}
        strict = bool((data.get("strict") or {}).get("enabled"))
        if not getattr(self, "steel_busy", False):
            self.home_steel.setChecked(strict)
            if hasattr(self, "strict_toggle"):
                self.strict_toggle.setChecked(strict)
        _check, steel = self.home_memory()
        note = (tr("Проверено в ", "Checked at ") + time.strftime("%H:%M", time.localtime(steel["at"]))
                if strict and site_access.verified(data, steel) else tr("Включён, но ещё не проверен",
                                                                         "On, but not checked yet") if strict else
                tr("Сайты и приложения из списка откроются только через VPN.",
                   "Sites and apps on your list open only through the VPN."))
        describe(self.home_steel_row, note)
        if hasattr(self, "strict_row"):
            describe(self.strict_row, tr("Работает в браузерах, которые используют прокси Windows.",
                                         "Works in browsers that use the Windows proxy.") + (" " + note if strict else ""))
        if not getattr(self, "sites_loaded", True):
            rows = getattr(self, "rules", ())
            parents = {r.id for r in rows if r.kind == "site"}
            sites = [r for r in rows if r.kind == "site" or r.parent not in parents]
        else:
            sites = [entry.rule for entry in getattr(getattr(self, "catalog", None), "entries", [])]
        through = sum(rule.route != "direct" for rule in sites)
        self.home_sites.set_text(value=tr(f"Через VPN: {through}", f"Through VPN: {through}") if sites else "")
        kill = strict_gate.kill_mode(data["strict"]) if data.get("strict") else "off"
        detail = data.get("kill") or {}
        state = detail.get("state") or {}
        verified = (detail.get("status") == "on" if kill == "all" else
                    state.get("apps_verified") and not state.get("skipped") and
                    all((state.get("profiles") or {}).get(name, {}).get("enabled")
                        for name in ("Domain", "Private", "Public")) and
                    all(Path(item["exe"]).is_file() for item in strict_gate.kill_apps(data.get("strict"))))
        self.home_kill.set_text(value=tr("Выключен", "Off") if kill == "off" else
                                tr("Не подтверждён", "Not confirmed") if not verified else
                                tr("Для выбранных", "For chosen") if kill == "apps" else tr("Включён", "On"))
        self.sidebar.item(SITES_PAGE).set_count(str(len(sites)) if sites else "")
        text, tone = getattr(self, "connection_summary", (tr("Ещё не проверено", "Not checked yet"), None))
        self.home_connection.set_text(note=text, tone=tone)

    def home_action(self, key):
        if key == "choose":
            self.open_setup()
        elif key in ("setup", "setup_tun", "setup_start"):
            self.run_setup(chosen=self.setup_choice({"setup_tun": {"tun", "vpnstart"},
                                                     "setup_start": {"vpnstart"}}.get(key, set())))
        elif key == "allow":   # after a refusal: the same choice again, with the one prompt it needs
            self.run_setup(chosen={"autostart", "firewall", "vpnstart", "tun", "check"} -
                           set(appearance().get("setup_declined") or ()))
        elif key == "check":
            self.run_setup(check_only=True)
        elif key == "update_helper":
            self.allow_firewall()
        elif key == "recover_vpn":
            self.recover_vpn()
        elif key == "review_firewall":
            self.select_page(PROTECTION_PAGE)
        elif key == "review_apps":
            self.select_page(SITES_PAGE)
        elif key == "servers":
            self.select_page(SERVERS_PAGE)
        elif key == "leaks":
            self.check_leaks()
        elif key == "steel":
            self.set_steel(True)
        else:
            self.apply_fix(key)

    def remember_check(self, outcome, title="", text="", action=None, action_text="", items=(), **context):
        """context: what the result depends on (mode tun|proxy, client, port): Home drops the result once that
        changes."""
        save_appearance(home_check={"at": time.time(), "outcome": outcome, "title": title, "text": text,
                                    "action": action, "action_text": action_text,
                                    "items": [[state, item_title] for state, item_title in items], **context})

    def setup_choice(self, always=()):
        """What «Настроить» does without asking: every item but the ones unticked earlier in the list. `always`:
        what the pressed button itself promises («Включить TUN»)."""
        everything = {"autostart", "firewall", "vpnstart", "tun", "leaks", "check"}
        return everything - set(appearance().get("setup_declined") or ()) | set(always)

    def open_setup(self):
        """«Настроить»: a list of what will be done, every item ticked; then only the ticked ones are done."""
        if getattr(self, "setup_busy", False) or getattr(self, "steel_busy", False):
            return
        if "client" not in self.data:      # opened by the installer before the first look around has returned
            self.waiting_for_snapshot, self.waiting_sheet = True, True
            self.hero.show_state("working", tr("Ищем VPN-программу…", "Looking for the VPN app…"),
                                 tr("Пара секунд.", "A couple of seconds."))
            self.snapshot.refresh()
            return
        import browser_roles
        import browser_ui
        from ui import setup_sheet
        client = self.data.get("client")
        exe = getattr(getattr(client, "info", None), "exe", None) if getattr(client, "family", "") == "v2rayn" else None
        import gate
        try:
            if exe:
                gate.configs(Path(exe).parent)
        except OSError:
            self.find_vpn_folder()
            return
        if exe and clients.preferences().get("confirmed_v2ray") != str(exe):
            self.find_vpn_folder()
            return

        def browsers_ready():
            names, data = {name for name, _exe in browser_roles.installed()}, privacy_guard.settings()
            return all(data.get(f"{tier}_browser") in names for tier in ("daily", "private"))

        def look(sheet):
            def facts():
                import firewall
                ready = set()
                if integration.state() and self.data.get("installed"):
                    ready.add("autostart")
                if firewall.helper_state() == "ok":
                    ready.add("firewall")
                if exe is not None:
                    import v2rayn_setup
                    there = v2rayn_setup.facts(exe, v2rayn_setup.load().get("action"))
                    if there["task"] == "ok" and not there["others"]:
                        ready.add("vpnstart")
                    if there["settings"] and there["tun"]:
                        ready.add("tun")
                if browsers_ready():
                    ready.add("browsers")
                if privacy_guard.settings()["zone_follow"] == "on":
                    ready.add("clock")
                return ready
            run_task(self, facts, lambda ready, error: sheet.show_ready(ready)
                     if not error and shiboken6.isValid(sheet) else None)
        entries = setup_sheet.items(exe is not None)
        if exe:
            import gate
            location = tr("Уже установлен. ", "Already installed. ") + str(exe) + "\n" + tr(
                "Существующие профили · ", "Existing profiles · ") + str(gate.configs(Path(exe).parent) / "guiNDB.db")
            entries = [(key, title, location + "\n" + text if key == "vpnstart" else text)
                       for key, title, text in entries]
        entries.insert(-2, ("browser_guard", tr("Защитить все браузеры", "Protect all browsers"),
                            tr("Общие правила WebRTC и геолокации затронут все поддерживаемые браузеры, "
                               "включая те, которые вы пропустите. Снятие галочки сохранит текущие настройки.",
                               "WebRTC and location policies affect every supported browser, including skipped "
                               "ones. Untick to leave current settings unchanged.")))
        declined = set(appearance().get("setup_declined") or ())
        if privacy_guard.settings().get("vpn_clock"):
            declined.add("clock")
        if not privacy_guard.settings()["browser_guard"]:
            declined.add("browser_guard")
        chosen = setup_sheet.ask(self, entries, declined, look)
        if chosen is None:
            self.show_home()
            return
        picked = None
        if "browsers" in chosen:
            picked = browser_ui.pick_dialog(self, ("daily", "private", "stealth"), browser_roles.installed())
            if picked is None:
                self.show_home()
                return
            if not picked:
                chosen = chosen - {"browsers"}
        save_appearance(setup_declined=sorted({key for key, *_words in entries} - chosen))
        if "clock" in chosen:
            privacy_guard.update(zone_follow="on", vpn_clock=False)
        else:
            privacy_guard.update(zone_follow="off")
        save_appearance(setup_told=True)
        self.follow_row_sync()
        self.select_page(HOME_PAGE)
        self.run_setup(chosen=chosen, browsers=picked)

    def run_setup(self, check_only=False, chosen=None, browsers=None):
        """«Настроить» (section 6): real steps; a step that fails is marked, the rest go on; the one problem with
        the highest priority is shown afterwards. For v2rayN the same one Windows prompt also turns on TUN and the
        quiet start with Windows (v2rayn_setup) — and no prompt at all when everything is in place already. Every
        row is a fact read after the step (done, a concrete problem, or «не проверено» with the reason), never the
        mere absence of an error.
        check_only («Проверить снова»): the same checks with no Windows prompt, no restart of v2rayN and no new
        task: only what is there now.
        chosen: the ticked items of ui.setup_sheet (None: all of them). What is unticked is neither done nor
        reported as a problem later."""
        if getattr(self, "setup_busy", False) or getattr(self, "steel_busy", False):
            return
        if "client" not in self.data:
            # At first launch the installer opens the window before discovery has returned.
            self.waiting_for_snapshot = True
            self.waiting_check_only = check_only
            self.snapshot.refresh()
            return
        self.setup_busy = True
        everything = {"autostart", "firewall", "vpnstart", "tun", "leaks", "check"}
        declined = set(appearance().get("setup_declined") or ()) if check_only or chosen is None else set()
        if chosen is None:
            chosen = everything - (declined if check_only else set())
        declined |= everything - chosen if not check_only else set()
        client = self.data.get("client")
        v2rayn = client is not None and getattr(client, "family", "") == "v2rayn" and \
            getattr(getattr(client, "info", None), "exe", None) is not None
        def want(key):
            return check_only or key in chosen
        names = []
        if want("autostart"):
            names.append(("autostart", tr("Проверяем запуск с Windows", "Checking the start with Windows")
                          if check_only else tr("Включаем запуск с Windows", "Turning on the start with Windows")))
        if not check_only and browsers:
            names.append(("browsers", tr("Ставим и настраиваем браузеры", "Installing and setting up the browsers")))
        names.append(("client", tr("Ищем VPN-программу", "Looking for the VPN app")))
        if want("firewall"):
            names.append(("firewall", tr("Проверяем брандмауэр", "Checking the firewall") if check_only else
                          tr("Готовим брандмауэр", "Preparing the firewall")))
        if v2rayn and want("tun"):
            names.append(("tun", tr("Включаем TUN", "Turning on TUN") if not check_only else
                          tr("Проверяем TUN", "Checking TUN")))
        if v2rayn and want("vpnstart"):
            names.append(("vpnstart", tr("Настраиваем запуск v2rayN с Windows", "Setting up v2rayN with Windows")
                          if not check_only else tr("Проверяем запуск v2rayN с Windows",
                                                    "Checking v2rayN with Windows")))
        if not check_only and chosen & {"leaks", "browser_guard"}:
            names.append(("leaks", tr("Применяем настройки защиты", "Applying protection settings")))
        if want("check"):
            names.append(("servers", tr("Проверяем серверы", "Checking the servers")))
            if v2rayn:
                names.append(("route", tr("Проверяем программы без прокси", "Checking programs without the proxy")))
            names.append(("sites", tr("Проверяем, что видят сайты", "Checking what sites see")))
        keys = [key for key, _text in names]
        steps = [[text, "run" if index == 0 else "wait"] for index, (_key, text) in enumerate(names)]
        found = {"problems": [], "items": [], "tun": None, "mode": None}
        self.setup_caption = ("working", tr("Проверяем…", "Checking…") if check_only else
                             tr("Настраиваем…", "Setting up…"),
                             tr("Меньше минуты.", "Less than a minute.") if check_only else
                             tr("Меньше минуты. Windows может один раз спросить разрешение.", "Less than a minute. Windows may ask for permission once."))
        self.setup_mini = ("working", tr("Проверяем…", "Checking…") if check_only else
                                       tr("Настраиваем…", "Setting up…"), tr("Меньше минуты", "Under a minute"))
        self.hero.show_state(*self.setup_caption)
        self.sidebar.status.show_state(*self.setup_mini)
        self.hero.show_details([])

        def show(progress):
            self.setup_display = ([(text, state) for text, state in steps], progress)
            self.hero.show_steps(*self.setup_display)

        def mark(key, state, title=None):
            if key not in keys:      # its tick was taken off
                return
            index = keys.index(key)
            steps[index][1] = state
            if title:
                steps[index][0] = title
            if index + 1 < len(steps) and steps[index + 1][1] == "wait":
                steps[index + 1][1] = "run"
            found["items"].append(({"done": "ok", "warn": "warn", "unknown": "unknown"}.get(state, "bad"),
                                   title or names[index][1]))
            show((index + 1) / len(steps))

        def problem(rank, outcome, title, text, action, action_text):
            found["problems"].append((rank, outcome, title, text, action, action_text))

        show(0.04)
        exe = Path(sys.executable).resolve()

        def step_autostart():
            if check_only or "autostart" not in chosen:
                return
            integration.prepare_global(exe)
            DISABLED.unlink(missing_ok=True)

        def step_browsers():
            import browser_ui
            return browser_ui.place_all(browsers)

        def browsers_done(_result, error):
            import browser_ui
            browser_ui.report(self, _result, error)
            if error:
                diagnostics.log_error("setup browsers", error)
                mark("browsers", "warn", tr("Не все браузеры установились. Попробуйте ещё раз в разделе «Браузеры»",
                                            "Some browsers didn't install. Try again in “Browsers”"))
            else:
                mark("browsers", "done", tr("Выбор браузеров применён", "Browser choices applied"))
            self.refresh_browsers()
            find_client()

        import incident
        import updates

        def after_autostart(_result, error):
            if error:
                diagnostics.log_error("setup autostart", error)
                problem(3, "attention", tr("Остался один шаг", "One step left"),
                        tr("Не получилось включить запуск вместе с Windows: ", "Couldn't start with Windows: ") +
                        str(error), "setup", tr("Попробовать снова", "Try again"))
            mark("autostart", "warn" if error else "done")
            if "browsers" in keys:
                run_task(self, step_browsers, browsers_done)
            else:
                find_client()

        def find_client():
            if client is None:
                problem(1, "fail", tr("VPN-программа не найдена", "No VPN app found"),
                        tr("Яйцегейт работает вместе с VPN, например с v2rayN. Покажите, где стоит ваша программа, и "
                           "настройка продолжится.", "Yaytsegate works with a VPN, such as v2rayN. Show where your "
                                                     "app is and the setup goes on."), "find_vpn", tr("Указать программу", "Point to the app"))
                mark("client", "fail")
            else:
                mark("client", "done", tr(f"VPN-программа: {client.name}", f"VPN app: {client.name}"))
            run_task(self, step_admin, after_admin)

        def step_admin():
            """At most one Windows prompt, for everything that needs administrator rights and only if something
            has to change; then the facts are read."""
            import firewall
            import v2rayn_setup
            result = {"error": None, "prep_error": None, "tun_error": None, "info": None, "facts": None,
                      "asked": False}
            helper = firewall.helper_state()
            parts, code = [], None
            if not check_only:
                if helper != "ok" and "firewall" in chosen:
                    parts.append(firewall.helper_install_code())
                if v2rayn and "vpnstart" in chosen:
                    try:
                        code, result["info"] = v2rayn_setup.prepare(client.info.exe, tun="tun" in chosen)
                    except v2rayn_setup.SetupError as caught:
                        result["prep_error"] = caught
                    if code:
                        parts.append(code)
                if parts:
                    result["asked"] = True
                    try:
                        firewall.elevated("; ".join(parts), tr("Настройка брандмауэра и VPN",
                                                               "Setting up the firewall and the VPN"))
                    except OSError as caught:
                        result["error"] = caught
                info = result["info"]
                if info is not None and code:
                    try:
                        v2rayn_setup.finish(client.info.exe, info, result["error"])
                    except v2rayn_setup.SetupError as caught:
                        result["tun_error"] = caught
                elif info is not None and not v2rayn_setup.configured(client.info.exe):
                    v2rayn_setup.remember(client.info.exe, info)
            result["helper"] = firewall.helper_state() if result["asked"] else helper
            if v2rayn:
                try:
                    result["facts"] = v2rayn_setup.facts(client.info.exe, v2rayn_setup.load().get("action"))
                except Exception as error:   # read nothing: the rows say «не удалось проверить»
                    diagnostics.log_error("setup facts", error)
            return result

        def after_admin(result, crash):
            import v2rayn_setup
            if crash is not None or not result:
                diagnostics.log("setup", "admin step crashed: " + incident.code_for(crash))
                problem(2, "attention", tr("Настройка не завершилась", "Setup didn't finish"),
                        tr("Ошибка в самом Яйцегейте. Попробуйте ещё раз. Если повторится, отправьте отчёт: «Помощь» → "
                           "«Диагностика».",
                           "An error in Yaytsegate itself. Try again. If it repeats, send a report: Help → "
                           "Diagnostics."), "check",
                        tr("Проверить снова", "Check again"))
                for key in ("firewall", "tun", "vpnstart"):
                    mark(key, "unknown", tr("Не удалось проверить", "Couldn't check"))
                check_now()
                return
            error = result["error"]
            denied = error is not None and v2rayn_setup.denied(error)
            if error:
                diagnostics.log("setup", "admin step: " + ("denied" if denied else incident.code_for(error)))
            if denied:
                # without the permission nothing can change: that one action comes before any other finding
                problem(1.5, "attention", tr("Нужно разрешение Windows", "Windows permission is needed"),
                        tr("Без разрешения Яйцегейт ничего не поменял. Нажмите «Разрешить», и Windows спросит ещё раз.", "Without permission Yaytsegate changed nothing. Press Allow and "
                                                "Windows asks again."), "allow", tr("Разрешить", "Allow"))
            helper = result.get("helper")
            if "firewall" in declined and helper != "ok":
                mark("firewall", "done", tr("Брандмауэр не настроен: вы сняли галочку",
                                            "The firewall isn't set up: you unticked it"))
            elif helper == "ok":
                mark("firewall", "done", tr("Брандмауэр готов", "The firewall is ready"))
            elif check_only and helper == "old":
                mark("firewall", "warn", tr("Доступно обновление помощника", "Helper update available"))
                problem(2.95, "attention", tr("Обновите помощник брандмауэра", "Update the firewall helper"),
                        tr("Через помощника Яйцегейт меняет настройки брандмауэра. Пока он старый, действуют прежние "
                           "правила. Windows один раз спросит разрешение.",
                           "Yaytsegate changes firewall settings through the helper. While it's old, the old rules "
                           "apply. Windows asks for permission once."),
                        "update_helper", tr("Обновить помощник", "Update helper"))
            elif check_only:
                mark("firewall", "unknown", tr("Помощник не найден", "Helper not found"))
                problem(2.95, "attention", tr("Проверьте помощник брандмауэра", "Check the firewall helper"),
                        tr("Помощник меняет настройки брандмауэра. Сейчас его нет в Windows. Установить можно "
                           "отсюда, VPN не прервётся.",
                           "The helper changes firewall settings. It's missing from Windows now. You can install it "
                           "here; the VPN won't be interrupted."),
                        "update_helper", tr("Установить помощник", "Install helper"))
            elif denied:
                mark("firewall", "warn", tr("Брандмауэр: нет разрешения Windows", "Firewall: no Windows permission"))
            else:
                if error and not result["tun_error"]:
                    problem(3, "attention", tr("Брандмауэр не настроен", "The firewall isn't set up"),
                            tr("Windows не выполнила настройку: ", "Windows didn't finish the setup: ") +
                            incident.code_for(error), "setup", tr("Попробовать снова", "Try again"))
                mark("firewall", "warn", tr("Брандмауэр не готов", "The firewall isn't ready") if not check_only
                     else tr("Брандмауэр не настроен — нажмите «Настроить»", "The firewall isn't set up — press "
                             "“Set up”"))
            if v2rayn:
                after_v2rayn(result, denied)
            check_now()

        def step_leaks():
            """Windows, the browsers and v2rayN's DNS. None of this asks for a permission or touches the VPN."""
            import firewall
            import privacy_audit
            import v2rayn_dns
            report = {"guard": None, "dns": "ok"}
            if "leaks" in chosen:
                privacy_audit.close_leaks()
            if "browser_guard" in chosen and firewall.helper_state() == "ok":
                guards = privacy_guard.guard_status()
                if not guards or not all(guards.values()):
                    privacy_guard.set_guard(True)
                report["guard"] = True
            if v2rayn and "leaks" in chosen:
                report["dns"] = v2rayn_dns.settle(client.info.exe)
            return report

        def leaks_done(report, error):
            if error:
                diagnostics.log_error("setup leaks", error)
                mark("leaks", "warn", tr("Часть утечек не закрылась. Откройте «Проверку утечек»",
                                         "Some leaks stayed open. Open “Leak check”"))
            else:
                diagnostics.log("setup", f"leaks closed: dns={report['dns']} guard={report['guard']}")
                waiting = "browser_guard" in chosen and not report["guard"]
                text = tr("Настройки защиты применены", "Protection settings applied")
                if waiting:
                    text = tr("Браузеры ждут разрешения менять брандмауэр",
                              "Browsers need firewall permission")
                if report["dns"] == "waiting":
                    text += tr(". Новый DNS заработает после перезагрузки", ". Restart to use the new DNS")
                mark("leaks", "warn" if waiting else "done", text)
            check_servers()

        def check_now():
            if "leaks" in keys:
                run_task(self, step_leaks, leaks_done)
            else:
                check_servers()

        def check_servers():
            if "servers" in keys:
                run_task(self, step_servers, after_servers)
            else:
                finish()

        def after_v2rayn(result, denied):
            import v2rayn_setup
            prep, tun_error, facts, info = result["prep_error"], result["tun_error"], result["facts"], \
                result["info"] or {}
            code = (prep or tun_error).code if (prep or tun_error) else ("denied" if denied else "ok")
            diagnostics.log("setup", f"v2rayN {info.get('version', '?')}: tun before={info.get('tun_on')} "
                            f"up={info.get('tun_up')} changes={sorted((info.get('changes') or {}))} "
                            f"task={info.get('task')} other autostarts={len(info.get('removals') or [])} "
                            f"asked={result['asked']} -> {code}"
                            + (f" stage={tun_error.stage}" if tun_error is not None and tun_error.stage else "")
                            + (" facts=" + ",".join(f"{k}:{v}" for k, v in sorted(facts.items())) if facts else ""))
            if prep is not None and prep.code == "rollback":
                problem(1, "fail", tr("Настройка прервалась", "Setup stopped"), str(prep), "recover_vpn",
                        tr("Вернуть как было", "Put back"))
            elif prep is not None:
                problem(1.6, "attention", tr("Настройки v2rayN не читаются", "v2rayN's settings can't be read"),
                        str(prep) + tr(" Откройте v2rayN, проверьте настройки и нажмите «Настроить» снова.",
                                       " Open v2rayN, check its settings and press “Set up” again."), "open_vpn",
                        tr("Открыть v2rayN", "Open v2rayN"))
            elif tun_error is not None and tun_error.code == "rollback":
                problem(1, "fail", tr("Не удалось вернуть всё как было", "Couldn't put everything back"),
                        str(tun_error) + tr("Нажмите «Вернуть как было». Разрешение Windows не понадобится.",
                                            "Press “Put it back”. No Windows permission is needed."), "recover_vpn",
                        tr("Вернуть как было", "Put back"))
            elif tun_error is not None and tun_error.code == "no-tun":
                problem(2, "attention", tr("TUN не включился", "TUN didn't turn on"), str(tun_error), "setup",
                        tr("Попробовать снова", "Try again"))
            elif tun_error is not None and tun_error.code == "failed":
                problem(2, "attention", tr("Настройка не завершилась", "Setup didn't finish"), str(tun_error),
                        "setup", tr("Попробовать снова", "Try again"))
            # the rows: what is really there now, each part on its own
            if facts is None:
                mark("tun", "unknown", tr("Не удалось проверить TUN", "Couldn't check TUN"))
                mark("vpnstart", "unknown", tr("Не удалось проверить запуск v2rayN с Windows",
                                               "Couldn't check v2rayN starting with Windows"))
                return
            found["tun"] = bool(facts["tun"])
            if facts["tun"] and facts["settings"] is False:
                mark("tun", "warn", tr("Адаптер поднят, но TUN выключен в настройках",
                                      "Adapter up, but TUN disabled in settings"))
            elif facts["settings"] and facts["tun"]:
                mark("tun", "done", tr("Адаптер TUN поднят", "TUN adapter up"))
            elif facts["settings"]:
                mark("tun", "fail", tr("TUN включён в v2rayN, но не запустился",
                                       "TUN is on in v2rayN but didn't start"))
                if not tun_error and not prep and not denied:
                    problem(2, "fail", tr("TUN не поднялся", "TUN is down"),
                            tr("v2rayN работает, а TUN не запустился. Игры, консоль и другие программы без прокси "
                               "сейчас выходят мимо VPN.",
                               "v2rayN runs, but TUN didn't start. Games, the console and other programs without a "
                               "proxy now go around the VPN."), "restart_vpn", tr("Перезапустить v2rayN", "Restart v2rayN"))
            elif facts["settings"] is None:
                mark("tun", "unknown", tr("Не удалось прочитать настройки TUN", "Couldn't read the TUN setting"))
            elif "tun" in declined:
                mark("tun", "done", tr("TUN выключен: вы сняли галочку", "TUN is off: you unticked it"))
            else:
                mark("tun", "warn", tr("TUN выключен", "TUN is off"))
            others = facts.get("others")
            if facts["task"] == "missing" and facts.get("external") == "direct":
                mark("vpnstart", "done", tr("Автозапуск v2rayN включён в Windows", "Windows starts v2rayN"))
            elif facts["task"] == "missing" and facts.get("external") == "script":
                mark("vpnstart", "unknown", tr("v2rayN запускает ваш собственный сценарий. Сработает ли он, "
                                               "Яйцегейт не проверял",
                                               "Your own script starts v2rayN. Yaytsegate didn't check whether it "
                                               "works"))
            elif facts["task"] == "unknown" or facts.get("external") == "unknown":
                mark("vpnstart", "unknown", tr("Не удалось проверить автозапуск", "Couldn't check autostart"))
            elif facts["task"] == "ok" and not others:
                mark("vpnstart", "done", tr("v2rayN запускается вместе с Windows",
                                            "v2rayN starts with Windows"))
            elif facts["task"] == "ok":
                mark("vpnstart", "warn", tr("v2rayN запускается с Windows дважды",
                                            "v2rayN starts with Windows twice"))
                problem(3, "attention", tr("Лишний автозапуск v2rayN", "An extra v2rayN autostart"),
                        tr("v2rayN запустится два раза и может не подключиться. Нажмите «Настроить»: Яйцегейт оставит "
                           "один запуск.", "v2rayN will start twice and may not connect. Press Set up: "
                                                   "Yaytsegate keeps one start."), "setup", tr("Настроить", "Set up"))
            elif facts["task"] == "other":
                mark("vpnstart", "warn", tr("Задача запуска v2rayN устарела", "The v2rayN start task is outdated"))
                problem(3, "attention", tr("Обновите запуск v2rayN", "Update the v2rayN start"),
                        tr("Запуск v2rayN настроила прежняя версия Яйцегейта. Нажмите «Настроить». Windows один раз "
                           "спросит разрешение.", "An earlier Yaytsegate set up v2rayN's start. Press Set up. Windows asks for "
                                        "permission once."), "setup", tr("Настроить", "Set up"))
            elif "vpnstart" in declined:
                mark("vpnstart", "done", tr("v2rayN не запускается с Windows: вы сняли галочку",
                                            "v2rayN doesn't start with Windows: you unticked it"))
            else:
                mark("vpnstart", "fail" if not check_only else "warn",
                     tr("v2rayN не запускается с Windows", "v2rayN doesn't start with Windows"))
                if check_only:
                    problem(3, "attention", tr("Автозапуск v2rayN не настроен", "v2rayN autostart isn't set up"),
                            tr("После включения компьютера VPN придётся запускать самому. Нажмите «Настроить», чтобы "
                               "v2rayN запускался сам. Windows один раз спросит разрешение.", "After the computer starts you have to start the VPN yourself. Press Set "
                                            "up to have v2rayN start on its own. Windows asks for permission once."), "setup", tr("Настроить", "Set up"))
            reached = ("tun" in declined or facts["settings"] and facts["tun"]) and \
                ("vpnstart" in declined or facts["task"] == "ok")
            if not check_only and not (tun_error or prep or denied) and not reached:
                problem(2, "attention", tr("Настройка не подтвердилась", "Setup isn't confirmed"),
                        tr("Windows всё выполнила, но TUN или автозапуск так и не заработал. Нажмите «Проверить снова».", "Windows did its part, but TUN or the autostart still doesn't work. "
                                                 "Press Check again."), "check", tr("Проверить снова", "Check again"))

        def step_servers():
            import leak_check
            if client is None:
                return None
            found["port"] = live_proxy_port(client)
            if isinstance(client, clients.V2rayN):
                found["binding"] = gate.verified_route(client.root)
                return leak_check.checked_exit(client.root, found["port"])
            return leak_check.exit_info(found["port"])

        def after_servers(info, error):
            live = self.data.get("client") or client
            if isinstance(client, clients.V2rayN) and (not isinstance(live, clients.V2rayN)
                    or found.get("binding") != gate.verified_route(live.root)):
                info = None
            if error or not info:
                diagnostics.log("setup", f"servers: port={updates.vpn_port()} " + (incident.code_for(error) if error
                                                                                 else "no answer"))
            if live is not None and (error or not info):
                problem(1, "fail", tr("VPN не отвечает", "The VPN doesn't answer") if live.running
                        else tr("VPN не запущен", "The VPN isn't running"),
                        tr(f"{live.name} запущен, но сервер не отвечает. Выберите в {live.name} другой сервер.", f"{live.name} is running, but the server doesn't answer. Choose another "
                                            f"server in {live.name}.") if live.running else
                        tr(f"Пока {live.name} не запущен, сайты из списка не откроются.",
                           f"While {live.name} isn't running, sites on the list won't open."),
                        "open_vpn" if live.running else "launch_vpn",
                        tr("Выбрать сервер", "Pick a server") if live.running else tr("Запустить VPN", "Start the VPN"))
                mark("servers", "fail")
            elif live is None:
                mark("servers", "fail")
            else:
                country = (info or {}).get("country") if isinstance(info, dict) else None
                try:   # the server answers now: an earlier "down" from the background no longer holds
                    import v2rayn_setup
                    if v2rayn_setup.load().get("server_down"):
                        v2rayn_setup.save(server_down=False)
                except (OSError, ValueError):
                    pass
                found["proxy"] = True
                mark("servers", "done", tr("Сервер отвечает", "The server answers") + (f" · {country}" if country
                                                                                         else ""))
            if live is None or error or not info:
                for key in ("route", "sites"):
                    if key in keys:
                        mark(key, "unknown", tr("Не проверено: VPN не отвечает", "Not checked: the VPN doesn't answer")
                             if key == "route" else None)
                finish()
                return
            if "route" in keys:
                run_task(self, step_route, after_route)
            else:
                self.check_leaks(quiet=True, then=after_leaks)

        def step_route():
            import v2rayn_setup
            if isinstance(client, clients.V2rayN):
                return v2rayn_setup.check_tun(client.root, found.get("binding"))
            return v2rayn_setup.route_check(found.get("port"))

        def after_route(result, error):
            state, text, details = result if result and not error else ("unchecked", str(error or ""), {})
            diagnostics.log("setup", f"route without proxy: {state} " +
                            ",".join(f"{k}:{v}" for k, v in sorted((details or {}).items())))
            if state == "ok":
                found["mode"] = "tun"
                mark("route", "done", text)
            elif state == "bad":
                problem(2, "leak", tr("Проверьте маршрут VPN", "Check the VPN route"),
                        text, "restart_vpn", tr("Перезапустить v2rayN", "Restart v2rayN"))
                mark("route", "fail", text)
            elif state == "off" and found.get("tun"):
                mark("route", "unknown", tr("TUN включён, но проверка не увидела, что трафик идёт через VPN. Проверьте "
                                            "сервер в v2rayN.",
                                            "TUN is on, but the check didn't see traffic going through the VPN. "
                                            "Check the server in v2rayN."))
            elif state == "off":
                found["mode"] = "proxy"
                mark("route", "warn", text)
            else:
                mark("route", "unknown", text or tr("Не удалось проверить", "Couldn't check"))
            self.check_leaks(quiet=True, then=after_leaks)

        def after_leaks(items, error):
            found["vpn_items"] = len(found["items"])
            index = keys.index("sites")
            if error:
                mark("sites", "unknown", tr("Не удалось проверить, что видят сайты", "Couldn't check what sites see"))
            else:
                bad = [item for item in items if item[0] == "bad"]
                warn = [item for item in items if item[0] == "warn"]
                import leak_check
                if bad and leak_check.about_vpn(bad[0]):
                    problem(1, "fail", bad[0][1], bad[0][2], "check", tr("Проверить снова", "Check again"))
                elif bad:
                    problem(2, "leak", bad[0][1], bad[0][2] or "", "leaks", "")
                elif warn:
                    problem(3, "attention", warn[0][1], warn[0][2] or "", "leaks",
                            tr("Проверить настройки", "Review settings"))
                steps[index][1] = "fail" if bad else "warn" if warn else "done"
                found["items"].extend((item[0], item[1]) for item in items)
                show(1.0)
            finish()

        def finish():
            self.setup_busy = False
            self.setup_display = None
            if not check_only:      # what is set now is what the Windows page compares with later
                import privacy_audit
                run_task(self, privacy_audit.accept_now,
                         lambda _r, error: diagnostics.log_error("baseline", error) if error else None)
            live = self.data.get("client") or client
            try:
                port = live.proxy_port() if live is not None and live.running else None
            except Exception:
                port = None
            if found.get("proxy") and (not port or port != found.get("port") or
                                       getattr(client, "name", None) != getattr(live, "name", None)):
                problem(3, "attention", tr("Подключение изменилось", "Connection changed"),
                        tr("Повторите проверку VPN.", "Check the VPN again."), "check",
                        tr("Проверить снова", "Check again"))
            context = {"vpn_items": found.get("vpn_items", len(found["items"])),
                       "mode": found["mode"], "client": getattr(live, "name", None), "port": found.get("port"),
                       "route_version": 2, "proxy": bool(found.get("proxy"))}
            if found["mode"] == "proxy" and found.get("proxy") and "tun" not in declined:
                # verified: the proxy works, TUN is off. Said plainly, with the one step that turns TUN on
                problem(2.5, "attention", tr("VPN работает в браузерах", "The VPN works in browsers"),
                        tr("Через него идут браузеры и программы с прокси. Включите TUN, и через VPN пойдут игры, "
                           "консоль и все остальные программы.",
                           "Browsers and programs with a proxy use it. Turn on TUN, and games, the console and every "
                           "other program will use it too."), "setup",
                        tr("Включить TUN", "Turn on TUN"))
            if found["problems"]:
                _rank, outcome, title, text, action, action_text = sorted(found["problems"], key=lambda p: p[0])[0]
                self.remember_check(outcome, title, text, action, action_text, found["items"], **context)
            elif any(state == "unknown" for state, _title in found["items"]):
                self.remember_check("attention", tr("Проверено не всё", "Not everything was checked"),
                                    next(title for state, title in found["items"] if state == "unknown"), "check",
                                    tr("Проверить снова", "Check again"), found["items"], **context)
            elif "servers" not in keys:
                self.remember_check("attention", tr("Настроено, но не проверено", "Set up, but not checked"),
                                    tr("Яйцегейт узнает, отвечает ли сервер и какой адрес видят сайты. Меньше минуты.",
                                       "Yaytsegate finds out whether the server answers and which address sites see. "
                                       "Less than a minute."), "check", tr("Проверить", "Check"), found["items"],
                                    **context)
            else:
                self.remember_check("ok", items=found["items"], **context)
            QTimer.singleShot(400, lambda: (self.snapshot.refresh(), self.show_home()))

        run_task(self, step_autostart, after_autostart)

    def recover_vpn(self):
        """«Вернуть как было» after a setup whose way back is not confirmed: the firewall helper (no prompt) puts
        back what setup saved before its first change; then the check runs again."""
        self.hero.show_state("working", tr("Возвращаем как было…", "Putting things back…"),
                             tr("Окно Windows не понадобится.", "No Windows prompt is needed."))

        def work():
            import firewall
            import v2rayn_setup
            if v2rayn_setup.PENDING.exists() or firewall.TUN_PREVIOUS.exists():
                # the setup is over (this window is not running one): the helper puts things back now, not after
                # PENDING_AGE; the rollback folder itself is for administrators only, so a flag in our own folder
                v2rayn_setup.BACK_NOW.parent.mkdir(parents=True, exist_ok=True)
                v2rayn_setup.BACK_NOW.write_text(str(int(time.time())), encoding="ascii")
                report = firewall.run_request(firewall.start_helper, firewall.start_helper, timeout=75.0)
                outcome = report.get("vpn") or ""
                if (not report.get("ok") or not (outcome == "none" or outcome.startswith("restored:"))
                        or v2rayn_setup.PENDING.exists() or firewall.TUN_PREVIOUS.exists()):
                    raise OSError("VPN recovery incomplete")
                return outcome
            return "none"

        def done(result, error):
            if error:
                self.notify(tr("Не получилось: откройте «Пропал интернет» → «Восстановление сети»",
                               "Didn't work: open “Internet is gone” → “Network recovery”"), "attention")
                self.show_home()
            else:
                diagnostics.log("setup", f"recover vpn: {str(result).split(':')[0]}")
                self.run_setup(check_only=True)
        run_task(self, work, done)

    def allow_firewall(self):
        """«Разрешить» (the kill switch for sites): Windows asks once; then the check runs again, without a prompt."""
        self.hero.show_state("working", tr("Остался один шаг", "One step left"),
                             tr("Windows спрашивает разрешение.", "Windows is asking for permission."),
                             [("allow", tr("Разрешить", "Allow"), "big")],
                             busy_text=tr("Ждём ответа Windows…", "Waiting for Windows…"))

        def work():
            import firewall
            firewall.install_helper()

        def done(_result, error):
            if error:
                self.notify(tr("Windows не дала разрешение", "Windows didn't give permission"), "attention")
                self.show_home()
            else:
                self.run_setup(check_only=True)
        run_task(self, work, done)

    def set_steel(self, on):
        """The kill switch for sites (strict mode). Steel appears only after the check «no way out without the VPN»
        passes; a switch in Settings first brings the person to Home, where the egg shows the check."""
        on = bool(on)
        if getattr(self, "steel_busy", False):
            return
        strict = bool((self.data.get("strict") or {}).get("enabled"))
        if not on:
            self.home_steel.setChecked(True)
            if self.settings_ready:
                self.strict_toggle.setChecked(True)
            if not confirm(self, tr("Kill switch для сайтов", "The kill switch for sites"),
                           tr("Выключить kill switch для сайтов?", "Turn the kill switch for sites off?"),
                           tr("Когда VPN отключится, сайты и приложения из списка откроются напрямую, с вашим "
                              "настоящим адресом.",
                              "When the VPN is off, sites and apps on the list will open directly, with your real "
                              "address."),
                           action=tr("Выключить", "Turn off"), danger=True, hold=5):
                return
            self.store_strict(enabled=False)
            save_appearance(steel_check=None)
            self.release_app_blocks()
            self.select_page(HOME_PAGE)
            self.hero.egg.steel_off()
            self.home_steel.setChecked(False)
            if self.settings_ready:
                self.strict_toggle.setChecked(False)
            self.notify(tr("Kill switch для сайтов выключен", "The kill switch for sites is off"))
            QTimer.singleShot(450, self.show_home)
            return
        check, _steel = self.home_memory()
        if check is None or check.get("outcome") not in ("ok", "attention", "leak") or not integration.state():
            self.home_steel.setChecked(strict)
            if self.settings_ready:
                self.strict_toggle.setChecked(strict)
            self.notify(tr("Сначала нажмите «Настроить» на главной", "Press “Set up” on Home first") if check is None
                        else tr("Сначала решите задачу на главной", "Solve the task on Home first"), "attention")
            self.select_page(HOME_PAGE)
            return
        self.steel_busy = True
        self.select_page(HOME_PAGE)
        for toggle in (self.home_steel, getattr(self, "strict_toggle", self.home_steel)):
            toggle.setChecked(True)
            toggle.setEnabled(False)
        self.hero.show_state("working", tr("Включаем kill switch для сайтов…", "Turning on the kill switch for sites…"),
                             tr("Закрываем выход без VPN и пробуем через него пройти.",
                                "Closing the way out without the VPN and trying to get through it."))
        self.hero.egg.set_state(self.hero.egg.state if self.hero.egg.state in ("ok", "attention") else "ok")
        self.hero.egg.steel_check()
        self.sidebar.status.show_state("working", tr("Проверяем…", "Checking…"), "")
        QTimer.singleShot(400 if reduce_motion() else 1200, lambda: self.steel_busy and self.hero.show_state(
            "working", tr("Включаем kill switch для сайтов…", "Turning on the kill switch for sites…"),
            tr("Пробуем выйти в интернет без VPN…", "Trying to go online without the VPN…")))
        selected = self.data.get("selected")
        started = time.monotonic()

        evidence = {}

        def work():
            import firewall
            import leak_check
            import updates
            strict_gate.update(enabled=True)
            # the background worker points the system proxy at the gate within a second or two; then the
            # internet must still work through it, or everything is put back at once
            reason = steel_reachable()
            if reason:
                diagnostics.log("steel", "rolled back: " + reason)
                return False, reason
            note = ""
            import package_watch
            if package_watch.missing(routing_rules.load()):
                return False, tr("Файл приложения не нашёлся. Выберите его заново.", "The app's file wasn't found. Choose it "
                                                                             "again.")
            programs = firewall.wanted()
            if programs:
                try:   # never a hidden administrator prompt here: «Настроить» installs the helper
                    firewall.sync(allow_prompt=False)
                except OSError as error:
                    note = str(error)
                reason = steel_reachable(wait=False)
                if reason:
                    diagnostics.log("steel", "rolled back after the firewall: " + reason)
                    return False, reason
            synced = bool(programs) and not note and firewall.in_sync(programs)
            before = site_access.current()
            signature = site_access.configuration(before)
            items = leak_check.run(updates.vpn_port(), selected, strict=True, firewall=synced)
            after = site_access.configuration(site_access.current())
            if not signature or signature != after or before["selected"] != selected:
                return False, tr("Настройки поменялись во время проверки. Проверьте ещё раз.",
                                 "The settings changed during the check. Check again.")
            evidence["configuration"] = signature
            # steel means «no way out without the VPN»: the VPN answers and nothing the gate or the firewall should
            # close is open. Browser settings (WebRTC, location) and Windows are their own switches, not this one.
            bad = [item for item in items if (item[0] == "bad" and item[3] not in ("guard", "windows")) or
                   (item[0] == "warn" and item[3] in ("strict", "firewall"))]
            return (not bad and not note), (bad[0][1] if bad else note)

        def done(result, error):
            ok, why = (False, str(error)) if error else result
            wait = max(0, int((2.4 if not reduce_motion() else .9) - (time.monotonic() - started)) * 1000)

            def show():
                if ok:
                    save_appearance(steel_check={"at": time.time(), "ok": True, **evidence})
                else:
                    if not strict:
                        try:
                            strict_gate.update(enabled=False)
                        except OSError:
                            pass
                        self.release_app_blocks()
                    save_appearance(steel_check={"at": time.time(), "ok": False, "why": why})
                self.hero.egg.finished.connect(after, Qt.ConnectionType.SingleShotConnection)
                self.hero.egg.steel_result(ok)
                if not ok:
                    self.hero.show_state("attention", tr("Не удалось подтвердить", "Couldn't confirm"),
                                         why,
                                         [("steel", tr("Попробовать снова", "Try again"), "big")])

            def after(_steel):
                self.steel_busy = False
                pending = getattr(self, "pending_theme", None)
                if pending:
                    self.pending_theme = None
                    QTimer.singleShot(0, lambda: self.switch_theme(pending))
                for toggle in (self.home_steel, getattr(self, "strict_toggle", self.home_steel)):
                    toggle.setEnabled(True)
                self.snapshot.refresh()
                self.show_home()
                if ok:
                    self.notify(tr("Kill switch для сайтов работает", "The kill switch for sites works"))
            QTimer.singleShot(wait, show)

        answered = {"done": False}

        def finish(result, error):
            if answered["done"]:
                return
            answered["done"] = True
            done(result, error)

        def too_long():   # a hard limit: the switch never keeps spinning
            if not answered["done"]:
                diagnostics.log("steel", "rolled back: no answer in 75 s")
                finish((False, tr("Проверка не уложилась в минуту", "The check took over a minute")), None)
        QTimer.singleShot(75_000, too_long)
        run_task(self, work, finish)

    # ------------------------------------------------------------ Сайты и приложения

    def sites_page(self, page):
        """The list of sites and apps."""
        from ui.records import Catalog
        box = self.lane(page, scroll=False)
        add = QPushButton("+ " + tr("Добавить", "Add"), objectName="primary")
        add.setCursor(Qt.CursorShape.PointingHandCursor)
        add.setMinimumHeight(px(34))
        self.page_head(box, tr("Сайты и приложения", "Sites and apps"),
                       tr("Что открывать через VPN, а что напрямую.",
                          "What opens through the VPN and what opens directly."), add)
        listing = QWidget(objectName="list")
        listing_box = QVBoxLayout(listing)
        listing_box.setContentsMargins(0, 0, 0, 0)
        self.catalog = Catalog()
        add.clicked.connect(lambda: self.catalog.show_add(True))
        self.catalog.changed.connect(self.change_record)
        self.catalog.remove.connect(self.remove_record)
        self.catalog.bind.connect(self.bind_app)
        self.catalog.encryption.connect(lambda key: tools.connection_security(self, key))
        self.catalog.propose.connect(self.bind_app)
        self.catalog.router.connect(lambda key: self.offer_link_router(next((r for r in self.rules if r.id == key), None)))
        self.catalog.unbind.connect(self.unbind_app)
        self.catalog.launch.connect(launch_rule)
        self.catalog.add.connect(self.add_record)
        self.catalog.typed.connect(self.look_for_app)
        listing_box.addWidget(self.catalog)
        listing_box.addStretch()
        area = QScrollArea(widgetResizable=True)
        area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        area.setFrameShape(QFrame.Shape.NoFrame)
        area.setWidget(listing)
        self.sites_area = area
        box.addWidget(area, 1)
        self.rule_rows = None

    def programs_ready(self, _found, error):
        self.loading_programs = False
        if not error:
            self.refresh_rules()
            self.look_for_app(self.catalog.address.text())

    def refresh_rules(self, select=None):
        try:
            self.rules = routing_rules.load() if getattr(self, "migrated", False) else routing_rules.migrate_sites()
            self.migrated = True
            self.migrate_clean_before()
        except (OSError, ValueError, KeyError, TypeError) as error:
            self.rules = []
            self.footer.setText(str(error))
        if getattr(self, "catalog", None) is None:
            return
        if not self.sites_loaded and select is None:
            self.show_home()
            return
        from ui.records import Entry
        names = {row.id: row.name for row in self.data.get("servers", [])}
        approved = self.data.get("approved", set())
        servers = [(row.id, row.name) for row in sorted(self.data.get("servers", []),
                                                         key=lambda row: (row.approval not in approved,
                                                                          row.name.casefold()))]
        found = known_browsers()
        self.catalog.set_choices(servers, [(name, exe, self.program_picture(exe)) for name, exe in found])
        sites = [rule for rule in self.rules if rule.kind == "site"]
        children, alone = {}, []
        for rule in self.rules:
            if rule.kind == "app":
                site = routing_rules.site_of(rule, sites)
                (children.setdefault(site.id, []) if site else alone).append(rule)
        steel = site_access.verified(self.data, self.home_memory()[1])
        private = privacy_guard.settings()["private_browser"]
        fallback = link_router.fallback() if any(not r.browser and not r.private_only for r in sites) else None
        guards = privacy_guard.guard_status() if steel else {}
        ready = link_router.handles_links()
        policy = getattr(self, "policy", None)
        entries = []
        for rule in [*sites, *alone]:
            cookies = "keep"
            if rule.kind == "site" and policy is not None:
                site_rule = policy.site(routing_rules.site_domain(rule.target))
                cookies = site_rule.cookies if site_rule else policy.cookies
            apps = children.get(rule.id, [])
            app_conflicts = tuple(a.id for a in apps if not routing_rules.same_route(rule, a))
            is_site = rule.kind == "site"
            browser = (next((exe for name, exe in found if name == private), None) if rule.private_only
                       else rule.browser or fallback) if is_site else None
            problem = site_access.reason(rule, self.data, browser)
            try:
                import firewall
                if (browser or not is_site) and firewall.is_blocked(browser if is_site else rule.target):
                    problem = tr("Для этого EXE задан запрет сети. Сам запуск разрешён.",
                                 "Network access denied for this EXE. Launch is allowed.")
            except (OSError, ValueError):
                problem = tr("Список сетевых запретов не прочитан.", "Cannot read network block list.")
            if is_site and not browser:
                problem = tr("Выберите приватный браузер.", "Choose a private browser.") if rule.private_only else tr(
                    "Браузер не найден.", "Browser missing.")
            elif browser and not Path(browser).is_file():
                problem = tr("Браузер не найден. Выберите другой.", "Browser missing. Choose another.")
            if is_site:
                first = next((r for r in sites if not routing_rules.same_route(r, rule) and strict_gate.matches(site_icons.host_of(rule.target),
                                                                      strict_gate.site_domains(r))), None)
                if first and first != rule and not routing_rules.same_route(first, rule):
                    problem = tr(f"У {first.name} есть своя запись с другим подключением. Сделайте их одинаковыми.",
                                 f"{first.name} has its own record with another connection. Make them the same.")
            text = [problem] if problem else []
            unresolved = self.data.get("unresolved_apps", ())
            if any(r.id in unresolved for r in [rule, *apps]):
                text.append(tr("Файл приложения не нашёлся. Если оно сейчас обновляется, подождите. Если нет, выберите "
                               "файл заново.",
                               "The app's file wasn't found. If the app is updating, wait. If not, choose the file "
                               "again."))
                if not is_site:
                    problem = text[-1]
            if is_site:
                if rule.route == "direct":
                    text.append(site_access.direct_status(rule, self.data))
                elif not (self.data.get("strict") or {}).get("enabled"):
                    text.append(tr("Пока kill switch для сайтов выключен, без VPN сайт может открыться напрямую.",
                                   "While the kill switch for sites is off, the site may open directly when the VPN is "
                                   "down."))
                else:
                    text.append(tr("Работает в браузерах, которые используют прокси Windows. Если в браузере указан "
                                   "свой прокси, запись на него не действует.",
                                   "Works in browsers that use the Windows proxy. If a browser has its own proxy, "
                                   "the record doesn't apply to it."))
            supported = site_access.SUPPORTED.get(Path(browser or "").name.casefold())
            checked = steel and is_site and guards.get(supported, False) and not problem and rule.route == "vpn"
            entries.append(Entry(rule, self.record_picture(rule), [(app, self.record_picture(app)) for app in apps],
                                 names.get(rule.profile, "") if rule.profile else "",
                                 browser_title(browser) if browser else "", self.program_picture(browser),
                                 cookies, checked, " ".join(text),
                                 self.app_for(rule.target, rule.id) if is_site and not apps else None,
                                 bool(is_site and (rule.browser or rule.private_only or rule.isolated) and not ready),
                                 app_conflicts, blocked=bool(problem)))
        self.catalog.show_entries(entries, select)
        if select and select in self.catalog.records:
            def reveal():
                if select in self.catalog.records:
                    self.sites_area.ensureWidgetVisible(self.catalog.records[select].head)
            QTimer.singleShot(230, reveal)
        if getattr(self, "hero", None) is not None:
            self.show_home()

    def program_picture(self, exe):
        try:
            key = (str(exe), Path(exe).stat().st_mtime, px(44)) if exe else None
        except OSError:
            key = None
        if key is None:
            return None
        if key not in PICTURES:
            PICTURES[key] = tile(site_icons.package_logo(exe) or QFileIconProvider().icon(QFileInfo(exe)), px(44))
        return PICTURES[key]

    def ask_logo(self, rule, host):
        """Fetch a missing logo in the background: a few times, with growing pauses (the VPN may be starting)."""
        self.fetching = getattr(self, "fetching", {})
        tries, when = self.fetching.get(host, (0, 0.0))
        if not host or tries >= 5 or time.monotonic() < when:
            return
        self.fetching[host] = (tries + 1, time.monotonic() + (15, 60, 300, 900, 3600)[tries])

        def fetched(result, _error):
            if result:
                self.refresh_rules()
                self.refresh_cleanup()
            elif tries < 2:
                site_icons.FAILED.pop(host, None)
                QTimer.singleShot((16 if tries == 0 else 61) * 1000, self, lambda: self.ask_logo(rule, host))
        run_task(self, lambda: site_icons.fetch(rule.target, only_vpn=rule.route != "direct"), fetched)

    def record_picture(self, rule):
        """The real icon of a site (cached PNG, fetched once in the background) or app; None: the letter tile."""
        if rule.kind == "app":
            return self.program_picture(rule.target)
        path = site_icons.cached(rule.target)
        if path:
            return tile(path, px(76))
        host = site_icons.host_of(rule.target)
        self.ask_logo(rule, host)
        return None

    def change_record(self, rule_id, values):
        """A field of a record changed: stored at once; apps tied to a site follow its route and server."""
        rule = next((item for item in self.rules if item.id == rule_id), None)
        if rule is None:
            return
        values = dict(values)
        cookies = values.pop("cookies", None)
        if cookies is not None and rule.kind == "site":
            domain = routing_rules.site_domain(rule.target)
            current = self.policy.site(domain)
            sites = [item for item in self.policy.sites if item.domain != domain]
            sites.append(privacy_cleanup.SiteRule(domain, cookies, cookies if cookies == "clear" else
                                                  (current.cache if current else "keep")))
            self.store_policy(privacy_cleanup.CleanupPolicy(self.policy.cookies, self.policy.cache,
                                                            tuple(sorted(sites, key=lambda item: item.domain))))
            self.refresh_rules()
        if not values:
            return
        fields = {key: getattr(rule, key) for key in ("profile", "browser", "clean_before", "cache_days", "isolated",
                                                      "keep_server", "private_only", "parent", "zone", "route")}
        fields.update(values)
        try:
            changed = routing_rules.make_rule(rule.kind, rule.name, rule.target, fields.pop("profile"), rule.id,
                                              must_exist=False, **fields)
        except (ValueError, OSError) as error:
            alert(self, tr("Запись", "Record"), str(error))
            return
        updated = routing_rules.update_record(self.rules, rule, changed)
        if not self.persist_rules(updated, select=rule.id):
            self.refresh_rules()
            return
        if changed.kind == "site" and values.get("private_only") and not privacy_guard.settings()["private_browser"]:
            import browser_ui
            QTimer.singleShot(0, lambda: browser_ui.tiers_dialog(self))
        elif changed.kind == "site" and any(values.get(k) for k in ("browser", "private_only", "isolated")) and not link_router.handles_links():
            QTimer.singleShot(0, lambda: self.offer_link_router(changed))

    def remove_record(self, rule_id):
        """«Удалить запись»: gone at once; History can bring it back. A site with its own browser profile asks
        first, because the profile (its sign-ins and cookies) can't be brought back."""
        rule = next((item for item in self.rules if item.id == rule_id), None)
        if rule is None:
            return
        if rule.isolated and not confirm(
                self, tr("Удалить запись", "Delete record"), tr(f"Удалить «{rule.name}»?", f"Delete “{rule.name}”?"),
                tr("Вместе с записью удалится отдельный профиль браузера. На сайт придётся войти заново.",
                   "The separate browser profile is deleted with the record. You'll have to sign in to the site "
                   "again."),
                action=tr("Удалить", "Delete"), danger=True):
            return
        from dataclasses import asdict
        import privacy_audit
        try:
            privacy_audit.record(tr(f"Удалена запись «{rule.name}»", f"Record “{rule.name}” deleted"), "rules",
                                 {"removed": [asdict(rule)]})
        except OSError as error:
            diagnostics.log_error("history", error)

        def gone():
            if not self.persist_rules([item for item in self.rules if item.id != rule.id]):
                return
            if rule.kind == "site":
                domain = routing_rules.site_domain(rule.target)
                if not any(item.kind == "site" and routing_rules.site_domain(item.target) == domain
                           for item in self.rules):
                    self.change_site(domain, remove=True)
                    forget_site(rule, self.rules)
            import site_profiles
            if rule.isolated:
                site_profiles.remove(rule.id)
            global_mode.forget_rules({item.id for item in self.rules})
            self.notify(tr(f"«{rule.name}» удалён. Вернуть можно в «Истории»",
                           f"“{rule.name}” deleted. Bring it back in History"))
        self.catalog.leave(rule.id, gone)

    def unbind_app(self, app_id):
        app = next((item for item in self.rules if item.id == app_id), None)
        if app is not None:
            self.persist_rules([replace(item, parent=None) if item.id == app_id else item for item in self.rules],
                               select=app.parent)

    def pick_program(self, title):
        """A program from the computer: (name, exe) or None."""
        dialog = Dialog(self)
        dialog.setWindowTitle(title)
        dialog.resize(px(460), px(440))
        form = dialog.content()
        form.setContentsMargins(px(20), px(4), px(20), px(18))
        form.setSpacing(px(8))
        form.addWidget(label(title, "sheetTitle"))
        search = SearchField(tr("Найти программу", "Find a program"))
        form.addWidget(search)
        listing = QListWidget(objectName="pickList")
        listing.setIconSize(QSize(px(20), px(20)))
        form.addWidget(listing, 1)
        chosen = [None]
        loading = QListWidgetItem(tr("Ищу программы на компьютере…", "Looking for programs…"))
        loading.setFlags(Qt.ItemFlag.NoItemFlags)
        listing.addItem(loading)

        def fill(found, _error):
            import shiboken6
            if not shiboken6.isValid(listing):
                return
            listing.clear()
            programs = {os.path.normcase(r.target): (r.name, r.target) for r in self.rules if r.kind == "app"}
            programs.update({os.path.normcase(exe): (name, exe) for name, exe in found or []})
            for name, exe in programs.values():
                item = QListWidgetItem(QIcon(self.program_picture(exe) or icon("app")), name)
                item.setData(Qt.ItemDataRole.UserRole, exe)
                item.setToolTip(exe)
                listing.addItem(item)
        run_task(self, site_icons.installed_programs, fill)

        def narrow(text):
            key = site_icons.skeleton(text)
            for index in range(listing.count()):
                item = listing.item(index)
                if item.data(Qt.ItemDataRole.UserRole):
                    item.setHidden(bool(key) and key not in site_icons.skeleton(item.text()))
        search.textChanged.connect(narrow)

        def take(item):
            if item.data(Qt.ItemDataRole.UserRole):
                chosen[0] = (item.text(), item.data(Qt.ItemDataRole.UserRole))
                dialog.accept()
        listing.itemClicked.connect(take)
        line = QHBoxLayout()
        browse = QPushButton(tr("Выбрать файл .exe…", "Choose an .exe file…"), objectName="quiet")

        def pick_file():
            path, _ = QFileDialog.getOpenFileName(dialog, title, str(Path.home()),
                                                 tr("Приложения (*.exe)", "Applications (*.exe)"))
            if path:
                chosen[0] = (Path(path).stem, path)
                dialog.accept()
        browse.clicked.connect(pick_file)
        line.addWidget(browse)
        line.addStretch()
        cancel = QPushButton(tr("Отмена", "Cancel"), objectName="quiet")
        cancel.clicked.connect(dialog.reject)
        line.addWidget(cancel)
        form.addLayout(line)
        dialog.exec()
        return chosen[0]

    def bind_app(self, site_id, path=None):
        site = next((r for r in self.rules if r.id == site_id and r.kind == "site"), None)
        if not site:
            return
        if path:
            program = next(((r.name, r.target) for r in self.rules if r.kind == "app" and
                            Path(r.target) == Path(path)), None)
            if not program:
                program = self.app_for(site.target, site.id)
                if not program or Path(program[1]) != Path(path):
                    self.refresh_rules()
                    return
        else:
            program = self.pick_program(tr("Привязать приложение", "Link an app"))
        if not program:
            return
        name, exe = program
        try:
            updated = routing_rules.bind_program(self.rules, site, name, exe)
            if updated is None:
                current = next(r for r in self.rules if r.kind == "app" and
                               os.path.normcase(r.target) == os.path.normcase(str(Path(exe).resolve())))
                def route(r):
                    if r.route == "direct":
                        return tr("без VPN", "without VPN")
                    server = next((s.name for s in self.data.get("servers", []) if s.id == r.profile), None)
                    return "VPN · " + (server or (tr("свой сервер", "specific server") if r.profile else
                                                   tr("автоматически", "automatic")))
                if not confirm(self, tr("Приложение", "App"),
                               tr(f"Привязать {name} к {site.name}?", f"Link {name} to {site.name}?"),
                               tr(f"У приложения уже есть своя запись: {route(current)}. Теперь оно будет "
                                  f"открываться как сайт: {route(site)}.",
                                  f"The app already has its own record: {route(current)}. Now it will open like the "
                                  f"site: {route(site)}."),
                               action=tr("Заменить", "Replace"), danger=site.route == "direct"):
                    return
                updated = routing_rules.bind_program(self.rules, site, name, exe, confirmed=True)
        except (ValueError, OSError) as error:
            alert(self, tr("Приложение", "App"), str(error))
            return
        self.persist_rules(updated, select=site.id)

    def app_for(self, text, site_id=None):
        return routing_rules.suggested_app(text, site_icons.PROGRAMS.get("items", []), self.rules, site_id)

    def look_for_app(self, text):
        found = self.app_for(text) if text else None
        self.catalog.show_found_app(found[0] if found else "")

    def add_record(self, text):
        try:
            address = normal_address(routing_rules.website(text))
            if "." not in routing_rules.site_domain(address):
                raise ValueError(tr("Введите адрес сайта, например spotify.com.", "Enter a site such as spotify.com."))
            if any(r.kind == "site" and routing_rules.site_domain(r.target) == routing_rules.site_domain(address)
                   for r in self.rules):
                raise ValueError(tr("У этого сайта уже есть запись.", "This site already has a record."))
            rule = routing_rules.make_rule("site", "", address)
        except (ValueError, OSError) as error:
            alert(self, tr("Сайт", "Site"), str(error))
            return
        if self.persist_rules([*self.rules, rule]):
            self.catalog.show_add(False)

    def persist_rules(self, candidate, select=None):
        try:
            if routing_rules.load() != self.rules:
                self.refresh_rules()
                raise ValueError(tr("Пока вы меняли запись, список обновился. Повторите изменение.", "The list was updated while you were "
                                                                            "editing. Make the change again."))
            routing_rules.save(candidate, expected=self.rules)
        except (ValueError, OSError, KeyError, TypeError) as error:
            diagnostics.log_error("rules", error)
            alert(self, tr("Сайты и приложения", "Sites and apps"), str(error))
            return False
        diagnostics.log("rules", f"saved: {sum(r.kind == 'site' for r in candidate)} sites, "
                                 f"{sum(r.kind == 'app' for r in candidate)} apps")
        self.data["configuration"] = None
        self.snapshot.firewall_checked = 0
        self.refresh_cleanup()
        self.refresh_rules(select)
        self.snapshot.refresh()
        if strict_gate.enabled():
            self.sync_firewall(prompt=False)
        return True

    # ------------------------------------------------------------ Настройки

    def settings_page(self, page):
        """The settings sections; the sidebar chooses. Every older place keeps working: its rows live here."""
        from ui.home import LinkRow
        from ui.settings_area import SettingsArea, GROUPS
        box = self.lane(page, scroll=False)
        self.settings_area = SettingsArea()
        self.settings_area.opened.connect(self.settings_opened)
        self.settings_area.jumped.connect(self.select_page)
        box.addWidget(self.settings_area, 1)
        g = self.settings_area.group
        self.group_boxes = {key: g(key).box for key, *_rest in GROUPS}
        self.link_row = LinkRow
        self.privacy_hosts = {}
        if getattr(self, "privacy", None) is not None:
            self.privacy.stop()
            self.privacy.deleteLater()
        self.privacy = None
        self.settings_ready = False
        self.filling = None
        self.vpn_row = None
        self.router_state = None
        for attribute in ("strict_row", "strict_toggle", "browser_panel"):
            if hasattr(self, attribute):
                delattr(self, attribute)

    def ensure_settings(self):
        """Finish building the settings sections now (usually they are ready: see `prepare`)."""
        if self.settings_ready:
            return
        from ui.settings_area import GROUPS
        self.filling = self.filling or self.fill_groups()
        for _section in self.filling:
            pass
        self.settings_ready = True
        for key, *_rest in GROUPS:
            self.group_boxes[key].addStretch()
            regroup(self.group_boxes[key])
        self.refresh_cleanup()
        if self.data:
            self.apply_snapshot(self.data)
        self.adapt()

    def prepare(self):
        """Build what isn't shown yet in small pieces while nothing happens, so that the first click on a section
        opens it at once instead of waiting for its rows."""
        content = self.content
        if content is None or getattr(self, "preparing", None) is content:
            return
        self.preparing = content

        def piece():
            if self.content is not content or not self.isVisible():
                self.preparing = None
                return
            if QApplication.mouseButtons() != Qt.MouseButton.NoButton:
                timer.start(250)
                return
            if not BROWSERS[0] and time.monotonic() < deadline:      # still being looked for beside the window
                timer.start(60)
                return
            if not self.sites_loaded:
                self.sites_loaded = True
                self.refresh_rules()
            elif not self.settings_ready:
                self.filling = self.filling or self.fill_groups()
                if next(self.filling, None) is None:
                    self.ensure_settings()
            elif self.privacy is None:
                spot = QCursor.pos()         # the biggest piece waits until the mouse rests
                if spot != self.mouse_was:
                    self.mouse_was = spot
                    timer.start(500)
                    return
                import privacy_center
                self.privacy = privacy_center.PrivacyCenter(self)
                self.privacy.hide()
            else:
                return
            timer.start(40)
        self.mouse_was = None
        deadline = time.monotonic() + 8
        timer = QTimer(content, singleShot=True)
        timer.timeout.connect(piece)
        warm_up()
        timer.start(400)

    def subpage_host(self, group, name, title, subtitle=""):
        """A page inside a group that holds a full-height part (servers list, privacy center)."""
        column = self.settings_area.group(group).subpage(name, title, scroll=False)
        if subtitle:
            column.addWidget(wrapped(subtitle, "pageSub"))
        holder = QWidget(objectName="list")
        holder_box = QVBoxLayout(holder)
        holder_box.setContentsMargins(0, 0, 0, 0)
        column.addWidget(holder, 1)
        return holder, holder_box

    def spare(self, box, row, used):
        """A rare setting: only the person who already uses it sees it (to be able to turn it off)."""
        if used:
            box.addWidget(row)
        else:
            row.setParent(box.parentWidget())
            row.hide()

    def open_row(self, title, note, place):
        row = self.link_row(title, note)
        row.clicked.connect(lambda: self.select_page(place))
        return row

    def fill_groups(self):
        """Build the sections; yields after each one, so it can run in pieces."""
        boxes = self.group_boxes
        LinkRow = self.link_row
        # ---------------- Защита
        box = boxes["protect"]
        from ui.kill_card import KillCard
        self.kill_card = KillCard(self)
        box.addWidget(self.kill_card)
        box.addWidget(label(tr("Сайты и приложения из списка", "Sites and apps on your list"), "section"))
        self.strict_toggle = Switch(tone="steel")
        self.strict_toggle.clicked.connect(self.set_steel)
        self.strict_row = set_row(tr("Kill switch для сайтов", "The kill switch for sites"), tr(
            "Без VPN сайты и приложения из списка не откроются.", "Without the VPN, sites and apps on the list "
                                                                     "won't open."), with_help(self.strict_toggle, tr(
                "Если VPN отключится, сайт может открыться напрямую и узнать ваш настоящий адрес. С этим "
                "kill switch сайты и приложения из списка в этот момент не загрузятся.\n\nОстальные программы работают "
                "как раньше. Если после включения пропадёт интернет, Яйцегейт сам вернёт всё как было.",
                "If the VPN drops, a site may open directly and learn your real address. With this kill switch, "
                "sites and apps on the list won't load at that moment.\n\nOther programs work as before. If the "
                "internet goes away after you turn it on, Yaytsegate puts everything back itself."), tr("Kill switch для сайтов", "The kill switch for sites")))
        box.addWidget(self.strict_row)
        self.strict_state = wrapped("", "active")
        self.strict_state.setContentsMargins(2, 0, 0, 4)
        self.strict_state.hide()
        box.addWidget(self.strict_state)
        self.kill_all = Switch()       # only for a choice made before 1.19; the kill switch does this and more
        self.kill_all.clicked.connect(lambda checked: self.store_strict(kill_all=bool(checked)))
        self.kill_all_row = set_row(tr("Без VPN — никакого интернета", "No VPN, no internet"), tr(
            "Закрывает только то, что идёт через Яйцегейт. Чтобы закрыть все программы, включите kill switch выше.",
            "Closes only what goes through Yaytsegate. To close every program, turn on the kill switch above."),
            self.kill_all)
        self.kill_all_row.hide()
        box.addWidget(self.kill_all_row)
        guarded = privacy_guard.settings()
        self.tracker_toggle = Switch()
        self.tracker_toggle.setChecked(guarded["block_trackers"])
        self.tracker_toggle.clicked.connect(lambda on: self.store_privacy(block_trackers=bool(on)))
        box.addWidget(set_row(tr("Блокировать трекеры", "Block trackers"), tr(
            "Google Analytics, Яндекс Метрика и пиксели соцсетей не узнают, какие сайты вы открываете. Работает "
            "вместе с kill switch для сайтов.",
            "Google Analytics, Yandex Metrica and social pixels won't learn which sites you open. Works together with "
            "the kill switch for sites."), self.tracker_toggle))
        block_button = QPushButton(tr("Настроить", "Set up"))
        block_button.setCursor(Qt.CursorShape.PointingHandCursor)
        block_button.clicked.connect(lambda: blocks.open_blocks(self))
        self.spare(box, set_row(tr("Запретить сайты и программы", "Forbid sites and programs"), tr(
            "Windows не даст их открыть, даже когда Яйцегейт выключен",
            "Windows won't let them open, even with Yaytsegate off"), block_button), blocks.used())
        self.firewall_button = QPushButton(tr("Применить", "Apply"), objectName="primary")
        self.firewall_button.clicked.connect(lambda: self.sync_firewall(prompt=True))
        self.firewall_button.hide()
        self.firewall_row = set_row(tr("Правила брандмауэра", "Firewall rules"), "", self.firewall_button)
        box.addWidget(self.firewall_row)

        yield True
        # ---------------- Проверка утечек
        box = boxes["check"]
        check = QPushButton(tr("Проверить", "Check"), objectName="primary")
        check.setCursor(Qt.CursorShape.PointingHandCursor)
        check.clicked.connect(lambda: self.check_leaks())
        self.leak_button = check
        self.leak_row = set_row(tr("Что видят сайты", "What sites see"), tr(
            "Адрес, страна, время и другие мелочи, по которым сайт узнаёт, где вы на самом деле", "The address, country, time and other details that tell a site where you really are"), check)
        box.addWidget(self.leak_row)
        self.leak_result_title = label(tr("Результат", "Result"), "section")
        box.addWidget(self.leak_result_title)
        self.leak_results = QVBoxLayout()
        self.leak_results.setSpacing(0)
        box.addLayout(self.leak_results)
        self.console_toggle = Switch()
        self.console_toggle.setChecked(bool(appearance().get("console_check")))
        self.console_toggle.clicked.connect(lambda on: save_appearance(console_check=bool(on)))
        self.spare(box, set_row(tr("Проверять и консольные программы", "Check console programs too"), tr(
            "curl, git, игры и обновления могут идти мимо VPN", "curl, git, games and updates may go around the "
                                                                "VPN"), self.console_toggle),
                   self.console_toggle.isChecked())
        self.show_leak_results()

        yield True
        # ---------------- Браузеры
        box = boxes["browsers"]
        box.addWidget(label(tr("Какой браузер для чего", "Which browser for what"), "section"))
        import browser_ui
        self.browser_panel = browser_ui.TierPanel(self, known_browsers())
        self.browser_panel.changed.connect(lambda: self.snapshot.refresh())
        self.private_pick = self.browser_panel
        box.addWidget(self.browser_panel)
        box.addWidget(label(tr("Геолокация", "Location"), "section"))
        from ui.place_card import PlaceCard
        self.place_card = PlaceCard(self)
        box.addWidget(self.place_card)
        box.addWidget(label(tr("Защита браузеров", "Browser protection"), "section"))
        self.guard_toggle = Switch()
        self.guard_toggle.setChecked(guarded["browser_guard"])
        self.guard_toggle.clicked.connect(self.toggle_guard)
        box.addWidget(set_row(tr("Браузер не выдаёт адрес", "The browser doesn't give away your address"), tr(
            "Звонки и загрузка в браузере идут только через VPN, а место закрыто от сайтов. Браузер напишет, что им "
            "«управляет организация». Это нормально: так он называет любые такие настройки.",
            "Calls and loading in the browser go only through the VPN, and your location is closed to sites. The "
            "browser will say it's “managed by your organization”. That's normal: it says so about any such setting."), self.guard_toggle))
        self.strict_browsers = Switch()
        self.strict_browsers.setChecked(guarded["browser_strict"])
        self.strict_browsers.clicked.connect(self.toggle_browser_strict)
        box.addWidget(set_row(tr("Меньше слежки", "Less tracking"), tr(
            "Рекламным сетям сложнее следить за вами, а поиск не получает то, что вы ещё печатаете. Вход через "
            "Google или соцсети на некоторых сайтах может сломаться.",
            "Ad networks find it harder to follow you, and search doesn't get what you're still typing. Signing in "
            "with Google or a social network may break on some sites."), self.strict_browsers))
        self.links_toggle = Switch()
        self.links_toggle.setChecked(guarded["clean_links"])
        self.links_toggle.clicked.connect(lambda on: self.store_privacy(clean_links=bool(on)))
        box.addWidget(set_row(tr("Убирать метки слежки из ссылок", "Remove tracking tags from links"), tr(
            "По метке сайт узнаёт, откуда вы пришли и кто прислал ссылку. Яйцегейт уберёт её, когда откроете ссылку "
            "из другой программы",
            "A tag tells the site where you came from and who sent the link. Yaytsegate removes it when you open a "
            "link from another program"), self.links_toggle))
        self.router_button = QPushButton(tr("Включить", "Turn on"))
        self.router_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.router_button.clicked.connect(lambda: self.offer_link_router())
        self.router_row = set_row(tr("Ссылки в нужном браузере", "Links in the right browser"), tr(
            "Ссылка из Telegram или Discord откроется в том браузере, который вы выбрали для сайта. Для этого "
            "Яйцегейт станет браузером по умолчанию.",
            "A link from Telegram or Discord opens in the browser you chose for the site. For that Yaytsegate "
            "becomes the default browser."),
            self.router_button)
        self.router_note = self.router_row.note
        box.addWidget(self.router_row)

        yield True
        # ---------------- Мои данные
        box = boxes["mydata"]
        box.addWidget(label(tr("Браузеры", "Browsers"), "section"))
        self.default_cookies = self.action_box("cookies")
        self.default_cache = self.action_box("cache")
        for combo, kind in ((self.default_cookies, "cookies"), (self.default_cache, "cache")):
            combo.activated.connect(lambda _index, kind=kind: self.store_default(kind))
        box.addWidget(set_row(tr("Входы на сайты", "Sign-ins on sites"),
                              tr("Что делать с ними при очистке. У сайтов из списка это выбирается в карточке",
                                 "What cleaning does with them. For sites on your list it's chosen in their card"),
                              self.default_cookies))
        box.addWidget(set_row(tr("Кэш", "Cache"),
                              tr("Картинки и файлы, которые браузер сохранил", "Images and files the browser stored"),
                              self.default_cache))
        self.site_rows = QVBoxLayout()
        self.site_rows.setSpacing(0)
        box.addLayout(self.site_rows)
        adding = QWidget()
        add = QHBoxLayout(adding)
        add.setContentsMargins(0, px(6), 0, 0)
        self.domain = QLineEdit(placeholderText=tr("Ещё сайт со своей очисткой, например mail.google.com",
                                                   "Another site with its own cleanup, e.g. mail.google.com"))
        self.domain.returnPressed.connect(self.add_site_rule)
        add.addWidget(self.domain, 1)
        add_button = QPushButton(tr("Добавить", "Add"))
        add_button.clicked.connect(self.add_site_rule)
        add.addWidget(add_button)
        self.spare(box, adding, bool(getattr(self, "policy", None) and self.policy.sites))
        actions = QHBoxLayout()
        actions.setContentsMargins(0, px(10), 0, 0)
        actions.setSpacing(px(8))
        self.clear_cookies_button = QPushButton(tr("Очистить cookies", "Clear cookies"))
        self.clear_cookies_button.clicked.connect(self.begin_cleanup)
        self.clear_cache_button = QPushButton(tr("Очистить кэш", "Clear cache"))
        self.clear_cache_button.clicked.connect(self.begin_cache)
        actions.addWidget(self.clear_cookies_button)
        actions.addWidget(self.clear_cache_button)
        actions.addStretch()
        box.addLayout(actions)
        self.progress_panel = QWidget(objectName="progressPanel")
        loading = QVBoxLayout(self.progress_panel)
        loading.setContentsMargins(0, px(6), 0, 0)
        loading.setSpacing(px(6))
        caption = QHBoxLayout()
        self.progress_label = wrapped("", "desc")
        self.progress_count = label("", "desc")
        caption.addWidget(self.progress_label, 1)
        caption.addWidget(self.progress_count)
        loading.addLayout(caption)
        self.progress_bar = QProgressBar()
        self.progress_bar.setTextVisible(False)
        self.progress_animation = Motion(self.progress_bar, b"value", self)
        self.progress_animation.setDuration(220)
        self.progress_animation.setEasingCurve(QEasingCurve.Type.OutCubic)
        loading.addWidget(self.progress_bar)
        self.progress_panel.hide()
        box.addWidget(self.progress_panel)
        box.addWidget(label(tr("Приложения", "Apps"), "section"))
        box.addWidget(self.open_row(tr("Что о вас знают приложения", "What apps know about you"),
                                    tr("Что программы записали о вас и компьютере. Лишнее можно убрать, а потом "
                                       "вернуть", "What programs stored about you and the computer. Remove what you "
                                                  "don't need and bring it back later"), PROGRAMS_PAGE))
        from ui.shell import Segmented
        holder, holder_box = self.subpage_host("mydata", "apps", tr("Что о вас знают приложения",
                                                                    "What apps know about you"))
        self.programs_switch = Segmented([tr("Данные программ", "App data"), tr("Наблюдение", "Watching")])
        self.programs_switch.changed.connect(lambda index: self.open_privacy(1 + index))
        holder_box.addWidget(self.programs_switch, 0, Qt.AlignmentFlag.AlignLeft)
        inner = QWidget(objectName="list")
        inner.setLayout(QVBoxLayout())
        inner.layout().setContentsMargins(0, 0, 0, 0)
        holder_box.addWidget(inner, 1)
        self.privacy_hosts[PROGRAMS_PAGE] = inner
        self.make_sending_rows()
        sending_box = self.settings_area.group("mydata").subpage("sending", tr("Перед отправкой", "Before sending"),
                                                                 scroll=False)
        sending = QWidget(objectName="page")
        self.embedded = True
        self.sending_page(sending)
        self.embedded = False
        sending_box.addWidget(sending, 1)
        box.addWidget(label("", "section"))
        erase = QPushButton(tr("Стереть", "Erase"), objectName="danger")
        erase.clicked.connect(self.erase_traces)
        box.addWidget(set_row(tr("Стереть следы Яйцегейта", "Erase Yaytsegate's traces"), tr(
            "Удалит результаты проверок, отчёты, значки и профили сайтов, которых нет в списке. Настройки останутся",
            "Deletes check results, reports, icons and profiles of sites no longer on the list. Settings stay"), erase))

        yield True
        # ---------------- Windows
        box = boxes["windows"]
        self.windows_toggle = Switch()
        self.windows_toggle.setChecked(guarded["windows_privacy"])
        self.windows_toggle.clicked.connect(self.toggle_windows_privacy)
        box.addWidget(set_row(tr("Приватность Windows", "Windows privacy"), tr(
            "Программы не получат рекламный номер и место, а сайты не увидят список ваших языков. Выключите — всё "
            "вернётся как было.",
            "Programs won't get the advertising ID or your location, and sites won't see your language list. Turn it "
            "off and everything goes back."), self.windows_toggle))
        box.addWidget(self.open_row(tr("Проверить Windows", "Check Windows"),
                                    tr("Что Windows отправляет Microsoft и каким программам доступны камера и "
                                       "микрофон",
                                       "What Windows sends to Microsoft and which programs can use the camera and "
                                       "microphone"), WINDOWS_PAGE))
        holder, holder_box = self.subpage_host("windows", "audit", tr("Проверить Windows", "Check Windows"),
                                               tr("Ничего не меняется без вашего нажатия.",
                                                  "Nothing changes until you press a button."))
        self.privacy_hosts[WINDOWS_PAGE] = holder
        yield True
        # ---------------- Программа
        box = boxes["app"]
        box.addWidget(label(tr("VPN-программа", "VPN app"), "section"))
        self.vpn_row = LinkRow(tr("Программа VPN", "VPN app"), "")
        self.vpn_row.clicked.connect(lambda: self.select_page(SERVERS_PAGE))
        box.addWidget(self.vpn_row)
        self.client_start = Switch()
        self.client_start.clicked.connect(self.change_client_start)
        self.client_start_row = set_row(tr("Запускать VPN вместе с Windows", "Start the VPN with Windows"), "",
                                        self.client_start)
        box.addWidget(self.client_start_row)
        self.client_start_row.hide()
        find = QPushButton(tr("Выбрать", "Choose"))
        find.setCursor(Qt.CursorShape.PointingHandCursor)
        find.clicked.connect(self.find_vpn_folder)
        box.addWidget(set_row(tr("Папка v2rayN", "v2rayN folder"),
                              tr("Найденные копии и базы профилей", "Detected copies and profile databases"), find))
        protect = QPushButton(tr("Выбрать", "Choose"))
        protect.setCursor(Qt.CursorShape.PointingHandCursor)
        protect.clicked.connect(self.edit_protected_apps)
        self.spare(box, set_row(tr("Не менять сервер во время загрузок", "Keep the server during downloads"),
                                tr("Пока открыты выбранные программы, Яйцегейт не переключит сервер",
                                   "While the chosen programs are open, Yaytsegate won't switch the server"), protect),
                   global_mode.PROTECTED.exists())
        self.neighbor_title = label(tr("Другие VPN и обходы блокировок", "Other VPNs and unblockers"), "section")
        box.addWidget(self.neighbor_title)
        self.neighbor_title.hide()
        self.neighbor_rows = QVBoxLayout()
        self.neighbor_rows.setSpacing(0)
        box.addLayout(self.neighbor_rows)
        self.scan_toggle = Switch()      # on by default; the row is only for the one who turned it off before
        self.scan_toggle.clicked.connect(lambda checked: (neighbors.save(scan=bool(checked)), self.snapshot.refresh()))
        self.scan_row = set_row(tr("Находить автоматически", "Detect automatically"), "", self.scan_toggle)
        self.spare(box, self.scan_row, not neighbors.scanning())
        box.addWidget(label(tr("Яйцегейт", "Yaytsegate"), "section"))
        self.setup_button = QPushButton("")
        self.setup_button.clicked.connect(self.change_setup)
        self.autostart_row = set_row(tr("Запускать вместе с Windows", "Start with Windows"), "", self.setup_button)
        box.addWidget(self.autostart_row)
        self.language_button = Select("field")
        self.language_button.addItem("Русский", "ru")
        self.language_button.addItem("English", "en")
        self.language_button.setCurrentIndex(0 if tr("ru", "en") == "ru" else 1)
        self.language_button.activated.connect(
            lambda _i: self.switch_language() if self.language_button.currentData() != tr("ru", "en") else None)
        box.addWidget(set_row(tr("Язык", "Language"), "", self.language_button))
        self.theme_select = Select("field")
        for key, words in (("system", tr("Как в Windows", "As in Windows")), ("light", tr("Светлая", "Light")),
                           ("dark", tr("Тёмная", "Dark"))):
            self.theme_select.addItem(words, key)
        self.theme_select.setCurrentIndex(max(0, self.theme_select.findData(appearance().get("theme") or "system")))
        self.theme_select.activated.connect(lambda _i: self.switch_theme(self.theme_select.currentData()))
        box.addWidget(set_row(tr("Тема", "Theme"), "", self.theme_select))
        self.follow_switch = Switch()
        self.follow_row_sync()
        self.follow_switch.clicked.connect(lambda on: self.time_choice("on" if on else "off"))
        box.addWidget(set_row(tr("Переводить часы под страну VPN", "Move the clock to the VPN country"),
                              tr("Пока открыты сайты из списка, они видят время страны VPN, и по часам вас не узнать.",
                                 "While sites from your list are open they see the VPN country's time, so the clock "
                                 "doesn't give you away."), self.follow_switch))
        self.own_clock = Switch()
        self.own_clock.setChecked(privacy_guard.settings()["own_clock"])
        self.own_clock.clicked.connect(lambda on: privacy_guard.update(own_clock=on))
        box.addWidget(set_row(tr("Моё время в трее", "My time in the tray"),
                              tr("Отдельный значок рядом с часами Windows. Часы сверху, минуты снизу. "
                                 "Если значок скрыт, перетащите его из меню со стрелкой на панель задач.",
                                 "A separate icon with hours above minutes. If hidden, drag it from the "
                                 "overflow menu to the taskbar."),
                              self.own_clock))
        self.vpn_clock = Switch()
        self.vpn_clock.clicked.connect(self.toggle_vpn_clock)
        box.addWidget(set_row(tr("Только время VPN в трее", "VPN time in the tray only"),
                              tr("Windows и сайты сохраняют местное время. Значок показывает пояс последней "
                                 "проверки VPN. После смены сервера нажмите «Проверить настройки».",
                                 "Windows and sites keep local time. The icon uses the last checked VPN zone. "
                                 "Check settings again after switching servers."), self.vpn_clock))
        self.follow_row_sync()
        self.size_steps = soft.Steps(len(SIZES), SIZES.index(nearest_size()), tr("Размер интерфейса", "Interface size"))
        self.size_steps.chosen.connect(lambda index: self.resize_interface(SIZES[index]))
        box.addWidget(set_row(tr("Размер интерфейса", "Interface size"), f"{round(SCALE[0] * 100)} %", self.size_steps))
        self.motion_toggle = Switch()
        self.motion_toggle.setChecked(reduce_motion())
        self.motion_toggle.clicked.connect(self.toggle_motion)
        self.spare(box, set_row(tr("Меньше движения", "Less motion"), tr(
            "Без анимаций. Пока не трогаете, работает как в Windows",
            "No animations. Until you change it, it follows Windows"), self.motion_toggle), reduce_motion())
        self.advanced_toggle = Switch()
        self.advanced_toggle.setChecked(view_mode.advanced())
        self.advanced_toggle.clicked.connect(self.toggle_advanced)
        self.spare(box, set_row(tr("Подробный режим", "Detailed view"), tr(
            "Показывать полные пути к файлам и технические подробности",
            "Show full file paths and technical details"),
            self.advanced_toggle), view_mode.advanced())
        box.addWidget(self.open_row(tr("Что изменил Яйцегейт", "What Yaytsegate changed"),
                                    tr("Любое изменение можно вернуть", "Any change can be undone"), HISTORY_PAGE))
        holder, _box = self.subpage_host("app", "history", tr("Что изменил Яйцегейт", "What Yaytsegate changed"),
                                         tr("Любое изменение можно вернуть.", "Any change can be undone."))
        self.privacy_hosts[HISTORY_PAGE] = holder
        box.addWidget(set_row(tr(f"Версия {product.VERSION}", f"Version {product.VERSION}"),
                              tr("Новые версии ставятся сами", "New versions install themselves")))
        box.addWidget(label("", "section"))
        off = QPushButton(tr("Выключить", "Turn off"), objectName="danger")
        off.clicked.connect(lambda: turn_off() if confirm(
            self, product.NAME, tr("Выключить Яйцегейт?", "Turn Yaytsegate off?"),
            tr("Защита не будет работать, пока не запустите его снова.",
               "Protection won't work until you start it again."), action=tr("Выключить", "Turn off"), danger=True)
            else None)
        box.addWidget(set_row(tr("Выключить Яйцегейт", "Turn Yaytsegate off"),
                              tr("Защита остановится, пока не запустите его снова",
                                 "Protection stops until you start it again"), off))

        yield True
        # ---------------- Помощь
        box = boxes["help"]
        restore = QPushButton(tr("Восстановить", "Restore"), objectName="primary")
        restore.setCursor(Qt.CursorShape.PointingHandCursor)
        restore.clicked.connect(self.restore_internet)
        self.restore_row = set_row(tr("Пропал интернет", "Internet is gone"), tr(
            "Яйцегейт снимет свою блокировку и проверит подключение. Если он сам не открывается: «Пуск» → «Яйцегейт» "
            "→ «Восстановление сети».", "Yaytsegate lifts its block and checks the connection. If it "
                                                   "doesn't open itself: Start → Yaytsegate → Network recovery."), restore)
        box.addWidget(self.restore_row)
        self.diagnose = QPushButton(tr("Собрать", "Collect"))
        self.diagnose.setCursor(Qt.CursorShape.PointingHandCursor)
        self.diagnose.clicked.connect(self.check_connection)
        box.addWidget(set_row(tr("Отчёт для разработчика", "Report for the developer"), tr(
            "Поможет найти причину сбоя. В нём нет адресов, имён и ключей. Перед отправкой увидите весь текст",
            "Helps find the cause of a failure. It has no addresses, names or keys. You see the whole text before "
            "sending"), self.diagnose))

    def show_leak_results(self):
        """The last check's lines (states and titles only, as stored)."""
        if getattr(self, "leak_results", None) is None:
            return
        import privacy_audit
        while self.leak_results.count():
            item = self.leak_results.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        try:
            data = automatic.read_json(privacy_audit.LEAKS) if privacy_audit.LEAKS.exists() else None
        except (OSError, ValueError):
            data = None
        items = (data or {}).get("items") or []
        self.leak_result_title.setVisible(bool(items))
        describe(self.leak_row, checked_at_text((data or {}).get("at", 0)) or tr(
            "Включите VPN и нажмите «Проверить».", "Turn on the VPN and press Check."))
        if not items:
            return
        rows = []
        for item in items[:12]:
            state = item.get("state")
            mark = label("●")
            mark.setStyleSheet(f"color: {C['green'] if state == 'ok' else C['orange'] if state == 'warn' else C['red']}; "
                               "font-size: 9px;")
            row = set_row(item.get("title", ""), "", mark)
            rows.append(row)
        group = Grouped()
        for row in rows:
            row.layout().setContentsMargins(0, px(14), 0, px(14))
            group.add(row)
        self.leak_results.addWidget(group)

    def restore_internet(self):
        """«Пропал интернет»: the same as the tray's item — the core lifts the block and checks the result."""
        import core_tasks
        exe = core_tasks.core_exe()
        if exe is None:
            alert(self, product.NAME, tr("Откройте «Пуск» → «Яйцегейт» → «Восстановление сети».",
                                         "Open Start → Yaytsegate → Network recovery."))
            return
        button = self.restore_row.findChild(QPushButton)
        button.setEnabled(False)
        button.setText(tr("Возвращаю…", "Restoring…"))

        def work():
            done = subprocess.run([str(exe), "--restore-internet"], capture_output=True, text=True, timeout=120,
                                  creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            return done.returncode, (done.stdout or "").strip()

        def finished(result, error):
            button.setEnabled(True)
            button.setText(tr("Восстановить", "Restore"))
            code = result[0] if result else 6
            words = {0: tr("Интернет вернулся: блокировка снята, подключение проверено.",
                           "The internet is back: the block is lifted and the connection checked."),
                     4: tr("Блокировка снята, но интернета нет. Проверьте Wi-Fi или кабель.",
                           "The block is lifted, but there's no internet. Check the Wi-Fi or cable."),
                     9: tr("Уже возвращаю интернет — подождите немного.", "Already restoring the internet — wait a "
                           "moment.")}
            text = words.get(code) or tr("Интернет не вернулся. Откройте «Пуск» → «Яйцегейт» → «Восстановление сети» "
                                         "и выберите «Вернуть обычный интернет».",
                                         "The internet isn't back. Open Start → Yaytsegate → Network recovery and "
                                         "choose “Normal internet”.")
            if error:
                text = str(error)
            alert(self, tr("Пропал интернет", "Internet is gone"), text)
            self.snapshot.refresh()
        run_task(self, work, finished)

    def make_sending_rows(self):
        import guide
        self.photo_button = QPushButton(tr("Открыть", "Open"))
        self.photo_button.clicked.connect(self.open_send_prep)
        self.sending_rows.append(set_row(tr("Фото и скриншоты", "Photos and screenshots"), tr(
            "Убрать место съёмки, дату и модель телефона, закрасить лишнее",
            "Remove the place, date and phone model, paint over what's extra"), self.photo_button))
        text_button = QPushButton(tr("Открыть", "Open"))
        text_button.clicked.connect(lambda: guide.text_tool(self))
        self.sending_rows.append(set_row(tr("Текст без личного", "Text without personal details"), tr(
            "Спрятать телефоны, почту и номера карт",
            "Hide phones, emails and card numbers"), text_button))
        link_button = QPushButton(tr("Проверить", "Check"))
        link_button.clicked.connect(lambda: tools.link(self))
        self.sending_rows.append(set_row(tr("Проверить ссылку", "Check a link"), tr(
            "Узнать, не подделка ли это, не открывая ссылку",
            "Find out whether it's a fake without opening the link"), link_button))
        crypt_button = QPushButton(tr("Выбрать файл", "Choose file"))
        crypt_button.clicked.connect(lambda: tools.encrypt(self))
        self.sending_rows.append(set_row(tr("Зашифровать файл", "Encrypt a file"), tr(
            "Файл откроет только тот, у кого есть пароль или ключ. Расшифровать можно здесь же.",
            "Only someone with the password or key can open the file. You can decrypt it here too."), crypt_button))
        keys = QPushButton(tr("Открыть", "Open"))
        keys.clicked.connect(lambda: tools.file_keys(self))
        self.sending_rows.append(set_row(tr("Мой ключ для файлов", "My file key"),
            tr("Открытый ключ дайте тем, кто шлёт вам файлы. Личный сохраните: без него их не открыть.", "Give the public key to those who send you "
                                                                      "files. Save the private one: without it you "
                                                                      "can't open them."), keys))

    def tool_button(self, symbol, tooltip):
        button = QPushButton(icon(symbol), "", objectName="tool")
        button.setIconSize(QSize(px(19), px(19)))
        button.setFixedSize(px(36), px(36))
        button.setToolTip(tooltip)
        button.setAccessibleName(tooltip)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        return button

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.adapt()

    def zoom(self, step):
        """Ctrl + and Ctrl −: the next size up or down; Ctrl 0: the ordinary one."""
        index = SIZES.index(nearest_size()) + step
        self.resize_interface(1.0 if step == 0 else SIZES[max(0, min(len(SIZES) - 1, index))])

    def resize_interface(self, size):
        if size == SCALE[0]:
            return
        if self.busy() or getattr(self, "steel_busy", False):
            if getattr(self, "size_steps", None) is not None:
                self.size_steps.set_current(SIZES.index(nearest_size()))
            self.notify(tr("Размер изменится после проверки. Попробуйте чуть позже",
                           "The size can be changed after the check"), "tip")
            return
        if getattr(self, "zooming", False):
            self.next_size = size           # the last choice wins once the present change is over
            return
        self.zooming, self.next_size = True, None
        ratio = size / SCALE[0]
        area = self.scrolled_area()
        place = area.verticalScrollBar().value() if area is not None else 0

        def rebuild():
            self.setUpdatesEnabled(False)
            try:
                self.drop_content()         # first: restyling the old widgets took over a second
                set_scale(size)
                apply_theme(QApplication.instance())
                self.build()
                shown = self.scrolled_area()
                if shown is not None and place:
                    QApplication.sendPostedEvents(None, QEvent.Type.LayoutRequest)
                    shown.verticalScrollBar().setValue(round(place * ratio))
            finally:
                self.setUpdatesEnabled(True)

        def done():
            self.zooming = False
            if self.next_size is not None:
                self.resize_interface(self.next_size)
        save_appearance(scale=size)
        soft.Zoom(self, self.grab(), ratio, rebuild, done)

    def scrolled_area(self):
        """The scroll area of the page on screen."""
        page = self.pages.currentWidget()
        areas = [area for area in page.findChildren(QScrollArea) if area.isVisible()]
        return max(areas, key=lambda area: area.width() * area.height(), default=None)

    def showEvent(self, event):
        super().showEvent(event)
        if not getattr(self, "_native", False):
            self._native = True
            self.native_setup()
        self.prepare()

    def nativeEvent(self, event_type, message):
        result = self.frameless_event(event_type, message)
        return result if result is not None else super().nativeEvent(event_type, message)

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.WindowStateChange and self.content is not None:
            self.window_controls.sync()
        if event.type() == QEvent.Type.WindowStateChange:
            MOTION["paused"] = self.isMinimized()   # nothing moves while nobody can see it (spec item 105)
        if event.type() == QEvent.Type.ActivationChange and getattr(self, "snapshot", None) is not None:
            self.snapshot.active = self.isActiveWindow() and not self.isMinimized()
            if self.snapshot.active:        # after Windows' own animation of the window, not during it
                QTimer.singleShot(350, self, lambda: self.snapshot.refresh() if self.snapshot.active else None)

    def page_frame(self, page, title, subtitle="", *, scroll=False, actions=()):
        """A page: large title, one line about it and its content in a centred column (title None: a part of a
        page, e.g. a tab of Internet, without its own heading)."""
        outer = QVBoxLayout(page)
        outer.setContentsMargins(0, 0, 0, 0)
        content = QWidget(objectName="list")
        centered = QHBoxLayout(content)
        centered.setContentsMargins(0, 0, 0, 0)
        inner = QWidget(objectName="list")
        inner.setMaximumWidth(px(920))
        centered.addWidget(inner)
        box = QVBoxLayout(inner)
        box.setSpacing(px(8))
        self.page_boxes.append(box)
        sub = wrapped(subtitle, "pageSub")
        if title is None or self.embedded:
            box.addWidget(sub)
            if not subtitle:
                sub.hide()
        else:
            head = QHBoxLayout()
            head.setSpacing(px(8))
            words = QVBoxLayout()
            words.setSpacing(px(4))
            words.addWidget(label(title, "pageTitle"))
            words.addWidget(sub)
            if not subtitle:
                sub.hide()
            head.addLayout(words, 1)
            for action in actions:
                head.addWidget(action, 0, Qt.AlignmentFlag.AlignBottom)
            box.addLayout(head)
            box.addSpacing(px(22))
        if scroll:
            area = QScrollArea(widgetResizable=True)
            area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            area.setWidget(content)
            outer.addWidget(area)
        else:
            outer.addWidget(content)
        return box, sub

    # ------------------------------------------------------------ pages

    def sending_page(self, page):
        """Before something leaves the computer: pictures and text without personal details (spec items 42–55)."""
        from ui.sending import CleaningDiagram, DropZone
        box, _ = self.page_frame(page, tr("Отправка", "Sending"), tr(
            "Уберите лишнее из фото, скриншота или текста, прежде чем отправить.",
            "Remove what's extra from a photo, screenshot or text before you send it."), scroll=True)
        explain = QFrame(objectName="card")
        explain.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        inner = QVBoxLayout(explain)
        inner.setContentsMargins(px(24), px(16), px(24), px(14))
        inner.setSpacing(px(6))
        inner.addWidget(CleaningDiagram())
        inner.addWidget(wrapped(tr(
            "В файле фото записано, где, когда и на какой телефон его сняли. Яйцегейт сделает копию без этих "
            "сведений. Качество и сам снимок не изменятся.",
            "A photo file says where, when and with which phone it was taken. Yaytsegate makes a copy without that. "
            "The quality and the original stay the same."), "desc"))
        box.addWidget(explain)
        box.addSpacing(px(8))
        drop = DropZone()
        drop.files.connect(self.open_send_prep)
        drop.clicked.connect(self.open_send_prep)
        box.addWidget(drop)
        box.addSpacing(px(14))
        self.clean_sending_toggle = Switch()
        self.clean_sending_toggle.setChecked(bool(appearance().get("clean_sending")))
        self.clean_sending_toggle.clicked.connect(lambda on: save_appearance(clean_sending=bool(on)))
        box.addWidget(set_row(
            tr("Чистить картинки при копировании", "Clean copied images"),
            tr("Копируете картинку — вставляется уже без места съёмки и модели телефона. Сам файл, текст и "
               "перетаскивание мышкой Яйцегейт не трогает. Работает с JPG, PNG и WebP.",
               "You copy a picture and paste it already without the place and phone model. The file itself, text and "
               "dragging aren't touched. Works with JPG, PNG and WebP."),
            self.clean_sending_toggle))
        box.addSpacing(px(14))
        box.addWidget(label(tr("Инструменты", "Tools"), "section"))
        for row in self.sending_rows:
            box.addWidget(row)
        box.addSpacing(px(14))
        box.addWidget(label(tr("Что убирается из картинок", "What is removed from pictures"), "section"))
        import image_meta
        for key in ("gps", "camera", "serial", "owner", "date", "xmp", "thumbnail"):
            box.addWidget(set_row(tr(*image_meta.LABELS[key])))
        box.addStretch()
        regroup(box)

    def toggle_advanced(self, on):
        view_mode.ADVANCED[0] = bool(on)
        save_appearance(advanced=bool(on))
        privacy = getattr(self, "privacy", None)
        if privacy is not None:
            privacy.catalog.apply_mode()
        self.notify(tr("Подробный режим включён", "Detailed view on") if on else
                    tr("Показывается только главное", "Showing only what matters"))

    def toggle_motion(self, on):
        MOTION["reduce"] = bool(on)
        save_appearance(reduce_motion=bool(on))
        self.notify(tr("Движение уменьшено", "Motion reduced") if on else tr("Анимации включены", "Animations on"))

    def notify(self, text, tone="ok"):
        """A calm short message at the bottom (spec item 108)."""
        if self.toast is not None:
            self.toast.say(text, tone)

    def servers_page(self, page):
        box = self.lane(page, scroll=False)
        self.subtitle = self.page_head(box, tr("Серверы", "Servers"), " ")
        self.servers_line = QBoxLayout(QBoxLayout.Direction.LeftToRight)     # two lines in a narrow window
        self.servers_line.setSpacing(px(6))
        row = QHBoxLayout()
        row.setSpacing(px(4))
        self.client_box = Select()
        self.client_box.setToolTip(tr("Программа, через которую работает VPN", "The app that runs your VPN"))
        self.client_box.activated.connect(self.choose_client)
        row.addWidget(self.client_box)
        self.group_box = Select()
        self.group_box.setToolTip(tr("Группа серверов в программе", "Server group in the client"))
        self.group_box.activated.connect(self.choose_group)
        row.addWidget(self.group_box)
        self.key_button = icon_button("key", tr("Ключ Clash API", "Clash API key"), tr("Ключ", "Key"), style="quiet")
        self.key_button.clicked.connect(self.enter_secret)
        row.addWidget(self.key_button)
        row.addStretch()
        self.count = label("", "desc")
        self.count.setToolTip(tr("Сколько серверов отмечено и сколько всего", "How many servers are ticked and how many there are"))
        row.addWidget(self.count)
        row.addSpacing(px(6))
        self.sort_box = Select()
        self.sort_box.setToolTip(tr("Сортировка", "Sort"))
        for title, key in ((tr("Отмеченные", "Ticked"), "ticked"), (tr("Задержка", "Latency"), "delay"),
                           (tr("Имя", "Name"), "name"), (tr("Как в клиенте", "Client order"), "client")):
            self.sort_box.addItem(icon("sort"), title, key)
        self.sort_box.setCurrentIndex(max(0, self.sort_box.findData(clients.preferences().get("sort", "ticked"))))
        self.sort_box.activated.connect(self.choose_sort)
        row.addWidget(self.sort_box)
        self.search = SearchField(tr("Поиск", "Search"))
        self.search_wait = QTimer(self.search, singleShot=True, interval=140)
        self.search_wait.timeout.connect(lambda: (self.reset_list(), self.render_servers()))
        self.search.textChanged.connect(self.search_wait.start)
        self.servers_line.addLayout(row, 1)
        self.servers_line.addWidget(self.search)
        box.addLayout(self.servers_line)
        intro = QHBoxLayout()
        intro.setSpacing(px(8))
        intro.addWidget(wrapped(tr("Отметьте серверы, которым доверяете. Звезда — основной сервер.",
                                   "Tick the servers you trust. The star is the main one."), "desc"), 1)
        from ui.help import HelpButton
        intro.addWidget(HelpButton(tr(
            "Сайты и приложения из списка открываются только через отмеченные серверы. Первым Яйцегейт возьмёт "
            "сервер со звездой.\n\nСервер в самом v2rayN от этого не меняется.",
            "Sites and apps on the list open only through ticked servers. Yaytsegate takes the starred one "
            "first.\n\nThe server in v2rayN itself doesn't change."), tr("Серверы VPN", "VPN servers")), 0, Qt.AlignmentFlag.AlignTop)
        box.addLayout(intro)
        self.category_bar = QWidget()
        self.categories = QHBoxLayout(self.category_bar)
        self.categories.setContentsMargins(px(2), px(6), 0, 0)
        self.categories.setSpacing(px(18))
        self.category_bar.hide()
        box.addWidget(self.category_bar)
        box.addSpacing(px(8))
        scroll = QScrollArea(widgetResizable=True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.server_scroll = scroll
        listing = QWidget(objectName="list")
        self.rows = QVBoxLayout(listing)
        self.rows.setContentsMargins(0, 0, px(6), 0)
        self.rows.setSpacing(px(2))
        scroll.setWidget(listing)
        box.addWidget(scroll, 1)

    # ------------------------------------------------------------ snapshot

    def busy(self):
        return self.setting_up or bool(self.privacy_worker and self.privacy_worker.isRunning())

    def apply_snapshot(self, data):
        if "error" in data:
            self.footer.setText(data["error"])
            return
        if self.data and data.get("at", 0) < getattr(self, "choice_at", 0):
            # collected before the last click: keep what the user just ticked instead of flashing the old state
            data["approved"], data["priority"] = self.data.get("approved", set()), self.data.get("priority")
        self.data = data
        if getattr(self, "waiting_for_snapshot", False):
            self.waiting_for_snapshot = False
            if not (data.get("vpn_start") or {}).get("pending"):
                check_only = getattr(self, "waiting_check_only", False)
                sheet, self.waiting_sheet = getattr(self, "waiting_sheet", False), False
                QTimer.singleShot(0, self.open_setup if sheet else lambda: self.run_setup(check_only=check_only))
        elif getattr(self, "resume_setup", False) and data.get("client") is not None:
            self.resume_setup = False   # «Указать программу» continues setup from the same place
            QTimer.singleShot(0, self.open_setup)
        self.updating = True
        try:
            self.show_header(data)
            self.show_clients(data)
            self.render_servers()
            self.show_server_meta(data)
            names = tuple((row.id, row.name) for row in data.get("servers", []))
            names = (names, data.get("rules_changed"), data.get("unresolved_apps"), data.get("selected"), data.get("vpn_port"), data.get("tun"), str(data.get("exit")), data.get("tun_state"), data.get("gateway"),
                     data.get("configuration"), data.get("firewall"), data.get("links_ready"), frozenset(data.get("bypass", ())),
                     (data.get("strict") or {}).get("enabled"), frozenset(data.get("approved", set())),
                     site_access.verified(data, self.home_memory()[1]))
            if names != getattr(self, "rule_names", None):
                self.rule_names = names
                self.refresh_rules()
            self.show_neighbors(data)
            if self.settings_ready:
                self.show_protection(data)
                self.show_client_start(data)
                self.show_router()
            self.show_home()
        finally:
            self.updating = False

    def show_header(self, data):
        client = data.get("client")
        status = data.get("status") or {}
        strict = data.get("strict") or {}
        names = {row.id: row.name for row in data.get("servers", [])}
        if client is None:
            self.subtitle.setText(data.get("client_error") or tr("Программа для VPN не найдена", "No VPN client found"))
        elif not display_running(data):
            self.subtitle.setText(f"{client.name} · " + tr("не запущен", "not running"))
        else:
            current = names.get(data.get("selected"), tr("сервер не выбран", "no server selected"))
            self.subtitle.setText(f"{client.name} · {current}")
        working = bool(status.get("mode") == "global")
        if strict.get("enabled") and working:
            text, color = tr("Строгая защита", "Strict protection"), C["green"]
        elif working:
            text, color = tr("Работает", "Running"), C["green"]
        elif data.get("installed"):
            text, color = tr("Запускается…", "Starting…"), C["orange"]
        else:
            text, color = tr("Не настроен", "Not set up"), C["text3"]
        self.pill.set_state(text, color)
        self.show_connection(data, working, strict)
        issue = status.get("issue") or data.get("client_error") or ""
        if self.privacy_worker and self.privacy_worker.isRunning():
            self.footer.setText(tr("Очистка данных…", "Cleaning data…"))
        else:
            self.footer.setText(issue)
        if self.settings_ready:
            self.language_button.setEnabled(not self.busy())

    def show_connection(self, data, working, strict):
        """What is really happening with the connection, in a few words: Home's «Подключение» and the VPN row."""
        client = data.get("client")
        names = {row.id: row.name for row in data.get("servers", [])}
        server = names.get(data.get("selected"), "")
        delay = (data.get("delays") or {}).get(data.get("selected"))
        if client is None:
            text, tone = tr("VPN-программа не найдена", "No VPN app found"), "bad"
        elif not display_running(data):
            text, tone = tr(f"{client.name} не запущен", f"{client.name} isn't running"), "bad"
        elif working:
            details = [client.name, server or tr("сервер не выбран", "no server selected")]
            if isinstance(delay, (int, float)) and delay > 0:
                details.append(tr(f"{int(delay)} мс", f"{int(delay)} ms"))
            text, tone = " · ".join(details), "ok"
        else:
            text, tone = tr(f"{client.name} · подключаюсь…", f"{client.name} · connecting…"), "warn"
        if isinstance(client, clients.V2rayN):
            import time
            record = data.get("exit")
            place = (record["country"] + " " + time.strftime("%H:%M", time.localtime(record["at"]))
                     if record else tr("не проверен", "unverified"))
            state = data.get("tun_state") or tr("не проверен", "unverified")
            text = (tr("Профиль: ", "Profile: ") + (server or "—") + tr(" · Выход прокси: ", " · Proxy exit: ")
                    + place + " · TUN: " + state)
            if data.get("client_error"):
                text, tone = data["client_error"], "warn"
            elif not data.get("vpn_port"):
                tone = "warn"
        self.connection_summary = (text, tone)
        if getattr(self, "vpn_row", None) is not None:
            self.vpn_row.set_text(note=text, tone=tone)

    def show_clients(self, data):
        items = data.get("clients", [])
        current = data.get("client")
        keys = data.get("client_keys")
        if keys is None:
            keys = tuple((item.key, item.running) for item in items)
        if keys != self.client_keys:
            self.client_keys = keys
            self.client_box.clear()
            for item, (_, running) in zip(items, keys):
                self.client_box.addItem(icon("server", C["green"] if running else C["text2"]),
                                        item.name, item.key)
            if not items:
                self.client_box.addItem(tr("Программы для VPN не найдены", "No VPN clients found"), None)
        if current is not None:
            self.client_box.setCurrentIndex(max(0, self.client_box.findData(current.key)))
        groups = data.get("groups") or []
        if [self.group_box.itemText(i) for i in range(self.group_box.count())] != groups:
            self.group_box.clear()
            self.group_box.addItems(groups)
        self.group_box.setVisible(len(groups) > 1)
        if data.get("group"):
            self.group_box.setCurrentText(data["group"])
        self.key_button.setVisible(isinstance(current, clients.Clash) and current.running and
                                   (current.info.locked or not current.info.controller))

    def show_server_meta(self, data):
        delay = data.get("delays", {})
        active = data.get("selected")
        for id, meta in self.controls.items():
            look = (id == active, delay.get(id))
            if getattr(meta, "look", None) == look:
                continue
            meta.look = look
            online = id == active
            meta.set_online(online)
            if online:
                meta.setText("")
                tip = tr("Активный сервер", "Active server")
            elif delay.get(id):
                meta.setText(f"{delay[id]} {tr('мс', 'ms')}")
                tip = tr("Задержка по последней проверке", "Latency from the last check")
            else:
                meta.setText("")
                tip = ""
            meta.setToolTip(tip)

    def show_protection(self, data):
        strict = data.get("strict") or {}
        status = (data.get("status") or {}).get("strict") or {}
        self.strict_toggle.setChecked(bool(strict.get("enabled")))
        self.kill_all.setChecked(bool(strict.get("kill_all")))
        self.kill_all_row.setVisible(bool(strict.get("enabled") and strict.get("kill_all"))
                                     and strict_gate.kill_mode(strict) == "off")
        self.kill_card.show_data(strict, data.get("kill"))
        if not strict.get("enabled"):
            self.strict_state.setText("")
            self.strict_state.hide()
        else:
            self.strict_state.show()
            if not status.get("enabled"):
                self.strict_state.setText(tr("Включается…", "Turning on…"))
            elif status.get("yielded"):
                self.strict_state.setText(tr(f"Не работает: прокси Windows занял {status['yielded']}. Закройте эту "
                                             f"программу",
                                             f"Not working: {status['yielded']} took the Windows proxy. Close that "
                                             f"program"))
            else:
                counts = status.get("counts") or {}
                vpn = tr("VPN на связи", "VPN connected") if status.get("upstream") else tr("VPN выключен", "VPN is off")
                trackers = counts.get("trackers", 0)
                self.strict_state.setText(f"{vpn} · " + tr(f"заблокировано {counts.get('block', 0)}",
                                                          f"blocked {counts.get('block', 0)}") +
                                          (tr(f", из них трекеров {trackers}", f", {trackers} of them trackers")
                                           if trackers else ""))
        firewall_info = data.get("firewall")
        self.firewall_row.setVisible(bool(strict.get("enabled")))
        if not strict.get("enabled") or firewall_info is None:
            describe(self.firewall_row, tr("Брандмауэр Windows не пускает приложения из списка мимо VPN.",
                                           "Windows Firewall doesn't let apps on the list around the VPN.")
                                        if strict.get("enabled") else "")
            self.firewall_button.hide()
        else:
            count, synced = firewall_info
            if synced:
                describe(self.firewall_row, tr(f"Защищено приложений: {count}", f"{count} apps protected"))
                self.firewall_button.hide()
            else:
                describe(self.firewall_row, tr("Список приложений поменялся, а правила ещё старые. Нажмите «Применить».", "The app list changed, but the "
                                                                                      "rules are still old. Press "
                                                                                      "Apply."))
                self.firewall_button.show()
        # a row only while there is something to do
        self.firewall_row.setVisible(bool(strict.get("enabled")) and not self.firewall_button.isHidden())
        installed = data.get("installed")
        describe(self.autostart_row,
            tr("Защита включается вместе с компьютером. Окно можно закрывать.", "Protection starts with the computer. You can "
                                                                  "close the window.")
            if installed else tr("После перезагрузки защита не включится сама.", "After a restart protection won't start by itself."))
        self.setup_button.setText(tr("Отключить", "Turn off") if installed else tr("Настроить", "Set up"))
        look = "quiet" if installed else "primary"
        if self.setup_button.objectName() != look:
            self.setup_button.setObjectName(look)
            self.setup_button.style().unpolish(self.setup_button)
            self.setup_button.style().polish(self.setup_button)

    def show_client_start(self, data):
        client = data.get("client")
        exe = getattr(getattr(client, "info", None), "exe", None)
        self.client_start_row.setVisible(bool(exe))
        if not exe:
            return
        self.client_start_row.findChild(QLabel, "setLabel").setText(
            tr(f"Запускать {client.name} вместе с Windows", f"Start {client.name} with Windows"))
        on = bool(data.get("client_start"))
        if self.client_start.isChecked() != on:
            self.client_start.setChecked(on)
        describe(self.client_start_row, tr(
            f"VPN заработает сразу, как включится компьютер.",
            f"Turn on the computer and the VPN is already working."))

    def change_client_start(self, checked):
        client = self.data.get("client")
        exe = getattr(getattr(client, "info", None), "exe", None)
        import v2rayn_setup
        if exe is not None and getattr(client, "family", "") == "v2rayn":
            # v2rayN with TUN starts through its task (administrator rights, one prompt), never by a Run entry
            if checked and not v2rayn_setup.configured(exe):
                self.client_start.setChecked(False)
                self.select_page(HOME_PAGE)
                self.open_setup()
                return
            if not checked and v2rayn_setup.configured(exe):
                def done(_result, error):
                    if error:
                        self.client_start.setChecked(True)
                        alert(self, product.NAME, str(error))
                    self.snapshot.refresh()
                run_task(self, v2rayn_setup.remove, done)
                return
        try:
            client_autostart.set_enabled(exe, bool(checked))
        except OSError as error:
            self.client_start.setChecked(not checked)
            alert(self, product.NAME, str(error))
            return
        self.data["client_start"] = bool(checked)
        self.snapshot.refresh()

    def show_neighbors(self, data):
        found = data.get("neighbors", [])
        scan = neighbors.scanning()
        if self.settings_ready:
            self.scan_toggle.setChecked(scan)
            self.neighbor_title.setVisible(bool(found))
        signature = (scan, tuple((item.key, item.running, neighbors.mode(item.key)) for item in found))
        if self.settings_ready and signature != self.neighbor_signature:
            self.neighbor_signature = signature
            while self.neighbor_rows.count():
                item = self.neighbor_rows.takeAt(0)
                if item.widget():
                    item.widget().deleteLater()
            group = Grouped()
            self.neighbor_rows.addWidget(group)
            group.setVisible(bool(found))
            for item in found:
                row = QFrame(objectName="setRow")
                line = QHBoxLayout(row)
                line.setContentsMargins(0, px(16), 0, px(16))
                text = QVBoxLayout()
                text.setSpacing(px(4))
                text.addWidget(label(item.name, "setLabel"))
                text.addWidget(label(item.describe(), "desc"))
                line.addLayout(text, 1)
                choice = Select()
                choice.addItem(tr("Не мешать", "Leave alone"), "coexist")
                choice.addItem(tr("Работать поверх", "Take priority"), "override")
                choice.setCurrentIndex(choice.findData(neighbors.mode(item.key)))
                choice.activated.connect(lambda _i, key=item.key, box=choice: (
                    neighbors.set_mode(key, box.currentData()), self.snapshot.refresh()))
                line.addWidget(choice)
                group.add(row)

    # ------------------------------------------------------------ servers

    def choose_client(self, index):
        key = self.client_box.itemData(index)
        if key:
            clients.save_preferences(client=key)
            self.shown = None
            self.reset_list()
            self.snapshot.refresh()

    def choose_sort(self, _index):
        try:
            clients.save_preferences(sort=self.sort_box.currentData())
        except OSError:
            pass
        self.reset_list()
        self.render_servers()

    def reset_list(self):
        """A new sort, search or tab starts from the top with the first page."""
        self.held_order = None
        self.server_limit = PAGE

    def ordered(self, rows, approved, priority):
        held = getattr(self, "held_order", None)
        if held:
            # Ticking a server keeps the list where it is; the order refreshes on the next sort or search.
            return sorted(rows, key=lambda row: held.get(row.id, len(held)))
        mode = self.sort_box.currentData()
        delays = self.data.get("delays", {})
        first = lambda row: (row.approval != priority, row.approval not in approved)
        if mode == "name":
            return sorted(rows, key=lambda row: row.name.casefold())
        if mode == "delay":
            return sorted(rows, key=lambda row: (not delays.get(row.id), delays.get(row.id) or 0, row.name.casefold()))
        if mode == "client":
            return list(rows)
        return sorted(rows, key=first)

    def choose_group(self, _index):
        client = self.data.get("client")
        if client is not None and self.group_box.currentText():
            clients.save_preferences(groups={client.key: self.group_box.currentText()})
            self.snapshot.refresh()

    def enter_secret(self):
        client = self.data.get("client")
        if client is None:
            return
        secret = ask_text(self, tr("Ключ Clash API", "Clash API key"),
                          tr(f"{client.name} просит ключ. Он лежит в настройках программы: «Внешний контроллер», "
                             f"поле secret.",
                             f"{client.name} asks for a key. It's in the program's settings: External controller, "
                             f"the secret field."), "secret", secret=True)
        if secret is not None:
            import vault
            clients.save_preferences(secrets={client.key: vault.seal(secret)})
            self.snapshot.refresh()

    def update_profile(self, row, selected, *, priority=False):
        approved, first = automatic.preferences()
        approved = set(approved)
        if priority:
            first = row.approval if selected else None
        elif selected:
            approved = {item for item in approved if item[0] != row.id}
            approved.add(row.approval)
        else:
            approved.discard(row.approval)
            if first == row.approval:
                first = None
        try:
            save(approved, first)
        except OSError:
            alert(self, product.NAME, tr("Не удалось сохранить выбор.", "Could not save your selection."))
        self.data["approved"], self.data["priority"] = approved, first
        self.choice_at = time.monotonic()
        if not getattr(self, "held_order", None):
            self.held_order = {item: index for index, item in enumerate(self.shown_ids)}
        self.mark_servers()  # the background task reads the choice from disk; no heavy refresh needed

    def mark_servers(self):
        """Show the new choice on the rows already on screen: no rebuild, so a tick is instant."""
        approved = self.data.get("approved", set())
        priority = self.data.get("priority")
        catalog_rows = self.data.get("servers", [])
        for row, check, star in self.server_widgets.values():
            checked, first = row.approval in approved, row.approval == priority
            for widget, value in ((check, checked), (star, first)):
                if widget.isChecked() != value:
                    widget.blockSignals(True)
                    widget.setChecked(value)
                    widget.blockSignals(False)
            star.setEnabled(checked)
            self.paint_star(star, first)
        self.count.setText(tr(f"Отмечено {sum(row.approval in approved for row in catalog_rows)} из {len(catalog_rows)}",
                              f"Ticked {sum(row.approval in approved for row in catalog_rows)} of {len(catalog_rows)}"))
        self.shown = self.server_signature(self.render_categories(catalog_rows))

    @staticmethod
    def paint_star(star, first):
        if getattr(star, "first", None) == first:
            return
        star.first = first
        star.setIcon(icon("star", C.get("yellow", WARM), filled=True) if first else icon("star"))
        tip = tr("Убрать приоритет", "Remove priority") if first else tr("Сделать сервером по умолчанию",
                                                                         "Make default")
        star.setToolTip(tip)
        star.setAccessibleName(tip)

    def server_signature(self, category):
        catalog_rows = self.data.get("servers", [])
        client = self.data.get("client")
        return (tuple(catalog_rows), frozenset(self.data.get("approved", set())), self.data.get("priority"),
                self.search.text().strip().casefold(), category, client and client.key, display_running(self.data),
                self.sort_box.currentData(), self.server_limit,
                tuple(sorted(self.data.get("delays", {}).items())) if self.sort_box.currentData() == "delay" else ())

    def render_servers(self):
        catalog_rows = self.data.get("servers", [])
        approved = self.data.get("approved", set())
        priority = self.data.get("priority")
        query = self.search.text().strip().casefold()
        client = self.data.get("client")
        category = self.render_categories(catalog_rows)
        signature = self.server_signature(category)
        if signature == self.shown:
            return
        if (self.shown and signature[0] == self.shown[0] and signature[3:] == self.shown[3:] and
                (self.held_order or self.sort_box.currentData() != "ticked")):
            self.mark_servers()  # only ticks or the star changed: the rows stay, so does the scroll position
            return
        self.shown = signature
        bar = self.server_scroll.verticalScrollBar()
        position = bar.value()
        while self.rows.count():
            item = self.rows.takeAt(0)
            if item.widget():
                item.widget().hide()
                item.widget().deleteLater()
        self.controls.clear()
        self.server_widgets = {}
        self.shown_ids = []
        self.tags = []
        self.count.setText(tr(f"Отмечено {sum(row.approval in approved for row in catalog_rows)} из {len(catalog_rows)}",
                              f"Ticked {sum(row.approval in approved for row in catalog_rows)} of {len(catalog_rows)}"))
        shown = [row for row in self.ordered(catalog_rows, approved, priority)
                 if (not category or row.group == category) and
                 (not query or query in f"{row.name} {row.address} {row.port} {row.group}".casefold())]
        self.shown_ids = [row.id for row in shown]
        self.render_job = getattr(self, "render_job", 0) + 1
        self.more_button = None
        self.server_all = shown
        self.flag_column = any(split_flag(row.name)[0] for row in shown)
        if not shown:
            self.server_empty(client, query)
            return
        self.server_batch(self.render_job, shown[:self.server_limit], 0, position)

    def show_more(self):
        """Add the next page under the rows already there."""
        button, self.more_button = self.more_button, None
        if button is not None:
            self.rows.removeWidget(button)
            button.deleteLater()
        start = len(self.server_widgets)
        self.server_limit = start + PAGE
        self.shown = self.server_signature(self.render_categories(self.data.get("servers", [])))
        self.server_batch(self.render_job, self.server_all[:self.server_limit], start, 0)

    def server_batch(self, job, shown, start, position):
        """Add the next rows; the first screenful at once, the rest a few at a time between other events."""
        if job != self.render_job:
            return
        try:
            self.rows.count()
        except RuntimeError:  # the window was rebuilt meanwhile
            return
        approved = self.data.get("approved", set())
        priority = self.data.get("priority")
        # the first batch reaches the saved scroll position, so the list does not jump
        first = 25 + position // max(1, px(46))
        end = min(len(shown), start + (first if start == 0 else 25))
        if start:
            self.rows.takeAt(self.rows.count() - 1)  # the stretch at the bottom
        for row in shown[start:end]:
            frame = QFrame(objectName="row")
            line = QHBoxLayout(frame)
            frame.setMinimumHeight(px(46))
            line.setContentsMargins(px(8), px(4), px(6), px(4))
            line.setSpacing(px(12))
            checked = row.approval in approved
            check = QCheckBox()
            check.setAccessibleName(tr(f"Использовать сервер {row.name}", f"Use server {row.name}"))
            check.setToolTip(tr("Использовать сервер", "Use server"))
            check.setChecked(checked)
            check.toggled.connect(lambda state, item=row: self.update_profile(item, state))
            line.addWidget(check)
            code, name = split_flag(row.name)
            if self.flag_column:
                flag = QLabel(code, objectName="flag")
                flag.setFixedWidth(px(22))
                line.addWidget(flag)
            line.addWidget(ServerName(name), 1)
            endpoint = label(row.transport, "tag")
            column = QWidget()
            column.setFixedWidth(px(96))
            self.tags.append(column)
            holder = QHBoxLayout(column)
            holder.setContentsMargins(0, 0, 0, 0)
            if row.risk:
                weak = QLabel("!", objectName="risk")
                weak.setToolTip(row.risk)
                weak.setAccessibleName(row.risk)
                holder.addWidget(weak, 0, Qt.AlignmentFlag.AlignVCenter)
            if view_mode.ADVANCED[0]:   # the protocol is a technical detail: only in the advanced view
                holder.addWidget(endpoint, 0, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
            holder.addStretch()
            line.addWidget(column)
            meta = OnlineIndicator()
            meta.setFixedWidth(px(58))
            meta.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.controls[row.id] = meta
            line.addWidget(meta)
            first = row.approval == priority
            star = icon_button("star", tr("Убрать приоритет", "Remove priority") if first else
                               tr("Сделать сервером по умолчанию", "Make default"), style="priority")
            star.setIconSize(QSize(px(20), px(20)))
            star.setFixedSize(px(32), px(32))
            if first:
                star.setIcon(icon("star", C.get("yellow", WARM), filled=True))
            star.setCheckable(True)
            star.setChecked(first)
            star.setEnabled(checked)
            star.toggled.connect(lambda state, item=row: self.update_profile(item, state, priority=True))
            star.first = first
            line.addWidget(star)
            self.server_widgets[row.id] = (row, check, star)
            self.rows.addWidget(frame)
        rest = len(self.server_all) - len(self.server_widgets)
        if end == len(shown) and rest > 0:
            self.more_button = QPushButton(tr(f"Показать ещё {min(rest, PAGE)} из {rest}",
                                              f"Show {min(rest, PAGE)} more of {rest}"), objectName="more")
            self.more_button.setCursor(Qt.CursorShape.PointingHandCursor)
            self.more_button.clicked.connect(self.show_more)
            self.rows.addWidget(self.more_button)
        self.rows.addStretch()
        self.adapt()
        self.show_server_meta(self.data)
        if start == 0 and position:
            QTimer.singleShot(0, lambda: self.server_scroll.verticalScrollBar().setValue(position))
        if end < len(shown):
            QTimer.singleShot(0, lambda: self.server_batch(job, shown, end, position))

    def server_empty(self, client, query):
        if client is None:
            text = tr("Установите v2rayN, Hiddify или другую программу с Clash API. Яйцегейт найдёт её сам.",
                      "Install v2rayN, Hiddify or another app with Clash API. Yaytsegate finds it itself.")
        elif isinstance(client, clients.Clash) and not display_running(self.data):
            text = tr(f"Запустите {client.name}, и здесь появятся его серверы.",
                      f"Start {client.name} and its servers will appear here.")
        elif query:
            text = tr("Ничего не найдено.", "Nothing found.")
        else:
            text = tr("Серверов пока нет.", "No servers yet.")
        empty = wrapped(text, "desc")
        empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        empty.setContentsMargins(20, 40, 20, 40)
        self.rows.addWidget(empty)
        self.rows.addStretch()
        self.adapt()

    def render_categories(self, catalog_rows):
        """Subscriptions of the client as tabs; returns the selected group or "" for all."""
        groups = list(dict.fromkeys(row.group for row in catalog_rows if row.group))
        client = self.data.get("client")
        key = client.key if client else ""
        choice = (appearance().get("categories") or {}).get(key, "")
        if choice not in groups:
            choice = ""
        state = (tuple(groups), choice)
        if getattr(self, "category_state", None) != state or not self.categories.count():
            self.category_state = state
            while self.categories.count():
                item = self.categories.takeAt(0)
                if item.widget():
                    item.widget().deleteLater()
            if len(groups) > 1:
                counts = {}
                for row in catalog_rows:
                    counts[row.group] = counts.get(row.group, 0) + 1
                for value, text in [("", tr("Все", "All"))] + [(group, group) for group in groups]:
                    amount = len(catalog_rows) if not value else counts.get(value, 0)
                    tab = QPushButton(f"{text}  {amount}", objectName="tab")
                    tab.setCheckable(True)
                    tab.setChecked(value == choice)
                    tab.setCursor(Qt.CursorShape.PointingHandCursor)
                    tab.clicked.connect(lambda _checked=False, value=value: self.choose_category(value))
                    self.categories.addWidget(tab)
                self.categories.addStretch()
            self.category_bar.setVisible(len(groups) > 1)
        return choice

    def choose_category(self, value):
        client = self.data.get("client")
        chosen = dict(appearance().get("categories") or {})
        chosen[client.key if client else ""] = value
        try:
            save_appearance(categories=chosen)
        except OSError:
            pass
        self.category_state = None
        self.reset_list()
        self.render_servers()

    # ------------------------------------------------------------ rules

    def rule_summary(self, rule, names):
        """One plain line under a rule's name: where it goes and where it opens."""
        parts = []
        if getattr(rule, "route", "vpn") == "direct":
            parts.append(tr("Без VPN", "Without VPN"))
        elif rule.profile:
            parts.append(names.get(rule.profile) or tr("Сервер недоступен", "Server unavailable"))
        elif getattr(rule, "keep_server", False):
            parts.append(tr("Всегда один сервер", "Always one server"))
        else:
            parts.append(tr("Любой сервер", "Any server"))
        if getattr(rule, "private_only", False):
            parts.append(tr("только в приватном браузере", "private browser only"))
        elif rule.browser:
            parts.append(tr(f"в {browser_title(rule.browser)}", f"in {browser_title(rule.browser)}"))
        if rule.kind == "app" and rule.parent:
            parts.append(tr("приложение", "app"))
        if getattr(rule, "zone", False):
            parts.append(tr("пояс VPN", "VPN time zone"))
        return " · ".join(parts)

    def migrate_clean_before(self):
        """The old global "clean before opening" switch becomes a setting of every site."""
        try:
            if not global_mode.clean_before_web():
                return
            old_rules = self.rules
            self.rules = [replace(rule, clean_before=True) if rule.kind == "site" else rule for rule in self.rules]
            routing_rules.save(self.rules, expected=old_rules)
            options = automatic.read_json(global_mode.OPTIONS)
            automatic.write_json(global_mode.OPTIONS, {**options, "clear_before_web": False})
        except (OSError, ValueError, AttributeError):
            pass

    def rule_pixmap(self, rule, size):
        if rule.kind == "app":
            if Path(rule.target).exists():
                return tile(site_icons.package_logo(rule.target) or QFileIconProvider().icon(QFileInfo(rule.target)),
                            size)
            return icon("app").pixmap(size, size)
        path = site_icons.cached(rule.target)
        if path:
            return tile(path, size)
        host = site_icons.host_of(rule.target)
        self.ask_logo(rule, host)
        return icon("globe").pixmap(size, size)

    def show_router(self):
        if not self.settings_ready:
            return
        active = link_router.handles_links()
        state = (active, link_router.settings().get("fallback") if active else None)
        if state == getattr(self, "router_state", None):
            return
        self.router_state = state
        self.router_note.setVisible(active)
        self.router_button.setVisible(True)
        self.router_button.setText(tr("Изменить", "Change") if active else tr("Включить", "Turn on"))
        if active:
            self.router_note.setText(tr(f"Работает. Ссылки на сайты, для которых браузер не выбран, открывает "
                                        f"{browser_title(link_router.fallback() or '')}.",
                                        f"Works. Links to sites without a chosen browser open in "
                                        f"{browser_title(link_router.fallback() or '')}."))

    def offer_link_router(self, rule=None):
        found = known_browsers()
        if not found:
            alert(self, product.NAME, tr("Браузеры не найдены.", "No browsers were found."))
            return False
        holder = QFrame(objectName="group")
        column = QHBoxLayout(holder)
        column.setContentsMargins(px(14), px(4), px(6), px(4))
        column.addWidget(label(tr("Остальные ссылки", "Other links"), "prop"))
        column.addStretch()
        picker = Select("field")
        picker.setToolTip(tr("В этом браузере откроются сайты, которых нет в списке.",
                             "Sites that aren't on the list open in this browser."))
        for name, exe in found:
            picker.addItem(QIcon(tile(QFileIconProvider().icon(QFileInfo(exe)), 18)), name, exe)
        current = link_router.fallback() or link_router.system_default()
        if current and picker.findData(current) >= 0:
            picker.setCurrentIndex(picker.findData(current))
        column.addWidget(picker)
        if link_router.handles_links():
            choice = show_dialog(self, tr("Браузеры", "Browsers"), tr("Браузер для остальных сайтов",
                                 "Browser for other sites"), "", extra=holder,
                                 actions=(("off", tr("Выключить", "Turn off")), ("yes", tr("Сохранить", "Save"))),
                                 default="yes")
            if choice == "off":
                link_router.unregister()
                try:
                    os.startfile("ms-settings:defaultapps")
                except OSError:
                    pass
                alert(self, tr("Браузеры", "Browsers"), tr(
                    "Открылись настройки Windows. Выберите в них браузер по умолчанию.",
                    "Windows settings are open. Choose the default browser there."))
            elif choice == "yes":
                link_router.set_fallback(picker.currentData())
            self.show_router()
            return True
        site = routing_rules.site_domain(rule.target) if rule is not None else ""
        chosen = next((name for name, exe in found if rule is not None and exe == rule.browser), "")
        example = (tr(f"Ссылка на {site} из Telegram или Discord сразу откроется в {chosen}.",
                      f"A link to {site} from Telegram or Discord opens straight in {chosen}.")
                   if site and chosen else
                   tr("Ссылки из Telegram, Discord и других программ откроются в браузере, выбранном для сайта.",
                      "Links from Telegram, Discord and other apps open in the browser picked for the site."))
        if not confirm(self, tr("Браузеры", "Browsers"), tr("Ссылки из других программ", "Links from other apps"),
                       example + " " + tr(f"{product.NAME} должен стать браузером по умолчанию. В настройках Windows "
                                          f"нажмите «Установить по умолчанию».",
                                          f"{product.NAME} has to become the default browser. In Windows settings "
                                          f"press “Set default”."),
                       action=tr("Включить", "Turn on"), extra=holder):
            return False
        try:
            link_router.set_fallback(picker.currentData())
            link_router.register()
            link_router.open_default_apps()
        except OSError as error:
            alert(self, tr("Браузеры", "Browsers"), str(error))
        QTimer.singleShot(4000, self.show_router)
        return True

    def redraw_rules(self):
        QTimer.singleShot(0, self.refresh_rules)

    def remove_rule(self, rule, parent=None):
        if not confirm(parent or self, tr("Правила", "Rules"), tr(f"Удалить «{rule.name}»?", f"Delete “{rule.name}”?"),
                       tr("Сайт снова будет открываться как обычно.", "It will open as usual again.") +
                       (tr(" Его отдельный профиль браузера тоже удалится.", " Its own browser profile is deleted too.")
                        if rule.isolated else "")
                       if rule.kind == "site" else tr("Приложение снова будет работать как обычно.",
                                                      "The app will work as usual again."),
                       action=tr("Удалить", "Delete"), danger=True):
            return False
        if not self.persist_rules([item for item in self.rules if item.id != rule.id]):
            return False
        if rule.kind == "site":
            domain = routing_rules.site_domain(rule.target)
            if not any(item.kind == "site" and routing_rules.site_domain(item.target) == domain for item in self.rules):
                self.change_site(domain, remove=True)
                forget_site(rule, self.rules)
        import site_profiles
        site_profiles.remove(rule.id)
        global_mode.forget_rules({item.id for item in self.rules})
        return True

    def configure_rule(self, kind, existing=None):
        """Any failure while the card opens is shown and logged: a slot that raises would otherwise do nothing."""
        try:
            self.rule_card(kind, existing)
        except Exception as error:
            diagnostics.log_error("rule card", error)
            alert(self, tr("Сайт", "Site") if kind == "site" else tr("Приложение", "App"),
                  tr("Карточка не открылась: ", "The card did not open: ") + f"{type(error).__name__}: {error}")

    def rule_card(self, kind, existing=None):
        entry = Dialog(self)
        entry.setWindowTitle(tr("Сайт", "Site") if kind == "site" else tr("Приложение", "App"))
        entry.setMinimumWidth(px(540))
        entry.resize(px(560), 0)
        form = entry.content()
        form.setContentsMargins(24, 2, 24, 20)
        form.setSpacing(8)
        form.addWidget(label(tr("Новый сайт", "New site") if kind == "site" and not existing else
                             tr("Новое приложение", "New app") if not existing else existing.name, "big"))
        form.addSpacing(4)
        target = QLineEdit(existing.target if existing else "",
                           placeholderText="youtube.com" if kind == "site" else
                           tr("Найдите программу или вставьте путь к .exe", "Find a program or paste an .exe path"))
        target.setClearButtonEnabled(True)
        path_line = QHBoxLayout()
        path_line.setSpacing(8)
        logo = QLabel()
        logo.setFixedSize(px(30), px(30))
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        path_line.addWidget(logo)
        path_line.addWidget(target, 1)
        form.addLayout(path_line)
        name = QLineEdit(existing.name if existing else "", placeholderText=tr("Название (необязательно)",
                                                                               "Name (optional)"))
        state = {"open": True, "asked": "", "named": bool(existing)}
        app_boxes = []
        known_apps = {os.path.normcase(rule.target) for rule in self.rules if rule.kind == "app"}

        def show_logo(source):
            if source:
                logo.setPixmap(tile(source, px(26)))
            else:
                logo.setPixmap(icon("globe" if kind == "site" else "app").pixmap(px(20), px(20)))

        def program_icon(exe):
            return QIcon(tile(site_icons.package_logo(exe) or QFileIconProvider().icon(QFileInfo(exe)), 20))

        show_logo(None)
        linked = QWidget()
        linked_box = QVBoxLayout(linked)
        linked_box.setContentsMargins(36, 2, 0, 2)
        linked_box.setSpacing(5)
        linked_title = wrapped(tr("У сайта есть программы на компьютере. Отмеченные откроются так же, как сайт:",
                                  "The site has programs on this computer. Ticked ones open the same way as the site:"), "desc")
        linked_box.addWidget(linked_title)
        linked.hide()

        if kind == "site":
            form.addWidget(linked)

            def show_apps(text, apps):
                if not state["open"] or text != target.text().strip():
                    return
                for box in app_boxes:
                    box.deleteLater()
                app_boxes.clear()
                for app_name, exe in [(n, e) for n, e in apps if os.path.normcase(e) not in known_apps]:
                    box = QCheckBox(app_name)
                    box.setChecked(True)
                    box.setToolTip(exe)
                    box.exe = exe
                    box.setIcon(program_icon(exe))
                    linked_box.addWidget(box)
                    app_boxes.append(box)
                linked.setVisible(bool(app_boxes))
                entry.resize(entry.width(), entry.sizeHint().height())

            def look_up():
                text = target.text().strip()
                if not text or text == state["asked"]:
                    return
                state["asked"] = text
                try:
                    url = routing_rules.website(text)
                except ValueError:
                    return
                if site_icons.cached(url):
                    show_logo(site_icons.cached(url))
                else:
                    run_task(self, lambda: site_icons.quick_icon(url),
                             lambda path, _error: show_logo(path) if path and state["open"] and
                             text == target.text().strip() else None)

                def details():
                    page = site_icons.page(url)
                    return site_icons.fetch(url, page), site_icons.linked_apps(url, page), page

                def finished(result, _error):
                    if not result or not state["open"] or text != target.text().strip():
                        return
                    path, apps, page = result
                    if path:
                        show_logo(path)
                    if page and page.get("title") and len(page["title"]) <= 40:
                        state["title"] = page["title"]
                        name.setPlaceholderText(page["title"])
                    show_apps(text, apps)
                run_task(self, details, finished)

            pause = QTimer(entry, singleShot=True, interval=250)
            pause.timeout.connect(look_up)
            target.textChanged.connect(lambda _text: pause.start())
            if existing:
                show_logo(site_icons.cached(existing.target))
                state["asked"] = existing.target
        else:
            programs = QListWidget(objectName="pickList")
            programs.setIconSize(QSize(20, 20))
            programs.setFixedHeight(214)
            form.addWidget(programs)
            loading = QListWidgetItem(tr("Ищу программы на компьютере…", "Looking for programs…"))
            loading.setFlags(Qt.ItemFlag.NoItemFlags)
            programs.addItem(loading)
            browse = QPushButton(tr("Выбрать файл .exe…", "Choose an .exe file…"), objectName="quiet")

            def pick_file():
                path, _ = QFileDialog.getOpenFileName(entry, tr("Программа", "Program"), str(Path.home()),
                                                     tr("Приложения (*.exe)", "Applications (*.exe)"))
                if path:
                    target.setText(path)
            browse.clicked.connect(pick_file)

            def is_path(text):
                return "\\" in text or "/" in text or text.casefold().endswith(".exe")

            def filter_programs(text):
                key = site_icons.skeleton(text) if text and not is_path(text) else ""
                for index in range(programs.count()):
                    item = programs.item(index)
                    data = item.data(Qt.ItemDataRole.UserRole)
                    if data:
                        item.setHidden(bool(key) and key not in site_icons.skeleton(item.text()) and
                                       key not in site_icons.skeleton(Path(data).stem))
                if is_path(text) and Path(text).exists():
                    show_logo(program_icon(text))
                elif not text:
                    show_logo(None)

            def fill_programs(found, _error):
                if not state["open"]:
                    return
                programs.clear()
                for program, exe in found or []:
                    item = QListWidgetItem(program_icon(exe), program)
                    item.setToolTip(exe)
                    item.setData(Qt.ItemDataRole.UserRole, exe)
                    programs.addItem(item)
                if not programs.count():
                    empty = QListWidgetItem(tr("Программ не нашлось. Выберите файл .exe.",
                                               "No programs found. Choose an .exe file."))
                    empty.setFlags(Qt.ItemFlag.NoItemFlags)
                    programs.addItem(empty)
                filter_programs(target.text().strip())

            def choose_program(item):
                exe = item.data(Qt.ItemDataRole.UserRole)
                if not exe:
                    return
                target.blockSignals(True)
                target.setText(exe)
                target.blockSignals(False)
                show_logo(program_icon(exe))
                if not state["named"]:
                    name.setText(item.text())

            programs.itemClicked.connect(choose_program)
            target.textChanged.connect(lambda text: filter_programs(text.strip()))
            run_task(self, site_icons.installed_programs, fill_programs)
            if existing and Path(existing.target).exists():
                show_logo(program_icon(existing.target))
            form.addWidget(browse, 0, Qt.AlignmentFlag.AlignLeft)

        name.textEdited.connect(lambda _text: state.update(named=True))
        form.addSpacing(4)
        form.addWidget(name)

        groups, current = [], [None]

        def new_group(title=""):
            """A rounded plate of settings (like iOS Settings); a title goes above it."""
            frame = QFrame(objectName="group")
            frame.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
            layout = QGridLayout(frame)
            layout.setContentsMargins(px(16), px(16), px(16), px(16))
            layout.setHorizontalSpacing(px(14))
            layout.setVerticalSpacing(px(10))
            layout.setColumnStretch(1, 1)
            groups.append((title, frame))
            current[0] = layout
            return layout

        new_group()

        def prop(text, control, hint=""):
            grid = current[0]
            row = grid.rowCount()
            caption = label(text, "prop")
            if hint:
                caption.setToolTip(hint)
            grid.addWidget(caption, row, 0, Qt.AlignmentFlag.AlignVCenter)
            grid.addWidget(control, row, 1)

        profile = Picker(tr("Сервер", "Server"), tr("Найти сервер", "Find a server"))
        profile.add(tr("Любой отмеченный сервер", "Any ticked server"), None, icon("server"))
        profile.add(tr("Без VPN", "Without VPN"), DIRECT, icon("plug"),
                    tr("напрямую", "direct"))
        approved = self.data.get("approved", set())
        delays = self.data.get("delays", {})
        for row in sorted(self.data.get("servers", []), key=lambda row: (row.approval not in approved,
                                                                         row.name.casefold())):
            hint = f"{delays[row.id]} {tr('мс', 'ms')}" if delays.get(row.id) else ""
            profile.add(row.name, row.id, icon("server", C["green"] if row.approval in approved else None), hint)
        if existing and existing.profile and not profile.has(existing.profile):
            profile.add(tr("Сервер недоступен", "Server unavailable"), existing.profile)
        profile.set_data(DIRECT if existing and existing.route == "direct" else existing.profile if existing else None)
        prop(tr("Сервер", "Server"), profile,
             tr("«Через VPN»: без VPN не откроется. «Без VPN»: всегда напрямую. У каждого сайта может быть свой "
                "сервер, v2rayN при этом не переключается. Нужен kill switch для сайтов.",
                "“Through VPN”: won't open without it. “Without VPN”: always directly. Each site can have its own "
                "server and v2rayN isn't switched. Needs the kill switch for sites."))
        browser = Picker(tr("Браузер", "Browser"), tr("Найти браузер", "Find a browser"))
        site_policy = None
        if kind == "site":
            browser.add(tr("Как обычно", "As usual"), None, icon("globe"))
            for browser_name, exe in known_browsers():
                browser.add(browser_name, exe, program_icon(exe))
            if existing and existing.browser and not browser.has(existing.browser):
                browser.add(Path(existing.browser).stem, existing.browser)
            browser.set_data(existing.browser if existing else None)
            prop(tr("Открывать в", "Open in"), browser,
                 tr("Ссылки на этот сайт из любых программ откроются в этом браузере",
                    "Links to this site from any app open in this browser"))
            domain = routing_rules.site_domain(existing.target) if existing else ""
            site_policy = self.policy.site(domain) if domain else None

        def switch_line(text, checked):
            switch = Switch()
            switch.setChecked(bool(checked))
            line = QHBoxLayout()
            line.setContentsMargins(0, 0, 0, 0)
            title, _dot, more = text.partition(". ")
            caption = label(title, "setLabel")
            line.addWidget(caption, 1)
            line.addWidget(switch)
            holder = QWidget()
            holder.setLayout(line)
            if more:
                holder.setToolTip(text)
            current[0].addWidget(holder, current[0].rowCount(), 0, 1, 2)
            return switch

        new_group(tr("Анонимность", "Privacy"))
        keep = switch_line(tr("Всегда один сервер. Сайт увидит вход из одной страны и не заподозрит взлом",
                              "Always one server. The site sees sign-ins from one country and doesn't suspect a "
                              "break-in"), existing and existing.keep_server)
        isolated = None
        app_zone = None
        if kind == "app":
            app_zone = switch_line(tr("Пока программа открыта, Windows использует часовой пояс VPN",
                                      "Use the VPN time zone in Windows while this app is open"),
                                   existing and existing.zone)
        if kind == "site":
            isolated = switch_line(tr("Отдельный профиль браузера. Трекеры не свяжут этот сайт с остальными. Войти "
                                      "на него нужно будет отдельно. Firefox ещё скроет часовой пояс",
                                      "A separate browser profile. Trackers won't link this site to the others. You "
                                      "sign in to it separately. Firefox also hides the time zone"),
                                   existing and existing.isolated)
            private_only = switch_line(tr("Только в приватном браузере. В обычном сайт не откроется, и его не свяжут "
                                          "с вашими аккаунтами",
                                          "Only in the private browser. It won't open in the usual one, so it can't "
                                          "be linked to your accounts"), existing and existing.private_only)
        cookies = cache = fresh = period = None   # cleanup fields appear once the site is saved
        if existing:
            import leak_check
            server = existing.profile or global_mode.pinned().get(existing.id) or self.data.get("selected")
            known = self.data.get("exit") if server and server == self.data.get("selected") else None
            hours = leak_check.zone_mismatch(known.get("offset")) if known else 0
            if hours:
                warning = wrapped(tr(f"Часовой пояс Windows отличается от последней проверки сервера "
                                     f"({known.get('country')}) на {hours} ч.",
                                     f"The Windows time zone differs from the last server check "
                                     f"({known.get('country')}) by {hours} h."), "desc")
                warning.setStyleSheet(f"color: {C['orange']};")
                current[0].addWidget(warning, current[0].rowCount(), 0, 1, 2)
            cookies = self.action_box("cookies", "field")
            cookies.setCurrentIndex(cookies.findData(site_policy.cookies if site_policy else "keep"))
            cache = self.action_box("cache", "field")
            cache.setCurrentIndex(cache.findData(site_policy.cache if site_policy else "keep"))
            fresh = Switch()
            fresh.setChecked(bool(existing and existing.clean_before))
            period = Select("field")
            for days in routing_rules.CACHE_PERIODS:
                period.addItem(cache_period(days), days)
            period.setCurrentIndex(max(0, period.findData(existing.cache_days if existing else 0)))
            new_group(tr("Очистка", "Cleanup"))
            prop(tr("Cookies", "Cookies"), cookies, tr("Что делать с cookies этого сайта при очистке. Без них "
                                                       "придётся войти заново",
                                                      "What to do with this site's cookies when cleaning. Without "
                                                      "them you sign in again"))
            prop(tr("Кэш", "Cache"), cache, tr("Что делать с сохранёнными картинками и файлами сайта при очистке",
                                              "What to do with the site's saved pictures and files when cleaning"))
            prop(tr("Чистить кэш", "Clear cache"), period,
                 tr("Сам удаляет кэш этого сайта, когда браузер закрыт", "Clears this site's cache while the "
                    "browser is closed"))
            fresh_line = QHBoxLayout()
            fresh_line.setContentsMargins(0, 0, 0, 0)
            fresh_caption = label(tr("Чистые cookies перед открытием", "Fresh cookies before opening"), "setLabel")
            fresh_line.addWidget(fresh_caption, 1)
            fresh_line.addWidget(fresh)
            fresh_holder = QWidget()
            fresh_holder.setLayout(fresh_line)
            fresh_holder.setToolTip(tr("Сайт откроется как в первый раз и не узнает вас",
                                       "The site opens as if for the first time and doesn't recognise you"))
            current[0].addWidget(fresh_holder, current[0].rowCount(), 0, 1, 2)
        for title, frame in groups:
            if title:
                caption = label(title, "section")
                caption.setContentsMargins(px(6), px(12), 0, px(2))
                form.addWidget(caption)
            else:
                form.addSpacing(px(11))
            form.addWidget(frame)
        form.addSpacing(px(22))
        buttons = QHBoxLayout()
        buttons.setSpacing(px(6))
        if existing:
            delete = icon_button("trash", tr("Удалить", "Delete"), tr("Удалить", "Delete"), style="quiet")
            delete.clicked.connect(lambda: entry.accept() if self.remove_rule(existing, entry) else None)
            buttons.addWidget(delete)
            launch = icon_button("open", tr("Открыть", "Open"), tr("Открыть", "Open"), style="quiet")
            launch.clicked.connect(lambda: launch_rule(existing.id))
            buttons.addWidget(launch)
        buttons.addStretch()
        cancel = QPushButton(tr("Отмена", "Cancel"), objectName="quiet")
        cancel.clicked.connect(entry.reject)
        accept = QPushButton(tr("Сохранить", "Save"), objectName="primary")
        accept.setDefault(True)
        buttons.addWidget(cancel)
        buttons.addWidget(accept)
        form.addLayout(buttons)

        def store_rule():
            title = name.text().strip() or state.get("title", "")
            direct = profile.current() == DIRECT
            server = None if direct else profile.current()
            extra = {"keep_server": keep.isChecked() and not direct, "route": "direct" if direct else "vpn"}
            if kind == "app" and existing:
                extra["parent"] = existing.parent
            if kind == "app":
                extra["zone"] = app_zone.isChecked()
            if kind == "site":
                extra |= {"browser": browser.current(), "clean_before": bool(fresh and fresh.isChecked()),
                          "cache_days": period.currentData() if period else 0, "isolated": isolated.isChecked(),
                          "private_only": private_only.isChecked()}
            try:
                rule = routing_rules.make_rule(kind, title, target.text(), server,
                                               existing.id if existing else None, **extra)
            except (ValueError, OSError) as error:
                alert(entry, tr("Правило", "Rule"), str(error))
                return
            updated = [rule if item.id == rule.id else item for item in self.rules] if existing else [*self.rules, rule]
            for box in app_boxes:
                if box.isChecked():
                    try:
                        updated.append(routing_rules.make_rule("app", box.text(), box.exe, server,
                                                               parent=rule.id, route=rule.route))
                    except (ValueError, OSError) as error:
                        alert(entry, tr("Правило", "Rule"), str(error))
                        return
            if not self.persist_rules(updated):
                return
            if kind == "site" and cookies is not None:
                domain = routing_rules.site_domain(rule.target)
                old = routing_rules.site_domain(existing.target) if existing else domain
                sites = [item for item in self.policy.sites if item.domain not in (domain, old)]
                sites.append(privacy_cleanup.SiteRule(domain, cookies.currentData(), cache.currentData()))
                self.store_policy(privacy_cleanup.CleanupPolicy(self.policy.cookies, self.policy.cache,
                                                                tuple(sorted(sites, key=lambda item: item.domain))))
            entry.accept()
            if rule.kind == "site" and rule.private_only and not privacy_guard.settings()["private_browser"]:
                import browser_ui
                QTimer.singleShot(0, lambda: browser_ui.tiers_dialog(self))
            elif rule.kind == "site" and rule.browser and not link_router.active():
                QTimer.singleShot(0, lambda: self.offer_link_router(rule))

        def safe_store():
            try:
                store_rule()
            except Exception as error:
                diagnostics.log_error("rule save", error)
                alert(entry, tr("Правило", "Rule"), tr("Не сохранилось: ", "Not saved: ") + f"{type(error).__name__}: {error}")
        accept.clicked.connect(safe_store)

        def submit():
            if kind == "app" and not Path(target.text().strip()).exists():
                visible = [programs.item(i) for i in range(programs.count())
                           if not programs.item(i).isHidden() and programs.item(i).data(Qt.ItemDataRole.UserRole)]
                if visible:
                    choose_program(visible[0])
                return
            safe_store()
        target.returnPressed.connect(submit)
        target.setFocus()
        entry.exec()
        state["open"] = False
        self.redraw_rules()

    def edit_protected_apps(self):
        dialog = Dialog(self)
        dialog.setWindowTitle(tr("Защита загрузок", "Protect downloads"))
        dialog.resize(520, 330)
        layout = dialog.content()
        layout.setContentsMargins(26, 4, 26, 22)
        layout.setSpacing(12)
        guard = Switch(tr("Не переключать сервер, пока работают эти программы",
                          "Keep the server while these apps run"))
        guard.setChecked(global_mode.protecting_downloads())
        guard.clicked.connect(lambda checked: global_mode.set_protecting_downloads(checked))
        layout.addWidget(guard)
        layout.addWidget(wrapped(tr("Включено: загрузка не прервётся, но сайт, которому нужен другой сервер, пока не "
                                    "откроется. Выключено: сервер переключится сразу, загрузка может прерваться.",
                                    "On: a download isn't interrupted, but a site that needs another server won't "
                                    "open for now. Off: the server switches at once and a download may break.")))
        entries = QListWidget()
        layout.addWidget(entries, 1)
        try:
            entries.addItems(automatic.read_json(global_mode.PROTECTED) if global_mode.PROTECTED.exists() else [])
        except (OSError, ValueError, TypeError) as error:
            alert(self, dialog.windowTitle(), str(error))
            return
        row = QHBoxLayout()
        layout.addLayout(row)

        def store():
            try:
                automatic.write_json(global_mode.PROTECTED, [entries.item(i).text() for i in range(entries.count())])
            except OSError as error:
                alert(dialog, dialog.windowTitle(), str(error))

        def add():
            path, _ = QFileDialog.getOpenFileName(dialog, tr("Выбрать приложение", "Choose an app"),
                                                 str(Path.home()), tr("Приложения (*.exe)", "Applications (*.exe)"))
            if path:
                try:
                    path = routing_rules.executable(path)
                except (ValueError, OSError) as error:
                    alert(dialog, dialog.windowTitle(), str(error))
                    return
                if not entries.findItems(path, Qt.MatchFlag.MatchFixedString):
                    entries.addItem(path)
                    store()

        def remove():
            if entries.currentRow() >= 0:
                entries.takeItem(entries.currentRow())
                store()

        add_button = icon_button("plus", tr("Добавить", "Add"), tr("Добавить", "Add"), style="action")
        add_button.clicked.connect(add)
        remove_button = icon_button("trash", tr("Убрать", "Remove"))
        remove_button.clicked.connect(remove)
        done = QPushButton(tr("Готово", "Done"), objectName="primary")
        done.clicked.connect(dialog.accept)
        row.addWidget(add_button)
        row.addWidget(remove_button)
        row.addStretch()
        row.addWidget(done)
        dialog.exec()

    # ------------------------------------------------------------ cleanup

    def action_box(self, _title, style="select"):
        combo = Select(style)
        combo.addItem(tr("Удалять", "Delete"), "clear")
        combo.addItem(tr("Сохранять", "Keep"), "keep")
        return combo

    def refresh_cleanup(self):
        try:
            self.policy = privacy_cleanup.load_policy()
        except (OSError, ValueError, KeyError, TypeError) as error:
            self.policy = privacy_cleanup.CleanupPolicy()
            self.footer.setText(str(error))
        if not self.settings_ready:
            return
        self.default_cookies.setCurrentIndex(self.default_cookies.findData(self.policy.cookies))
        self.default_cache.setCurrentIndex(self.default_cache.findData(self.policy.cache))
        while self.site_rows.count():
            item = self.site_rows.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        # Sites from the rules keep these settings in their own card; only the other exceptions are listed here.
        ruled = {routing_rules.site_domain(rule.target) for rule in getattr(self, "rules", []) if rule.kind == "site"}
        for rule in self.policy.sites:
            if rule.domain in ruled:
                continue
            frame = QFrame(objectName="setRow")
            line = QHBoxLayout(frame)
            line.setContentsMargins(px(2), px(9), 0, px(9))
            line.setSpacing(px(10))
            logo = QLabel()
            logo.setFixedSize(px(24), px(24))
            logo.setPixmap(self.site_pixmap(rule.domain, px(24)))
            line.addWidget(logo)
            line.addWidget(label(rule.domain, "setLabel"), 1)
            for kind in ("cookies", "cache"):
                line.addWidget(label("Cookies" if kind == "cookies" else tr("Кэш", "Cache"), "desc"))
                combo = self.action_box(kind)
                combo.setCurrentIndex(combo.findData(getattr(rule, kind)))
                combo.activated.connect(lambda _i, domain=rule.domain, kind=kind, box=combo:
                                        self.change_site(domain, **{kind: box.currentData()}))
                line.addWidget(combo)
            trash = icon_button("trash", tr("Убрать сайт", "Remove site"))
            trash.clicked.connect(lambda _c=False, domain=rule.domain: self.change_site(domain, remove=True))
            line.addWidget(trash)
            self.site_rows.addWidget(frame)

    def site_pixmap(self, domain, size):
        path = site_icons.cached("https://" + domain)
        if path:
            return tile(path, size)
        return icon("globe").pixmap(size, size)

    def store_policy(self, policy):
        try:
            privacy_cleanup.save_policy(policy)
        except (OSError, ValueError) as error:
            alert(self, tr("Очистка", "Cleanup"), str(error))
        self.refresh_cleanup()

    def store_default(self, kind):
        combo = self.default_cookies if kind == "cookies" else self.default_cache
        values = {"cookies": self.policy.cookies, "cache": self.policy.cache, kind: combo.currentData()}
        self.store_policy(privacy_cleanup.CleanupPolicy(values["cookies"], values["cache"], self.policy.sites))

    def change_site(self, domain, remove=False, **changes):
        sites = []
        for rule in self.policy.sites:
            if rule.domain == domain:
                if remove:
                    continue
                rule = privacy_cleanup.SiteRule(domain, changes.get("cookies", rule.cookies),
                                                changes.get("cache", rule.cache))
            sites.append(rule)
        self.store_policy(privacy_cleanup.CleanupPolicy(self.policy.cookies, self.policy.cache, tuple(sites)))

    def add_site_rule(self):
        try:
            domain = privacy_cleanup.normalize_exception(self.domain.text())
        except ValueError as error:
            alert(self, tr("Очистка", "Cleanup"), str(error))
            return
        if any(rule.domain == domain for rule in self.policy.sites):
            self.domain.clear()
            return
        opposite = lambda value: "keep" if value == "clear" else "clear"
        rule = privacy_cleanup.SiteRule(domain, opposite(self.policy.cookies), opposite(self.policy.cache))
        self.store_policy(privacy_cleanup.CleanupPolicy(self.policy.cookies, self.policy.cache,
                                                        (*self.policy.sites, rule)))
        self.domain.clear()

    def choose_browsers(self, title, headline, details, *, single=False):
        try:
            found = browser_cache.browsers()
        except OSError as error:
            alert(self, title, str(error))
            return None
        if not found:
            alert(self, title, tr("Браузеры не найдены.", "No browsers were found."))
            return None
        holder = QWidget()
        column = QVBoxLayout(holder)
        column.setContentsMargins(0, 0, 0, 0)
        if single:
            picker = Select()
            for browser, executable in found:
                picker.addItem(browser.name, (browser, executable))
            column.addWidget(picker)
        else:
            boxes = []
            for browser, executable in found:
                box = QCheckBox(browser.name)
                box.setChecked(True)
                boxes.append((box, browser.name))
                column.addWidget(box)
        if not confirm(self, title, headline, details, action=tr("Очистить", "Clear"), danger=True, extra=holder):
            return None
        if single:
            return picker.currentData()
        chosen = {name for box, name in boxes if box.isChecked()}
        return chosen or None

    def begin_cleanup(self):
        if self.busy():
            return
        title = tr("Очистить cookies", "Clear cookies")
        chosen = self.choose_browsers(title, tr("В каких браузерах удалить cookies?", "Which browsers to clean?"),
                                      tr("Яйцегейт закроет эти браузеры и удалит cookies. Сайты с пометкой "
                                         "«Сохранять» не тронет.",
                                         "Yaytsegate closes these browsers and deletes cookies. Sites marked “Keep” "
                                         "aren't touched."))
        if chosen:
            self.start_cleanup(PrivacyWorker(self, self.policy, only=chosen))

    def begin_cache(self):
        if self.busy():
            return
        title = tr("Очистить кэш", "Clear cache")
        chosen = self.choose_browsers(title, tr("В каком браузере очистить кэш?", "Which browser's cache?"),
                                      tr("Дождитесь конца загрузок и закройте браузер. История, cookies и пароли "
                                         "останутся.", "Wait for downloads to finish and close the browser. History, "
                                                       "cookies and passwords stay."), single=True)
        if chosen:
            self.start_cleanup(PrivacyWorker(self, self.policy, browser=chosen))

    def start_cleanup(self, worker):
        for button in (self.clear_cookies_button, self.clear_cache_button):
            button.setEnabled(False)
        self.progress_panel.show()
        self.show_progress(0, 0, tr("Подготавливаю очистку…", "Preparing cleanup…"))
        self.privacy_worker = worker
        worker.cleanup_progress.connect(self.show_progress)
        worker.finished_cleanup.connect(self.cleanup_result)
        worker.finished_cache.connect(self.cache_result)
        worker.finished.connect(self.after_cleanup)
        worker.start()

    def show_progress(self, completed, total, text):
        self.progress_animation.stop()
        self.progress_bar.setRange(0, total)
        if total:
            self.progress_animation.setStartValue(max(self.progress_bar.value(), 0))
            self.progress_animation.setEndValue(completed)
            self.progress_animation.start()
        self.progress_label.setText(text)
        self.progress_count.setText(f"{round(completed * 100 / total)}%" if total else "")

    def after_cleanup(self):
        for button in (self.clear_cookies_button, self.clear_cache_button):
            button.setEnabled(True)
        QTimer.singleShot(2500, self.progress_panel.hide)

    def cache_result(self, result, error):
        title = tr("Кэш браузера", "Browser cache")
        if error:
            self.show_progress(0, 1, tr("Очистка не завершилась", "Cleanup failed"))
            alert(self, title, error)
            return
        completed, total, removed, skipped = result
        detail = tr(f"Профилей обработано {completed} из {total}.", f"Processed {completed} of {total} profiles.")
        if removed:
            detail += tr(f" Удалено записей кэша {removed}.", f" Removed {removed} cache entries.")
        if skipped:
            detail += tr(f" Пропущено {skipped}.", f" Skipped {skipped}.")
        if completed < total:
            detail += tr("Остальные профили очистить не получилось.",
                         "The other profiles couldn't be cleaned.")
        self.show_progress(completed, total, detail)
        alert(self, title, detail)

    def cleanup_result(self, results, error):
        if error:
            self.show_progress(0, 1, tr("Очистка не завершилась", "Cleanup failed"))
        detail = []
        for row in results:
            heading = row.name
            if row.cookies:
                heading += tr(f" · удалено cookies {row.cookies}", f" · {row.cookies} cookies cleared")
            detail.append(heading + ("\n" + row.note if row.note else tr("\nГотово.", "\nDone.")))
        message = error or (tr("Очистилось не всё.", "Not everything was cleaned.")
                            if any(not row.complete for row in results) else tr("Очистка завершена.", "Cleanup complete."))
        actions = (("close", tr("Закрыть", "Close")),)
        if any(not row.complete for row in results):
            actions = (("site", tr("Как очистить вручную", "Clear manually")), *actions)
        if show_dialog(self, tr("Данные браузеров", "Browser data"), message, "\n\n".join(detail), actions=actions) == "site":
            webbrowser.open(privacy_cleanup.SITE_HELP)

    # ------------------------------------------------------------ protection

    def release_app_blocks(self):
        """The kill switch for sites is off: the firewall lets the apps of the list out again (no prompt)."""
        import firewall

        def work():
            if firewall.helper_state() == "ok" and firewall.current():
                firewall.sync(allow_prompt=False)
        run_task(self, work, lambda _r, _e: None)

    def store_strict(self, **changes):
        try:
            data = strict_gate.update(**changes)
        except OSError as error:
            alert(self, tr("Kill switch для сайтов", "The kill switch for sites"), str(error))
            self.snapshot.refresh()
            return
        self.snapshot.refresh()
        if {"enabled", "kill_all"} & set(changes) and data.get("kill_firewall"):
            import firewall
            if firewall.kill_requested() or firewall.kill_active():
                self.sync_firewall(prompt=True)   # put the system-wide block on or lift it with the switch

    def toggle_strict(self, checked):
        title = tr("Kill switch для сайтов", "The kill switch for sites")
        if checked:
            if not integration.state():
                self.strict_toggle.setChecked(False)
                self.first_run()
                return
            if not confirm(self, title, tr("Включить kill switch для сайтов?", "Turn on the kill switch for sites?"),
                           tr("Сайты и приложения из списка будут открываться только через VPN. Для этого Яйцегейт "
                              "поменяет прокси Windows. В программе VPN ничего менять не нужно.",
                              "Sites and apps on the list will open only through the VPN. For that Yaytsegate "
                              "changes the Windows proxy. You don't need to change anything in the VPN app."),
                           action=tr("Включить", "Turn on")):
                self.strict_toggle.setChecked(False)
                return
            self.store_strict(enabled=True)
            self.sync_firewall(prompt=True)
        else:
            if not confirm(self, title, tr("Выключить kill switch для сайтов?", "Turn off the kill switch for sites?"),
                           tr("Без VPN сайты из списка снова откроются напрямую.",
                              "Without the VPN, sites on the list will open directly again."),
                           action=tr("Выключить", "Turn off"), danger=True, hold=5):
                self.strict_toggle.setChecked(True)
                return
            self.store_strict(enabled=False)

    def sync_firewall(self, *, prompt):
        import firewall

        def work():
            if not firewall.wanted() and not firewall.helper_installed() and not firewall.kill_requested():
                return None
            return firewall.sync(allow_prompt=prompt)

        def finished(count, error):
            if error and prompt:
                alert(self, tr("Брандмауэр", "Firewall"), str(error))
            elif error:
                self.footer.setText(tr("Брандмауэр: ", "Firewall: ") + str(error))
            self.snapshot.firewall_checked = 0
            self.snapshot.refresh()
        run_task(self, work, finished)

    def change_setup(self):
        if not integration.state():
            self.first_run()
            return
        if not confirm(self, product.NAME, tr("Отключить Яйцегейт?", "Turn Yaytsegate off?"),
                       tr("Kill switch выключится. С Windows Яйцегейт больше не запустится. "
                          "Список сайтов и настройки останутся.",
                          "The kill switch turns off. Yaytsegate no longer starts with "
                          "Windows. The list of sites and settings stay."),
                       action=tr("Отключить", "Turn off"), danger=True, hold=5):
            return
        try:
            strict_gate.update(enabled=False)
            import firewall
            firewall.lift_kill()   # never leave the computer offline after turning Yaytsegate off
            DISABLED.touch()
            time.sleep(1.2)  # let the worker hand the system proxy back
            integration.rollback()
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            alert(self, product.NAME, str(error))
        self.snapshot.refresh()

    def first_run(self, strict_default=True):
        """Setting up is «Настроить» on Home now: five real steps the egg shows; the kill switch for sites is turned on
        afterwards by its own switch, because steel shows only after its check."""
        self.select_page(HOME_PAGE)
        self.open_setup()

    # ------------------------------------------------------------ overview actions

    def apply_fix(self, key):
        if key in ("vpn_autostart", "kill_all", "guard", "windows", "links", "trackers"):
            self.ensure_settings()
        diagnostics.log("fix", key)
        client = self.data.get("client")
        import v2rayn_setup
        exe = getattr(getattr(client, "info", None), "exe", None)
        configured = exe is not None and v2rayn_setup.configured(exe)
        if key in ("launch_vpn", "restart_vpn") and configured:
            # v2rayN with TUN needs administrator rights: started by its task, no UAC
            run_task(self, v2rayn_setup.restart, lambda _r, error: alert(self, product.NAME, str(error)) if error
                     else QTimer.singleShot(8000, self.run_setup))
        elif key == "open_vpn" and exe is not None:
            # a second start of v2rayN brings up the window of the running one; when none runs, start it properly
            work = (lambda: v2rayn_setup.open_window(exe)) if not configured or client.running else v2rayn_setup.restart
            run_task(self, work, lambda _r, error: alert(self, product.NAME, str(error)) if error else None)
        elif key == "launch_vpn" and client is not None:
            run_task(self, client.launch, lambda _r, error: alert(self, product.NAME, str(error)) if error else
                     self.snapshot.refresh())
        elif key == "find_vpn":
            self.find_vpn_folder()
        elif key == "vpn_autostart":
            self.client_start.setChecked(True)
            self.change_client_start(True)
        elif key == "setup":
            self.first_run()
        elif key == "strict":
            if not integration.state():
                self.first_run()
            else:
                self.set_steel(True)
        elif key == "firewall":
            self.sync_firewall(prompt=True)
        elif key == "kill_all":
            self.select_page(PROTECTION_PAGE)
        elif key == "guard":
            self.guard_toggle.setChecked(True)
            self.toggle_guard(True)
        elif key == "browsers":
            import browser_ui
            browser_ui.tiers_dialog(self)
        elif key == "trackers":
            self.tracker_toggle.setChecked(True)
            self.store_privacy(block_trackers=True)
            self.refresh_lists()
            if not strict_gate.enabled():
                self.apply_fix("strict")
        elif key == "links":
            self.links_toggle.setChecked(True)
            self.store_privacy(clean_links=True)
            self.refresh_lists()
        elif key == "windows":
            self.windows_toggle.setChecked(True)
            self.toggle_windows_privacy(True)
        elif key == "dns":
            self.choose_dns()
        self.snapshot.refresh()

    def choose_dns(self):
        import v2rayn_dns
        client = self.data.get("client")
        exe = getattr(getattr(client, "info", None), "exe", None)
        if not exe:
            alert(self, "DNS", tr("Не нашёл v2rayN.", "v2rayN was not found."))
            return
        picker = Select()
        for value, name in v2rayn_dns.CHOICES:
            picker.addItem(name, value)
        choice = show_dialog(self, "DNS", tr("Какой DNS поставить в v2rayN?", "Which DNS should v2rayN use?"), tr(
            "DNS подсказывает адреса сайтов, которые открываются без VPN, и видит их список.\n\nСейчас VPN не "
            "прервётся: DNS поменяется, когда перезагрузите компьютер. Прежние настройки останутся в папке "
            ".yg-backup.",
            "DNS gives the addresses of sites that open without the VPN and sees the list of them.\n\nThe VPN won't "
            "be interrupted now: the DNS changes when you restart the computer. The old settings stay in the "
            ".yg-backup folder."),
            extra=picker, actions=(("cancel", tr("Отмена", "Cancel")), ("set", tr("Поставить", "Set"))),
            default="set")
        if choice != "set":
            return
        server = picker.currentData()

        def done(result, error):
            if error:
                alert(self, "DNS", str(error))
            elif result == "waiting":
                self.footer.setText(tr(f"DNS {server} заработает после перезагрузки компьютера.",
                                       f"DNS {server} starts working after you restart the computer."))
            else:
                self.footer.setText(tr(f"DNS v2rayN: {server}.", f"v2rayN DNS: {server}."))
            self.findings_at = -999
            clients.invalidate()
            self.snapshot.refresh()
        run_task(self, lambda: v2rayn_dns.set_direct(exe, server), done)

    def find_vpn_folder(self):
        def choose(found, error):
            import v2rayn_setup
            found = found or []
            if error:
                alert(self, "v2rayN", str(error))
                return
            selected = None
            if found:
                extra = QWidget()
                layout = QVBoxLayout(extra)
                layout.setContentsMargins(0, 0, 0, 0)
                picker = Select()
                details = QLabel()
                details.setWordWrap(True)
                details.setTextFormat(Qt.TextFormat.PlainText)
                details.setMaximumWidth(px(420))
                for n, (folder, (running, info)) in enumerate(found, 1):
                    tag = tr(" · запущен", " · running") if running else ""
                    picker.addItem(f"{n}. {folder.drive} · {folder.name}{tag}")
                picker.addItem(tr("Указать папку вручную…", "Browse for a folder…"))
                def show(index):
                    details.setText(f"{found[index][0] / gate.V2RAY_NAME}\n{found[index][1][1]}"
                                    if 0 <= index < len(found) else "")
                picker.activated.connect(show)
                show(0)
                layout.addWidget(picker)
                layout.addWidget(details)
                if not confirm(self, "v2rayN", tr("Какой v2rayN использовать?", "Which v2rayN should be used?"),
                               tr("Выберите установленный клиент. Профили останутся на месте.",
                                  "Choose an installed client. Profiles stay in place."), extra=extra):
                    return
                if 0 <= picker.currentIndex() < len(found):
                    selected = found[picker.currentIndex()][0]
            if selected is None:
                folder = QFileDialog.getExistingDirectory(self, tr("Папка v2rayN", "v2rayN folder"), str(Path.home()))
                if not folder:
                    return
                selected = Path(folder).resolve()
            if not gate.valid_v2ray(selected):
                alert(self, "v2rayN", tr("В папке не найдены v2rayN.exe и база профилей.",
                                         "Could not find v2rayN.exe and its profile database."))
                return
            exe = selected / gate.V2RAY_NAME
            stores = gate.stores(selected)
            mode = None
            if stores[0] != stores[1] and all((s / "guiConfigs/guiNDB.db").is_file() for s in stores):
                choices = Select()
                for path in stores:
                    choices.addItem(str(path / "guiConfigs"))
                choices.setCurrentIndex(-1)
                if not confirm(self, "v2rayN", tr("Выберите данные v2rayN", "Select v2rayN data"),
                               tr("Базы останутся на месте. Запущенная копия должна использовать эту папку.",
                                  "Databases stay in place. The running instance must use this folder."), extra=choices):
                    return
                if choices.currentIndex() not in (0, 1):
                    return
                mode = ("portable", "local")[choices.currentIndex()]
            old = v2rayn_setup.load().get("exe")
            remove = bool(old and (not client_autostart.same(old, exe) or mode and mode != gate.preference(selected)))
            if remove and not confirm(self, "v2rayN", tr("Отключить прежний автозапуск Яйцегейта?",
                                                          "Disable the previous Yaytsegate autostart?"),
                                      str(old) + "\n" + tr("После выбора настройте автозапуск новой копии отдельно.",
                                                          "Set up autostart for the new copy separately.")):
                return
            def save():
                live = gate.ensure_single(exe)
                if live and mode and gate.live_store(selected, *live) != stores[int(mode == "local")]:
                    raise gate.conflict()
                if remove:
                    v2rayn_setup.remove()
                if mode:
                    gate.choose_store(selected, mode)
                gate.remember(selected, required=True)
                clients.save_preferences(client="v2rayn", confirmed_v2ray=str(exe))
            def done(_, error):
                if error:
                    alert(self, "v2rayN", str(error))
                    return
                self.resume_setup = True
                self.snapshot.refresh()
            run_task(self, save, done)
        run_task(self, gate.installations, choose)

    def offer_protection(self, items):
        """Once per start: suggest the important protections that are still off."""
        if getattr(self, "offered", False) or getattr(self, "guiding", False) or "--verify" in sys.argv:
            return
        self.offered = True
        settings = privacy_guard.settings()
        now = time.time()
        snoozed = {key for key, until in (settings.get("snoozed") or {}).items()
                   if isinstance(until, (int, float)) and until > now}

        def ask():
            import overview
            result = overview.offer_dialog(self, items, snoozed)
            if not result:
                return
            later = dict(settings.get("snoozed") or {})
            for key in result.get("later", []):
                later[key] = now + 3 * 24 * 3600
            self.store_privacy(snoozed=later)
            overview.queue(self, result.get("fix", []))
        QTimer.singleShot(1200, ask)

    def offer_admin(self):
        """Ask once per start for the administrator helper when it is missing or outdated:
        browser settings and the firewall need it."""
        if getattr(self, "admin_offered", False) or "--verify" in sys.argv or not integration.state():
            return
        self.admin_offered = True
        import firewall

        def reconcile():
            run_task(self, privacy_guard.reconcile,
                     lambda _r, failure: diagnostics.log("policies", f"reconcile: {failure}") if failure else None)

        def checked(state, error):
            if error or not self.isVisible():
                return
            if state == "ok":
                reconcile()   # choices saved while the helper could not write them
                return
            if not confirm(self, tr("Права администратора", "Administrator rights"),
                           tr("Разрешить Яйцегейту настраивать браузеры и брандмауэр?",
                              "Let Yaytsegate set up browsers and the firewall?"),
                           tr("Менять брандмауэр и настройки браузеров может только администратор. Яйцегейт "
                              "установит помощника, который будет делать это за вас. Windows спросит один раз. "
                              "Нажмите «Да».",
                              "Only an administrator can change the firewall and browser settings. Yaytsegate "
                              "installs a helper that does it for you. Windows asks once. Press Yes."),
                           action=tr("Разрешить", "Allow")):
                return
            def installed(_r, failure):
                if failure:
                    alert(self, product.NAME, str(failure))
                    return
                self.footer.setText(tr("Готово: помощник установлен.", "Done: the helper is installed."))
                reconcile()
            run_task(self, firewall.install_helper, installed)
        run_task(self, firewall.helper_state, checked)

    def refresh_browsers(self):
        BROWSERS[0] = 0.0
        if getattr(self, "browser_panel", None) is not None:
            try:
                self.browser_panel.refresh()
            except RuntimeError:
                pass
        self.snapshot.refresh()

    def refresh_lists(self, force=False):
        import filter_lists
        run_task(self, lambda: filter_lists.refresh(force=force),
                 lambda result, error: diagnostics.log("lists", str(error) if error else str(result)))

    # ------------------------------------------------------------ misc

    def switch_language(self):
        if self.busy():
            return
        try:
            set_language(tr("en", "ru"))
        except OSError as error:
            alert(self, product.NAME, str(error))
            return
        before = self.grab()
        self.setUpdatesEnabled(False)
        try:
            self.drop_content()
            self.build()
        finally:
            self.setUpdatesEnabled(True)
        CrossFade(self, before).start()

    def switch_theme(self, choice=None):
        if self.busy():
            return
        if choice not in ("light", "dark", "system"):
            choice = "light" if C["name"] == "dark" else "dark"
        if getattr(self, "steel_busy", False):
            # The egg owns the completion signal. Keep it alive until the check finishes.
            self.pending_theme = choice
            self.notify(tr("Тема сменится после проверки", "Theme will change after the check"))
            return
        if choice == (appearance().get("theme") or "system"):
            return
        try:
            save_appearance(theme=choice)
        except OSError as error:
            alert(self, product.NAME, str(error))
            return
        origin = self.theme_button.mapTo(self, self.theme_button.rect().center())
        before = None if getattr(self, "setup_busy", False) else self.grab()
        self.setUpdatesEnabled(False)
        try:
            self.drop_content()
            apply_theme(QApplication.instance())
            self.build()
            dark_frame(self)
        finally:
            self.setUpdatesEnabled(True)
        if before is not None:
            ThemeReveal(self, before, origin).start()

    def drop_content(self):
        """Delete the current interface right away: a new style sheet would otherwise restyle it for nothing."""
        if getattr(self, "privacy", None) is not None:
            self.privacy.stop()
            self.privacy = None
        old, self.content = self.content, None
        if old is not None:
            old.hide()
            self.layout().removeWidget(old)
            shiboken6.delete(old)

    def store_privacy(self, **changes):
        try:
            privacy_guard.update(**changes)
        except OSError as error:
            alert(self, product.NAME, str(error))

    def change_privacy_option(self, switch, change, on):
        switch.setEnabled(False)

        def finished(_result, error):
            switch.setEnabled(True)
            if error:
                switch.setChecked(not on)
                alert(self, product.NAME, str(error))
            else:
                self.footer.setText(tr("Настройки сохранены.", "Settings saved."))

        self.footer.setText(tr("Применяю настройки…", "Applying settings…"))
        run_task(self, lambda: change(bool(on)), finished)

    def toggle_guard(self, on):
        self.change_privacy_option(self.guard_toggle, privacy_guard.set_guard, on)

    def toggle_browser_strict(self, on):
        self.change_privacy_option(self.strict_browsers, privacy_guard.set_strict, on)

    def toggle_windows_privacy(self, on):
        self.change_privacy_option(self.windows_toggle, privacy_guard.set_windows, on)

    def erase_traces(self):
        if not confirm(self, tr("Следы", "Traces"), tr("Стереть следы Яйцегейта?", "Erase Yaytsegate's traces?"),
                       tr("Удалятся результаты проверок, отчёты, значки и профили сайтов, которых больше нет в "
                          "списке. Список и настройки останутся.",
                          "Check results, reports, icons and profiles of sites no longer on the list are deleted. "
                          "The list and settings stay."), action=tr("Стереть", "Erase"), danger=True):
            return
        rules = list(self.rules)
        run_task(self, lambda: privacy_guard.erase_traces(rules),
                 lambda count, error: self.footer.setText(str(error) if error else tr(
                     f"Стёрто: {count}", f"Erased: {count}")))

    def leak_progress(self, text):
        """The island at the bottom says what is being done; the window stays usable meanwhile."""
        from ui.soft import Island
        island = getattr(self, "toast", None) or Island(self)
        island.setObjectName("leakProgress")
        island.wait(text)
        return island

    def check_leaks(self, rechecked=None, quiet=False, then=None):
        """Run the leak check off the interface thread and show what sites can see. Console programs are checked
        in the same run once the person allowed it. `rechecked`: what "Fix everything" just did, shown on top."""
        import leak_check
        if getattr(self, "leak_running", False) or getattr(self, "fix_running", False):
            if then is not None:
                then([], RuntimeError("check in progress"))
            return
        self.leak_running = True
        progress = None
        if not quiet:
            caption = (tr("Проверяю изменения…", "Checking changes…") if rechecked else
                       tr("Проверяю, что видят сайты…", "Checking what sites see…"))
            progress = self.leak_progress(caption)
        with_console = bool(appearance().get("console_check"))
        strict = bool((self.data.get("strict") or {}).get("enabled"))
        firewall_info = self.data.get("firewall")
        firewall_on = bool(firewall_info and firewall_info[0] and firewall_info[1])
        selected = self.data.get("selected")

        def work():
            import updates
            items = leak_check.run(updates.vpn_port(), selected, strict=strict, firewall=firewall_on)
            if with_console:
                try:
                    items = list(items) + list(self.console_items())
                except (OSError, ValueError) as error:
                    items = list(items) + [("warn", tr("Консольные программы не проверялись",
                                                       "Console programs weren't checked"), str(error), None)]
            try:
                import privacy_audit
                privacy_audit.remember_leaks(items)
            except OSError:
                pass
            return items

        def done(items, error):
            self.leak_running = False
            if progress is not None:
                progress.leave()
            if not error:
                self.show_leak_results()
            if then is not None:
                then(items, error)
                return
            if error:
                alert(self, tr("Проверка утечек", "Leak check"), str(error))
                return
            self.follow_leaks(items)
            self.show_leaks(items, console=with_console, rechecked=rechecked)
        run_task(self, work, done)

    def follow_leaks(self, items):
        """A check by hand moves Home along: a leak shows there, a closed one clears it."""
        check, _steel = self.home_memory()
        if check is None:
            return
        # Browser checks cannot renew a VPN verdict, clear a routing failure or erase startup evidence.
        if check.get("action") not in (None, "leaks") or check.get("outcome") == "fail":
            return
        bad = next((row for row in items if row[0] == "bad"), None)
        warn = next((row for row in items if row[0] == "warn"), None)
        if not (bad or warn) and check.get("outcome") == "ok":
            return
        count = check.get("vpn_items", 0)
        if not isinstance(count, int) or count < 0:
            count = 0
        rows = (check.get("items") or [])[:count] + [[row[0], row[1]] for row in items]
        import leak_check
        if bad and leak_check.about_vpn(bad):
            changes = dict(outcome="fail", title=bad[1], text=bad[2] or "", action="check",
                           action_text=tr("Проверить снова", "Check again"))
        elif bad or warn:
            row = bad or warn
            changes = dict(outcome="leak" if bad else "attention", title=row[1], text=row[2] or "",
                           action="leaks", action_text=tr("Проверить настройки", "Review settings"))
        else:
            changes = dict(outcome="attention", title=tr("Осталось проверить VPN", "Check the VPN"),
                           text="", action="check", action_text=tr("Проверить", "Check"))
        save_appearance(home_check={**check, **changes, "items": rows})
        self.show_home()

    def console_items(self):
        import console_leaks
        import firewall
        import leak_check
        import updates
        port = updates.vpn_port()
        vpn = ""
        if port:
            try:
                vpn = leak_check.exit_info(port).get("ip", "")
            except (OSError, ValueError):
                vpn = ""
        rows = console_leaks.items(console_leaks.check(vpn), kill_on=firewall.kill_status() == "on")
        root = None
        try:
            import v2rayn_tun
            client = clients.active()
            if getattr(client, "family", "") == "v2rayn" and not v2rayn_tun.enabled(client.root):
                root = str(client.root)
        except Exception:
            root = None
        return [(state, title, detail, f"tun:{root}" if fix == "strict" and root else fix)
                for state, title, detail, fix in rows]

    def toggle_vpn_clock(self, enabled, iana=""):
        import clock
        try:
            if not enabled:
                clock.save_preview("")
                privacy_guard.update(vpn_clock=False, zone_mode="windows")
                return True
            if not confirm(self, tr("Время VPN", "VPN time"),
                           tr("Оставить местное время?", "Keep local time?"),
                           tr("Яйцегейт отключит автоперевод для сайтов и программ. Если пояс уже менялся, "
                              "вернёт исходный. Сайты могут заметить разницу. Время последней проверки VPN "
                              "будет на отдельном значке в трее.",
                              "Automatic switching for sites and apps will stop. The original zone will be "
                              "restored if needed. Sites may notice the difference. A separate tray icon shows "
                              "the last checked VPN time."), action=tr("Оставить местное", "Keep local time")):
                return False
            clock.enable_preview(iana)
            if not iana:
                def done(rows, error):
                    if not clock.preview_enabled():
                        return
                    if not error:
                        self.follow_leaks(rows)
                    self.notify(tr("Для значка нужен доступный VPN с известным часовым поясом.",
                                   "The tray icon needs a VPN with a known time zone.") if error or
                                not clock.preview_available() else
                                tr("Время VPN в трее. Проверьте скрытые значки.",
                                   "VPN time in the tray. Check hidden icons."))
                self.check_leaks(quiet=True, then=done)
            return True
        except (OSError, subprocess.SubprocessError) as error:
            alert(self, tr("Часовой пояс", "Time zone"), str(error))
            return False
        finally:
            self.follow_row_sync()

    def zone_choice(self, iana, dot, text, applied):
        import clock
        line = QHBoxLayout()
        line.setContentsMargins(px(22), 0, 0, 0)
        line.setSpacing(px(6))
        system = QPushButton(tr("Сменить пояс Windows", "Change Windows zone"), objectName="quiet")

        def in_windows():
            from ui import timecard
            if not timecard.ask(self, iana):
                return
            try:
                target = clock.match(iana, pin=True)
                privacy_guard.update(zone_mode="windows", vpn_clock=False)
            except (OSError, subprocess.SubprocessError) as error:
                alert(self, tr("Часовой пояс", "Time zone"), str(error))
                return
            dot.setStyleSheet(f"color: {C['green']}; font-size: 12px;")
            title = tr("Часовой пояс Windows подтверждён", "Windows time zone verified")
            text.itemAt(0).widget().setText(title)
            if text.count() > 1:
                text.itemAt(1).widget().hide()
            text.addWidget(wrapped(target, "desc"))
            system.hide()
            preview.hide()
            self.follow_row_sync()
            applied("zone:" + iana, title)

        preview = QPushButton(tr("VPN в трее", "VPN in tray"), objectName="quiet")
        preview.setToolTip(tr("Показывать время VPN отдельно, сохраняя местное время Windows",
                              "Show VPN time separately and keep local Windows time"))

        def in_tray():
            if not self.toggle_vpn_clock(True, iana):
                return
            dot.setStyleSheet(f"color: {C['blue']}; font-size: 12px;")
            title = tr("Оставлено местное время · сайты могут видеть разницу",
                       "Local time kept · sites may see the difference")
            text.itemAt(0).widget().setText(title)
            if text.count() > 1:
                text.itemAt(1).widget().hide()
            text.addWidget(wrapped(tr("В трее — время последней проверки VPN. ", "Last VPN check in tray. ") + iana, "desc"))
            system.hide()
            preview.hide()
            applied("zone:" + iana, title)

        preview.clicked.connect(in_tray)
        check = QPushButton(tr("Проверить", "Check"), objectName="quiet")
        check.setToolTip(tr("Открыть страницу, где видно, какое время получают сайты",
                            "Open a page that shows which time sites get"))

        def open_check():
            import zone_browser
            try:
                zone_browser.check()
            except OSError as error:
                alert(self, tr("Часовой пояс", "Time zone"), str(error))
        check.clicked.connect(open_check)
        system.clicked.connect(in_windows)
        line.addWidget(system)
        line.addWidget(preview)
        line.addWidget(check)
        line.addStretch()
        return line

    def open_send_prep(self, files=None):
        import send_prep
        send_prep.open_tool(self, files)

    def check_console(self):
        """Opt-in: console programs ask for their own address; compared with the VPN's exit."""
        import console_leaks
        import leak_check
        if not confirm(self, tr("Консольные программы", "Console programs"),
                       tr("Проверять и консольные программы?", "Check console programs too?"),
                       console_leaks.EXPLAIN + "\n\n" + tr("Яйцегейт будет проверять их каждый раз вместе с "
                                                           "остальным.",
                                                            "Yaytsegate will check them every time with the rest."),
                       action=tr("Проверять", "Check them")):
            return
        save_appearance(console_check=True)
        self.check_leaks()
        return
        if getattr(self, "leak_running", False):
            return
        self.leak_running = True
        self.footer.setText(tr("Проверяю консольные программы…", "Checking console programs…"))

        def work():
            import firewall
            import updates
            port = updates.vpn_port()
            vpn = ""
            if port:
                try:
                    vpn = leak_check.exit_info(port).get("ip", "")
                except (OSError, ValueError):
                    vpn = ""
            kill_on = firewall.kill_status() == "on"
            return console_leaks.items(console_leaks.check(vpn), kill_on=kill_on)

        def done(items, error):
            self.leak_running = False
            self.footer.setText("")
            if error:
                alert(self, tr("Консольные программы", "Console programs"), str(error))
                return
            self.show_leaks(items, console=True)
        run_task(self, work, done)

    def show_leaks(self, items, console=False, rechecked=None):
        """What needs fixing comes first, each with its own button; what is fine folds into one line.
        Closing the window after any fix runs the check again by itself."""
        import clock
        colors = {"ok": C["green"], "warn": C["orange"], "bad": C["red"]}
        problems = [item for item in items if item[0] != "ok"]
        around = [item for item in problems if str(item[3] or "").startswith(("tun:", "strict"))
                  and item[1].endswith((": мимо VPN", ": around the VPN"))]
        if len(around) > 1:     # console programs that ignore the proxy: one row, one button
            tools = ", ".join(item[1].rsplit(":", 1)[0] for item in around)
            merged = ("bad", tr(f"Мимо VPN идут: {tools}", f"Going around the VPN: {tools}"),
                      tr("Они не используют прокси Windows. Через VPN их отправит TUN.", "They don't use the Windows proxy. TUN "
                                                                          "sends them through the VPN."),
                      around[0][3])
            at = problems.index(around[0])
            problems = [item for item in problems if item not in around]
            problems.insert(at, merged)
        fine = [item for item in items if item[0] == "ok"]
        strict_off = not (self.data.get("strict") or {}).get("enabled")
        done_steps = []
        holder = QWidget()
        holder.setMinimumWidth(px(476))
        column = QVBoxLayout(holder)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(px(10))
        if rechecked:
            done_line = wrapped(tr("Исправлено: ", "Fixed: ") + ", ".join(rechecked), "desc")
            done_line.setStyleSheet(f"color: {C['green']};")
            column.addWidget(done_line)
        names = {"guard": (tr("Включить", "Turn on"), tr("защита браузеров", "browser protection")),
                 "windows": (tr("Исправить", "Fix"), tr("утечки Windows", "Windows leaks")),
                 "strict": (tr("Включить", "Turn on"), tr("kill switch для сайтов", "the kill switch for sites")),
                 "git": (tr("Через VPN", "Via the VPN"), tr("Git через VPN", "Git through the VPN")),
                 "dns": (tr("Исправить", "Fix"), tr("DNS через VPN", "DNS through the VPN")),
                 "tun": (tr("Включить TUN", "Turn on TUN"), tr("режим TUN в v2rayN", "TUN mode in v2rayN"))}

        def mark(dot, button, caption):
            dot.setStyleSheet(f"color: {C['green']}; font-size: 12px;")
            button.hide()
            caption.show()

        completed = set()

        def run_fixes(requests, *, all_rows):
            if getattr(self, "fix_running", False):
                return
            queue = list(dict.fromkeys(f for f in requests if f not in completed))
            # Do not start a VPN restart while another helper operation is outstanding.
            queue.sort(key=lambda f: {"tun": 1, "strict": 2}.get(f.partition(":")[0], 0))
            if not queue:
                if all_rows:
                    recheck()
                return
            total = len(queue)
            self.fix_running = True
            progress = status = self.leak_progress(tr("Применяю настройки…", "Applying settings…"))
            errors = []

            def finish():
                self.fix_running = False
                progress.leave()
                if errors:
                    alert(self, tr("Не всё исправлено", "Some changes failed"), "\n".join(errors))
                if all_rows:
                    recheck()

            def advance():
                if not queue:
                    finish()
                    return
                fix = queue.pop(0)
                kind, _, argument = fix.partition(":")
                name = (tr("часовой пояс", "time zone") if kind == "zone" else names[kind][1])
                count = f" · {total - len(queue)}/{total}" if total > 1 else ""
                status.setText(tr("Исправляю: ", "Fixing: ") + name + count)

                def done(_result, error):
                    if error:
                        diagnostics.log("fix", f"{kind} failed: {type(error).__name__}")
                        errors.append(f"{name} — {error}")
                    else:
                        completed.add(fix)
                        done_steps.append(name)
                        if kind == "guard" and getattr(self, "settings_ready", True):
                            self.guard_toggle.setChecked(True)
                        elif kind == "windows" and getattr(self, "settings_ready", True):
                            self.windows_toggle.setChecked(True)
                        if not all_rows:
                            for key, dot, button, caption in pending:
                                if key == fix and button is not None and shiboken6.isValid(button):
                                    mark(dot, button, caption)
                    QTimer.singleShot(0, advance)

                if kind == "tun" and not confirm(progress, tr("Режим TUN", "TUN mode"),
                                                  tr("Включить TUN в v2rayN?", "Turn on TUN in v2rayN?"),
                                                  tr("Через VPN пойдёт весь компьютер, даже игры и консоль. v2rayN "
                                                     "перезапустится, поэтому интернет на несколько секунд пропадёт. "
                                                     "Windows спросит разрешение.",
                                                     "The whole computer will use the VPN, even games and the "
                                                     "console. v2rayN restarts, so the internet goes away for a few "
                                                     "seconds. Windows asks for permission."),
                                                  action=tr("Включить TUN", "Turn on TUN")):
                    QTimer.singleShot(0, advance)
                    return
                if kind == "strict":
                    progress.hide()
                    self.set_steel(True)
                    def wait_steel():
                        if getattr(self, "steel_busy", False):
                            QTimer.singleShot(250, wait_steel)
                            return
                        if (self.home_memory()[1] or {}).get("ok") and self.home_steel.isChecked():
                            done(None, None)
                        else:
                            done(None, OSError(tr("Проверьте результат на главной.", "Review the result on Home.")))
                    QTimer.singleShot(250, wait_steel)
                    return

                def work():
                    if kind == "guard":
                        privacy_guard.set_guard(True)
                        guards = privacy_guard.guard_status()
                        if not guards or not all(guards.values()):
                            raise OSError(tr("Проверьте настройки браузеров.", "Review browser settings."))
                    elif kind == "windows":
                        privacy_guard.set_windows(True)
                        if not privacy_guard.windows_status():
                            raise OSError(tr("Windows не применила настройки. Попробуйте ещё раз.", "Windows didn't apply the "
                                                                                  "settings. Try again."))
                    elif kind == "git":
                        import console_leaks
                        import updates
                        console_leaks.set_git_proxy(updates.vpn_port())
                    elif kind == "dns":
                        import v2rayn_dns
                        v2rayn_dns.settle(clients.active().info.exe)
                    elif kind == "zone":
                        clock.match(argument, pin=True)
                        privacy_guard.update(zone_mode="windows", vpn_clock=False)
                    elif kind == "tun":
                        import v2rayn_tun
                        v2rayn_tun.enable(argument)
                    else:
                        raise ValueError(kind)
                run_task(self, work, done)

            QTimer.singleShot(0, advance)

        def zone_applied(fix, title):
            completed.add(fix)
            updated = [("ok", title, "", None) if row[3] == fix else row for row in items]
            import privacy_audit
            try:
                privacy_audit.remember_leaks(updated)
            except OSError as error:
                diagnostics.log_error("time zone result", error)
            self.show_leak_results()
            self.follow_leaks(updated)

        pending = []    # (fix, dot, button, caption) still to do
        if problems:
            card = QFrame(objectName="group")
            rows = QVBoxLayout(card)
            rows.setContentsMargins(px(14), px(9), px(10), px(9))
            rows.setSpacing(0)
            for number, (state, title, detail, fix) in enumerate(problems):
                if number:
                    rows.addWidget(QFrame(objectName="groupLine"))
                line = QHBoxLayout()
                line.setContentsMargins(0, px(11), 0, px(11))
                line.setSpacing(px(10))
                dot = QLabel("●")
                dot.setStyleSheet(f"color: {colors[state]}; font-size: 12px;")
                line.addWidget(dot, 0, Qt.AlignmentFlag.AlignTop)
                text = QVBoxLayout()
                text.setSpacing(px(4))
                text.addWidget(label(title, "setLabel"))
                if detail:
                    text.addWidget(wrapped(detail, "desc"))
                line.addLayout(text, 1)
                kind = str(fix or "").split(":", 1)[0]
                if kind == "strict" and not strict_off:
                    kind = ""
                if kind not in names and kind != "zone":
                    # nothing to press here: say plainly what it means instead of leaving a bare warning
                    from ui.help import HelpButton
                    line.addWidget(HelpButton(leak_help(title, kind == "" and fix == "strict"), title), 0,
                                   Qt.AlignmentFlag.AlignVCenter)
                if kind in names:
                    button = QPushButton(names[kind][0])
                    caption = label(tr("Готово", "Done"), "active")
                    caption.hide()
                    line.addWidget(button, 0, Qt.AlignmentFlag.AlignVCenter)
                    line.addWidget(caption, 0, Qt.AlignmentFlag.AlignVCenter)
                    button.clicked.connect(lambda _c=False, f=fix: run_fixes([f], all_rows=False))
                    pending.append((fix, dot, button, caption))
                rows.addLayout(line)
                if kind == "zone":
                    rows.addLayout(self.zone_choice(fix[5:], dot, text, zone_applied))
                    pending.append((fix, dot, None, None))
            column.addWidget(card)
        if fine:
            more = QPushButton(tr(f"В порядке: {len(fine)}  ▸", f"Fine: {len(fine)}  ▸"), objectName="quiet")
            more.setStyleSheet(f"color: {C['green']}; text-align: left;")
            listing = QWidget()
            listing.hide()
            box = QVBoxLayout(listing)
            box.setContentsMargins(px(4), 0, 0, 0)
            box.setSpacing(px(3))
            for _state, title, _detail, _fix in fine:
                box.addWidget(label(title, "desc"))

            def flip():
                listing.setVisible(not listing.isVisible())
                more.setText(tr(f"В порядке: {len(fine)}  ", f"Fine: {len(fine)}  ") +
                             ("▾" if listing.isVisible() else "▸"))
            more.clicked.connect(flip)
            column.addWidget(more, 0, Qt.AlignmentFlag.AlignLeft)
            column.addWidget(listing)
        bad = len({entry[0] for entry in pending})
        if rechecked:
            headline = tr("Всё исправлено", "Everything is fixed") if not bad else \
                tr(f"Осталось исправить: {bad}", f"Still to fix: {bad}")
        else:
            headline = (tr(f"Нужно исправить: {bad}", f"To fix: {bad}") if bad else
                        tr("Исправлять нечего", "Nothing to fix") if problems else tr("Утечек нет", "No leaks"))
        fixable = [entry for entry in pending if entry[0].split(":", 1)[0] != "zone"]
        actions = [("fix", tr("Исправить всё", "Fix everything"))] if len(pending) > 1 else []
        if clock.changed():
            actions.append(("zone_back", tr("Вернуть мой часовой пояс", "Restore my time zone")))
        if not console:
            actions.append(("console", tr("Проверить и консоль", "Check console too")))
        actions.append(("close", tr("Готово", "Done")))
        title = tr("Проверка утечек", "Leak check")
        recheck = lambda: QTimer.singleShot(150, lambda: self.check_leaks(rechecked=list(done_steps)))
        choice = show_dialog(self, title, headline, "", extra=holder,
                             actions=tuple(actions), default="fix" if actions[0][0] == "fix" else "close")
        if choice == "console":
            self.check_console()
            return
        if choice == "zone_back":
            try:
                clock.restore()
                privacy_guard.update(zone_follow="off")
                self.follow_row_sync()
                self.check_leaks(quiet=True, then=lambda rows, error: self.follow_leaks(rows) if not error else None)
            except (OSError, subprocess.SubprocessError) as error:
                alert(self, tr("Часовой пояс", "Time zone"), str(error))
            return
        if choice == "fix":
            from ui import timecard
            zones = [entry for entry in pending if entry[0].startswith("zone:") and entry[0] not in completed][:1]
            if zones and not timecard.ask(self, zones[0][0][5:]):
                zones = []
            run_fixes([entry[0] for entry in fixable + zones], all_rows=True)
            return
        if done_steps:
            recheck()

    def offer_firewall(self):
        """Suggest the firewall helper once setup is done, instead of hiding it in Protection."""
        import firewall
        record = integration.state()
        if not record or not record.get("ready") or self.busy():
            return
        if time.time() - float(appearance().get("firewall_offer", 0) or 0) < 7 * 86400:
            return

        def finished(installed, error):
            if error or installed or not self.isVisible():
                return
            if not confirm(self, tr("Брандмауэр", "Firewall"), tr("Включить защиту брандмауэром?",
                                                                  "Turn on firewall protection?"),
                           tr("Брандмауэр Windows не пустит приложения из списка мимо VPN. Windows один раз спросит "
                              "разрешение.",
                              "Windows Firewall won't let apps on the list around the VPN. Windows asks for "
                              "permission once."),
                           action=tr("Включить", "Turn on")):
                try:
                    save_appearance(firewall_offer=time.time())
                except OSError:
                    pass
                return

            def done(_result, failure):
                if failure:
                    alert(self, tr("Брандмауэр", "Firewall"), str(failure))
                else:
                    self.footer.setText(tr("Брандмауэр настроен.", "The firewall is set up."))
                self.snapshot.firewall_checked = 0
                self.snapshot.refresh()
            run_task(self, firewall.install_helper, done)
        run_task(self, firewall.helper_installed, finished)

    def check_connection(self):
        """The crash report: the exact text is shown first; copying and saving stay on this computer and work
        offline; sending is a separate button. One export for all of them (incident.report)."""
        import incident
        preview = QPlainTextEdit(tr("Собираю отчёт…", "Collecting the report…"))
        preview.setReadOnly(True)
        preview.setMinimumHeight(px(220))
        preview.setMaximumHeight(px(320))
        ready = [False, ""]

        def finished(report, error):
            if error is not None:
                incident.record("report", "build", False, incident.code_for(error))
                report = tr("Отчёт не собрался (код ", "The report was not built (code ") + incident.code_for(error) + ")."
            ready[0], ready[1] = True, report
            if shiboken6.isValid(preview):
                preview.setPlainText(report)
        run_task(self, incident.report, finished)
        choice = show_dialog(self, tr("Диагностика", "Diagnostics"), tr("Отчёт о сбое", "Crash report"),
                             tr("Вот весь отчёт. В нём нет имён, адресов, сайтов, серверов и ключей. Без вашего "
                                "нажатия он никуда не уйдёт.",
                                "This is the whole report. It has no names, addresses, sites, servers or keys. It "
                                "goes nowhere until you press a button."),
                             extra=preview,
                             actions=(("send", tr("Отправить разработчику", "Send to the developer")),
                                      ("save", tr("Сохранить файл", "Save file")),
                                      ("copy", tr("Копировать отчёт о сбое", "Copy crash report"))),
                             default="copy")
        if choice not in ("send", "copy", "save"):
            return
        if not ready[0]:
            alert(self, tr("Диагностика", "Diagnostics"), tr("Отчёт ещё собирается. Подождите пару секунд.",
                                                             "The report is still being put together. Wait a couple "
                                                             "of seconds."))
            return
        text = ready[1]
        if choice == "copy":
            QApplication.clipboard().setText(text)
            incident.record("report", "copy")
            self.footer.setText(tr("Отчёт о сбое скопирован.", "The crash report is copied."))
        elif choice == "save":
            try:
                target = incident.save(text)
                incident.record("report", "save")
                self.footer.setText(tr(f"Отчёт сохранён: {target}", f"Report saved: {target}"))
            except OSError as failure:
                incident.record("report", "save", False, incident.code_for(failure))
                alert(self, tr("Диагностика", "Diagnostics"), tr("Не удалось сохранить (код ", "Could not save (code ")
                      + incident.code_for(failure) + ").")
        elif choice == "send":
            import report_upload

            def sent(number, failure):
                incident.record("report", "send", failure is None, incident.code_for(failure))
                if failure:
                    alert(self, tr("Отчёт", "Report"), tr(
                        f"Отчёт не отправился, код {incident.code_for(failure)}. Скопируйте его и пришли разработчику "
                        f"в сообщении.",
                        f"The report wasn't sent, code {incident.code_for(failure)}. Copy it and send it to the "
                        f"developer in a message."))
                else:
                    show_dialog(self, tr("Отчёт", "Report"), tr("Отчёт отправлен", "The report is sent"),
                                tr(f"Номер отчёта: {number}. Укажите его, когда напишете разработчику.",
                                   f"Report number: {number}. Mention it when you write to the developer."))
            run_task(self, lambda: report_upload.send(text), sent)

    def closeEvent(self, event):
        if self.busy():
            event.ignore()
            return
        self.snapshot.stop()
        if getattr(self, "privacy", None) is not None:
            self.privacy.stop()
        super().closeEvent(event)


def open_rule(rule_id):
    try:
        record = integration.state()
        if not record or not record.get("ready") or record.get("mode") != "global":
            raise Closed(tr("Сперва завершите настройку ", "Finish setting up ") + product.NAME + ".")
        rule = routing_rules.find(rule_id)
        if link_router.repeated("rule:" + rule_id):
            return 0
        if rule.kind == "site":
            if rule.clean_before:
                import browser_roles
                browser = browser_roles.private_exe() if rule.private_only else rule.browser or link_router.fallback()
                site_access.require_route(rule, browser)
                import site_cleanup
                lock = QLockFile(str(automatic.PURGING))
                lock.setStaleLockTime(0)
                if not lock.tryLock(0):
                    raise Closed(tr("Дождитесь окончания другой очистки.", "Wait for the current cleanup to finish."))
                try:
                    site_cleanup.clean_cookies_before_open(rule)
                finally:
                    lock.unlock()
            link_router.open_url(rule.target, expected=rule)
        else:
            executable = routing_rules.executable(rule.target)
            site_access.require_route(rule)
            subprocess.Popen([executable], cwd=Path(executable).parent)
    except (OSError, Closed, ValueError, KeyError, sqlite3.Error) as error:
        alert(None, product.NAME, str(error))
        return 1
    return 0


def turn_off():
    """Stop the gate from the tray: strict mode hands the proxy back, then the background task goes away."""
    try:
        strict_gate.update(enabled=False)
        import firewall
        try:
            firewall.lift_kill()   # never leave the computer offline after turning Yaytsegate off
        except OSError as error:
            alert(None, product.NAME, tr("Не удалось вернуть интернет: ", "Could not restore the internet: ") + str(error))
        DISABLED.touch()
        time.sleep(1.5)  # the worker releases the system proxy on its next tick
        integration.rollback()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        alert(None, product.NAME, str(error))
        return 1
    return 0


def launch_rule(rule_id):
    command = [sys.executable]
    if not getattr(sys, "frozen", False):
        command.append(str(Path(__file__).resolve()))
    try:
        subprocess.Popen([*command, "--open-rule", rule_id])
    except OSError as error:
        alert(None, product.NAME, str(error))


def settings_channel():
    user_directory = str(ENV).casefold().encode("utf-8")
    return product.APP_ID + ".Settings." + hashlib.blake2s(user_directory, digest_size=8).hexdigest()


def raise_settings():
    request = QLocalSocket()
    request.connectToServer(settings_channel())
    if not request.waitForConnected(160):
        return False
    request.disconnectFromServer()
    return True


def listen_for_settings(app, current_window):
    server = QLocalServer(app)
    server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
    if server.listen(settings_channel()):
        def show_settings():
            while server.hasPendingConnections():
                connection = server.nextPendingConnection()
                connection.close()
                connection.deleteLater()
            window = current_window()
            if window.isMinimized():
                window.showNormal()
            else:
                window.show()
            window.raise_()
            window.activateWindow()

        server.newConnection.connect(show_settings)
    return server


def system_tray(app, worker):
    tray = QSystemTrayIcon(app.windowIcon(), app)
    tray.setToolTip(product.NAME)
    menu = Menu()
    tray.setContextMenu(menu)

    def open_settings():
        if not raise_settings():
            command = [sys.executable]
            if not getattr(sys, "frozen", False):
                command.append(str(Path(__file__).resolve()))
            try:
                subprocess.Popen(command)
            except OSError as error:
                alert(None, product.NAME, str(error))

    settings = menu.addAction(icon("app"), "", open_settings)
    rules = menu.addMenu(icon("rules"), "")
    menu.addSeparator()
    update = None

    def restart_for_update():
        pending = update
        if pending is None or not confirm(None, product.NAME,
                tr(f"Перезапустить {product.NAME} и установить {pending.tag.removeprefix(updates.TAG_PREFIX)}?",
                   f"Restart {product.NAME} and install {pending.tag.removeprefix(updates.TAG_PREFIX)}?"),
                action=tr("Перезапустить и обновить", "Restart and update")):
            return
        try:
            updates.schedule(pending)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            alert(None, product.NAME, str(error))

    update_action = menu.addAction("", restart_for_update)
    update_action.setVisible(False)
    menu.addSeparator()

    def switch_off():
        if not confirm(None, product.NAME, tr(f"Выключить {product.NAME}?", f"Turn {product.NAME} off?"),
                       tr("Kill switch выключится. Без VPN сайты из списка откроются напрямую. "
                          "Включить всё снова можно в окне Яйцегейта.",
                          "The kill switch turns off. Without the VPN, sites on the list open "
                          "directly. Turn everything on again in Yaytsegate's window."),
                       action=tr("Выключить", "Turn off"), danger=True):
            return
        command = [sys.executable]
        if not getattr(sys, "frozen", False):
            command.append(str(Path(__file__).resolve()))
        flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
        try:
            # Break away from the scheduled task, which ends together with this tray.
            subprocess.Popen([*command, "--turn-off"], creationflags=flags | 0x01000000)
        except OSError:
            try:
                subprocess.Popen([*command, "--turn-off"], creationflags=flags)
            except OSError as error:
                alert(None, product.NAME, str(error))
                return
        tray.hide()

    off_action = menu.addAction(icon("power"), "", switch_off)

    retry = QTimer(app, singleShot=True)

    def install_quietly():
        """Updates install by themselves while the window is closed and no cleanup is running."""
        pending = update
        if pending is None:
            return
        lock = QLockFile(str(ENV / "settings.lock"))
        lock.setStaleLockTime(0)
        if automatic.PURGING.exists() or not lock.tryLock(0):
            retry.start(5 * 60 * 1000)  # the settings window is open: try again later
            return
        lock.unlock()
        try:
            updates.schedule(pending)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            retry.start(30 * 60 * 1000)
            return
        tray.showMessage(product.NAME, tr(f"Обновляюсь до версии {pending.tag.removeprefix(updates.TAG_PREFIX)}…",
                                          f"Updating to {pending.tag.removeprefix(updates.TAG_PREFIX)}…"))

    retry.timeout.connect(install_quietly)

    def available(pending):
        nonlocal update
        update = pending
        update_action.setVisible(pending is not None)
        if pending:
            translate_menu()
            QTimer.singleShot(3000, install_quietly)

    def translate_menu():
        settings.setText(tr("Открыть настройки", "Open settings"))
        off_action.setText(tr(f"Выключить {product.NAME}", f"Turn {product.NAME} off"))
        rules.setTitle(tr("Правила", "Rules"))
        if update:
            update_action.setText(tr(f"Перезапустить и обновить до {update.tag.removeprefix(updates.TAG_PREFIX)}",
                                     f"Restart and update to {update.tag.removeprefix(updates.TAG_PREFIX)}"))

    menu.aboutToShow.connect(translate_menu)
    tray.messageClicked.connect(restart_for_update)
    worker.update_available.connect(available, Qt.ConnectionType.QueuedConnection)


    def populate_rules():
        rules.clear()
        try:
            entries = routing_rules.load()
        except (OSError, ValueError, KeyError, TypeError):
            entries = []
        for rule in entries:
            rules.addAction(icon("globe" if rule.kind == "site" else "app"), rule.name,
                            lambda _checked=False, id=rule.id: launch_rule(id))
        if not rules.actions():
            rules.addAction(tr("Список пуст", "The list is empty")).setEnabled(False)
    rules.aboutToShow.connect(populate_rules)
    tray.activated.connect(lambda reason: open_settings()
                           if reason == QSystemTrayIcon.ActivationReason.Trigger else None)
    tray.show()
    return tray, menu


def _window_args():
    # DirectWrite can map hundreds of MB of fallback fonts on the first text layout.
    # Limit the alternative engine to this Qt process, respecting explicit platforms.
    args = sys.argv[:1]
    if sys.platform == "win32" and not os.getenv("QT_QPA_PLATFORM"):
        args.extend(["-platform", "windows:fontengine=gdi"])
    return args


def create_application():
    app = QApplication(_window_args())
    app.setApplicationName(product.NAME)
    app.setApplicationVersion(product.VERSION)
    app.setStyle("Fusion")
    from interface import fonts
    app.setFont(QFont(fonts()["FONT_FAMILY"], 10))
    app.setWindowIcon(icon("brand"))
    try:
        set_scale(float(appearance().get("scale", 1.0)))
    except (TypeError, ValueError):
        pass
    apply_theme(app)
    app.smooth_scroll = SmoothScroll(app)
    hub(app).add((QEvent.Type.Wheel,), app.smooth_scroll.eventFilter)
    install_motion(app)
    from ui import motion as ui_motion
    ui_motion.install_quiet_scroll(app)
    soft.install_tips(app)
    return app


THEME = ENV / "appearance.json"


def appearance():
    try:
        data = automatic.read_json(THEME) if THEME.exists() else {}
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_appearance(**changes):
    automatic.write_json(THEME, {**appearance(), **changes})


def theme_choice():
    """The person's choice; «Как в Windows» (the default) follows the Windows app theme."""
    choice = appearance().get("theme")
    if choice in ("light", "dark"):
        return choice
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as key:
            return "light" if winreg.QueryValueEx(key, "AppsUseLightTheme")[0] else "dark"
    except (OSError, ImportError):
        return "light"


def check_mark():
    """A white tick for checked boxes (drawn, not a font glyph), at 1x and 2x for sharp screens."""
    import tempfile
    from ui import icons
    folder = Path(tempfile.gettempdir()) / "yaytsegate-ui"
    folder.mkdir(exist_ok=True)
    for suffix, ratio in (("", 1.0), ("@2x", 2.0)):
        image = icons.pixmap("check", "#FFFFFF", 12, ratio)
        image.save(str(folder / f"tick{suffix}.png"))
    return (folder / "tick.png").as_posix()


def apply_theme(app):
    assets = Path(__file__).parent
    use_theme(os.environ.get("YAYTSEGATE_THEME") or theme_choice())
    MOTION["reduce"] = appearance().get("reduce_motion")   # None: follow Windows
    view_mode.ADVANCED[0] = bool(appearance().get("advanced"))
    palette = app.palette()
    for role, color in ((QPalette.ColorRole.Window, C["bg"]), (QPalette.ColorRole.WindowText, C["text"]),
                        (QPalette.ColorRole.Base, C["bg"]), (QPalette.ColorRole.Text, C["text"]),
                        (QPalette.ColorRole.Button, C["bg"]), (QPalette.ColorRole.ButtonText, C["text"]),
                        (QPalette.ColorRole.Highlight, C["selection"]), (QPalette.ColorRole.HighlightedText, C["text"]),
                        (QPalette.ColorRole.PlaceholderText, C["text3"])):
        palette.setColor(role, QColor(color))
    app.setPalette(palette)
    app.setStyleSheet(styled().replace("CHECK_PATH", check_mark())
                      .replace("CHEVRON_PATH", (assets / "assets" / "chevron.png").as_posix()))
    return app


class RelayWorker(QThread):
    update_available = Signal(object)

    def run(self):
        global_mode.run()


def trim_memory():
    """Hand idle memory back to Windows: the background task should stay small in Task Manager."""
    import gc
    gc.collect()
    try:
        kernel = ctypes.windll.kernel32
        kernel.GetCurrentProcess.restype = ctypes.c_void_p
        kernel.K32EmptyWorkingSet.argtypes = [ctypes.c_void_p]
        kernel.K32EmptyWorkingSet(kernel.GetCurrentProcess())
    except (AttributeError, OSError):
        pass


def run_background():
    app = create_application()
    diagnostics.install_hooks()
    diagnostics.log("start", f"{product.VERSION} background admin={diagnostics.is_admin()}")
    app.setQuitOnLastWindowClosed(False)
    booting = client_autostart.uptime() < 600   # started with Windows: everything optional waits a little
    worker = RelayWorker()
    tray, menu = system_tray(app, worker)
    import clipboard_clean
    app.clipboard_watcher = clipboard_clean.Watcher(app, lambda text: diagnostics.log("send", text))
    worker.finished.connect(lambda: app.exit(1), Qt.ConnectionType.QueuedConnection)
    worker.start()
    threading.Thread(target=lambda: client_autostart.start_quietly(lambda text: diagnostics.log("vpn", text)),
                     daemon=True).start()
    def watch_updates():
        if client_autostart.uptime() < 600:
            time.sleep(180)   # no download while Windows is still starting
        updates.watch(Path(sys.executable).resolve(), worker.update_available.emit)
    threading.Thread(target=watch_updates, daemon=True).start()
    import risk_check

    def check_risks():
        if not strict_gate.enabled() or not privacy_guard.settings()["warn_risks"] or not risk_check.due():
            return
        import updates
        risk_check.STATE["checked"] = time.monotonic()   # one check at a time
        threading.Thread(target=lambda: risk_check.refresh(updates.vpn_port()), daemon=True).start()

    zone_state = {"told": set(), "used": 0.0, "busy": False}

    def follow_zone():
        """Rule sites with a leak risk: Windows' clock takes the VPN country's zone, one quiet notice per zone;
        the user's own zone comes back 15 minutes after the last such site."""
        import clock
        said = zone_state.pop("say", None)
        if said:   # shown here, on the window thread
            tray.showMessage(tr("Часы компьютера перевелись", "The computer's clock moved"),
                             tr(f"Часовой пояс Windows изменён на {said}.", f"Windows time zone changed to {said}."),
                             QSystemTrayIcon.MessageIcon.Information, 5000)
        if risk_check.take():
            zone_state["used"] = time.monotonic()
            zone = risk_check.zone_name()
            if zone and not zone_state["busy"] and privacy_guard.settings()["zone_follow"] == "on":
                zone_state["busy"] = True

                def work():
                    try:
                        clock.match(zone)
                        risk_check.solved()
                        if zone not in zone_state["told"]:
                            zone_state["told"].add(zone)
                            zone_state["say"] = zone
                    except OSError as error:
                        diagnostics.log_error("clock match", error)
                    finally:
                        zone_state["busy"] = False
                threading.Thread(target=work, daemon=True).start()
        elif zone_state["used"] and time.monotonic() - zone_state["used"] > 900 and not zone_state["busy"]:
            zone_state["used"] = 0.0
            try:
                if clock.changed() and not clock.pinned():
                    clock.restore()
            except OSError as error:
                diagnostics.log_error("clock restore", error)

    risks = QTimer(app, interval=1500)
    risks.timeout.connect(follow_zone)
    risks.start()
    risk_checks = QTimer(app, interval=20_000)
    risk_checks.timeout.connect(check_risks)
    QTimer.singleShot(120_000 if booting else 3_000, lambda: (check_risks(), risk_checks.start()))
    vpn_state = {"busy": False, "notice": None}

    def watch_vpn():
        """v2rayN set up by «Настроить»: TUN after the start with Windows, the same server, a tray notice once."""
        if vpn_state["busy"]:
            return
        vpn_state["busy"] = True

        def work():
            try:
                import v2rayn_setup
                vpn_state["notice"] = v2rayn_setup.watch(lambda text: diagnostics.log("vpn start", text))
            except Exception as error:
                diagnostics.log_error("vpn watch", error)
            finally:
                vpn_state["busy"] = False
        threading.Thread(target=work, daemon=True).start()

    def tell_vpn():
        notice, vpn_state["notice"] = vpn_state["notice"], None
        if notice:
            tray.showMessage(tr("TUN не работает", "TUN is down") if notice[0] == "no-tun" else
                             tr("Нужно подтвердить v2rayN", "v2rayN needs confirming") if notice[0] == "changed" else
                             tr("Проверьте сервер VPN", "Check the VPN server"),
                             notice[1] + " " + tr("Откройте Яйцегейт.", "Open Yaytsegate."),
                             QSystemTrayIcon.MessageIcon.Warning, 10000)
    vpn_watch = QTimer(app, interval=15_000)
    vpn_watch.timeout.connect(lambda: (tell_vpn(), watch_vpn()))
    QTimer.singleShot(10_000, lambda: (watch_vpn(), vpn_watch.start()))
    def refresh_lists():
        settings = privacy_guard.settings()
        if settings["block_trackers"] or settings["clean_links"]:
            import filter_lists

            def work():
                try:
                    diagnostics.log("lists", str(filter_lists.refresh()))
                except Exception as error:
                    diagnostics.log("lists", f"{type(error).__name__}: {error}")
            threading.Thread(target=work, daemon=True).start()
    def forget_old():
        try:
            privacy_guard.forget_old()
        except Exception as error:
            diagnostics.log_error("forget_old", error)
    QTimer.singleShot(240_000 if booting else 20_000, lambda: threading.Thread(target=forget_old, daemon=True).start())
    lists = QTimer(app, interval=6 * 3600 * 1000)
    lists.timeout.connect(refresh_lists)
    lists.start()
    QTimer.singleShot(300_000 if booting else 90_000, refresh_lists)
    trimmer = QTimer(app, interval=600_000)   # emptying the working set often costs page faults (CPU)
    trimmer.timeout.connect(lambda: None if menu.isVisible() else trim_memory())
    trimmer.start()
    QTimer.singleShot(10_000, trim_memory)
    return app.exec()


def apply_install_location(*, allow_same=False):
    """Points the background task at this version. 0: done or nothing to do; 1: failed; 2: not now."""
    if automatic.PURGING.exists():
        return 2
    try:
        record = integration.state()
    except (OSError, ValueError):
        record = None
    if not record or record.get("mode") != "global":
        return 0      # background work was never set up: nothing points at the old folder
    lock = QLockFile(str(ENV / "settings.lock"))
    lock.setStaleLockTime(0)
    if not lock.tryLock(15_000):     # the old window may still be closing
        return 2
    try:
        record = integration.state()
        if not record or record.get("mode") != "global":
            return 0
        if integration.unfinished(record):
            return 2
        # A setup cut off earlier (not ready) is finished here by the new version.
        installed = updates.version(record.get("version", "0.0.0")) if record.get("ready") else updates.version("0.0.0")
        incoming = updates.version(product.VERSION)
        if installed > incoming:
            return 2
        if installed == incoming and not allow_same:
            return 0
        integration.prepare_global(Path(sys.executable).resolve())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        integration.setup_report(error)
        return 1
    finally:
        lock.unlock()
    return 0


def main():
    app = create_application()
    diagnostics.install_hooks()
    diagnostics.log("start", f"{product.VERSION} window {sys.argv[1:]} admin={diagnostics.is_admin()}")
    if sys.argv[1:] in ([], ["--background"], ["--first-run"], ["--updated"]):
        import incident
        incident.started("app")
    args = sys.argv[1:]
    ENV.mkdir(parents=True, exist_ok=True)
    if args == ["--apply-update"]:
        return apply_install_location()
    if args == ["--apply-install-location"]:
        return apply_install_location(allow_same=True)
    if len(args) == 2 and args[0] == "--open-rule":
        return open_rule(args[1])
    if args == ["--turn-off"]:
        return turn_off()
    if args == ["--updated"]:
        diagnostics.log("update", f"now {product.VERSION}")
        return 0
    if len(args) == 3 and args[0] == "--ui-check" and os.environ.get("YG_UI_CHECK") == "1":
        import ui_check      # the Windows Sandbox check of «Настроить» and the kill switch for sites
        return ui_check.run(app, args[1], args[2])
    verify = len(args) == 2 and args[0] == "--verify"
    if not verify:
        lock = QLockFile(str(ENV / "settings.lock"))
        lock.setStaleLockTime(0)
        if not lock.tryLock(0):
            raise_settings()
            return 0
    if not verify:     # the background part has its own; a second one sees our mark and does nothing twice
        import clipboard_clean
        app.clipboard_watcher = clipboard_clean.Watcher(app, lambda text: diagnostics.log("send", text))
    window = Window()

    def show_window(widget):
        widget.show()
        dark_frame(widget)
        reveal(widget)

    def refresh_language(_selected):
        nonlocal window
        previous = window
        window = Window()
        window.language_changed.connect(refresh_language)
        window.setGeometry(previous.geometry())
        window.select_page(previous.page_index)
        if previous.isMaximized():
            window.showMaximized()
        show_window(window)
        previous.snapshot.stop()
        previous.close()
        previous.deleteLater()

    if not verify:
        settings_listener = listen_for_settings(app, lambda: window)
        window.language_changed.connect(refresh_language)
    show_window(window)
    if verify:
        QTimer.singleShot(2500, lambda: app.exit(0 if window.grab().save(args[1]) else 1))
    elif args == ["--first-run"] or (getattr(sys, "frozen", False) and not integration.state()
                                     and not DISABLED.exists()):
        # no tour: Home itself says what to press first
        QTimer.singleShot(0, window.first_run)
    else:
        QTimer.singleShot(1500, window.offer_admin)
    code = app.exec()
    window.snapshot.stop()
    for task in list(TASKS):
        task.wait(3000)
    return code


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--zone-browser":
        raise SystemExit(0)   # the automated zone browser is gone (zone_browser.py)
    import core_tasks
    if len(sys.argv) == 3 and sys.argv[1] == "--switch":
        # For the Rust core: make the VPN client use this server ("-" = any approved one).
        import global_mode
        try:
            core_tasks.answer(global_mode.prepare(None if sys.argv[2] == "-" else sys.argv[2]) or "")
        except Exception as error:
            core_tasks.answer(str(error), -12)
            raise SystemExit(1)
        raise SystemExit(0)
    if len(sys.argv) == 3 and sys.argv[1] == "--private-exe":
        # For the Rust core: the private browser's executable for its name in privacy.json.
        import browser_roles
        core_tasks.answer(browser_roles.private_exe() or "")
        raise SystemExit(0)
    if len(sys.argv) == 3 and sys.argv[1] == "--url":
        if link_router.repeated(sys.argv[2]):
            raise SystemExit(0)
        try:
            link_router.open_url(sys.argv[2])
        except OSError as error:
            app = QApplication.instance() or create_application()
            alert(None, product.NAME, str(error))
            raise SystemExit(1)
        raise SystemExit(0)
    if sys.argv[1:] == ["--background"]:
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        mutex = kernel.CreateMutexW
        mutex.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        mutex.restype = wintypes.HANDLE
        handle = mutex(None, False, fr"Local\{product.APP_ID}.Background")
        exists = ctypes.get_last_error() == 183
        if not handle or exists:
            raise SystemExit(1)
        try:
            ENV.mkdir(parents=True, exist_ok=True)
            raise SystemExit(run_background())
        finally:
            kernel.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel.CloseHandle(handle)
    else:
        raise SystemExit(main())
