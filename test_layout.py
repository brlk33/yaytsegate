"""Every section of the window in different sizes, scales, themes and languages, with made-up data: no text may be cut
off or run out of sight, and no click may freeze the window. Runs in a separate Qt process with its own data folder."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SIZES = ((1000, 720, 1.0, "ru", "light"), (560, 460, 1.0, "ru", "dark"), (640, 560, 1.3, "ru", "light"),
         (780, 600, 1.15, "en", "light"), (720, 560, 1.0, "en", "dark"), (1400, 900, 1.3, "ru", "dark"))
SLOW = 250      # ms, for one click on a section (a loaded test machine included); normally under 20


def run(size, shots=""):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        done = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--probe", *map(str, size), shots],
                              env=dict(os.environ, LOCALAPPDATA=tmp, QT_QPA_PLATFORM="offscreen", YAYTSEGATE_THEME="",
                                       PYTHONIOENCODING="utf-8"), capture_output=True, timeout=240)
    out = done.stdout.decode("utf-8", "replace")
    return out, done.stderr.decode("utf-8", "replace")


class LayoutTest(unittest.TestCase):
    def test_nothing_is_cut_and_nothing_freezes(self):
        for size in SIZES:
            with self.subTest(size=size):
                out, error = run(size)
                self.assertIn("DONE", out, error[-2000:])
                self.assertEqual([line for line in out.splitlines() if line.startswith(("CUT", "SLOW", "ERROR"))], [])


def cut(root):
    """Texts of `root` that don't fit their place, and widgets outside the visible width."""
    from PySide6.QtCore import QPoint, Qt
    from PySide6.QtWidgets import QAbstractButton, QAbstractScrollArea, QLabel, QLineEdit, QPushButton, QWidget
    from ui.shell import Short
    bad = []
    for item in root.findChildren(QWidget):
        if not item.isVisible() or not isinstance(item, (QLabel, QAbstractButton, QLineEdit)):
            continue
        text = item.text() if hasattr(item, "text") else ""
        # the viewport of the nearest scroll area (or the page) is what one can see
        holder = item.parentWidget()
        while holder is not None and holder is not root and not isinstance(holder.parentWidget(), QAbstractScrollArea):
            holder = holder.parentWidget()
        holder = holder or root
        seen = holder.parentWidget().viewport() if isinstance(holder.parentWidget(), QAbstractScrollArea) else holder
        right = item.mapTo(root, QPoint(item.width(), 0)).x()
        if right > seen.mapTo(root, QPoint(seen.width(), 0)).x() + 1:
            bad.append(f"CUT off the right edge: {type(item).__name__} «{text[:50]}»")
        if not text or "<" in text or isinstance(item, (Short, QLineEdit)) or type(item).__name__ in ("ServerName", "Elided"):
            continue
        metrics = item.fontMetrics()
        if isinstance(item, QLabel):
            room = item.contentsRect()
            flags = int(Qt.TextFlag.TextWordWrap) if item.wordWrap() else 0
            need = metrics.boundingRect(0, 0, max(1, room.width()) if flags else 9999, 99999, flags, text)
            if need.height() > room.height() + 2 or need.width() > room.width() + 2:
                bad.append(f"CUT label «{text[:50]}»: needs {need.width()}x{need.height()}, has "
                           f"{room.width()}x{room.height()}")
        elif type(item).__name__ in ("QPushButton", "Select"):
            spare = (24 if item.icon().isNull() else 44) if type(item).__name__ == "Select" else 0
            if metrics.horizontalAdvance(text) + spare > item.width() + 1 or metrics.height() > item.height() + 3:
                bad.append(f"CUT button «{text[:50]}» {item.width()}x{item.height()}")
    return bad


def probe(width, height, scale, language, theme, shots):
    import time
    from types import SimpleNamespace
    from PySide6.QtCore import QEvent
    from PySide6.QtWidgets import QPushButton
    import settings_app as s
    import routing_rules as r
    from catalog import Profile

    def fail(*error):
        import traceback
        print("ERROR", "".join(traceback.format_exception(*error)), flush=True)
        os._exit(5)
    sys.excepthook = fail
    s.Snapshot.start = lambda self, *a: None
    s.Snapshot.refresh = lambda self: None
    s.Window.offer_admin = lambda self: None
    s.site_icons.installed_programs = lambda: []
    s.site_icons.fetch = lambda *a, **k: None
    s.BROWSERS[:] = [time.monotonic() + 9999, [("Brave", sys.executable), ("Firefox", sys.executable + "x")]]
    (Path(os.environ["LOCALAPPDATA"]) / "BraveSoftware/Brave-Browser/User Data/Default").mkdir(parents=True)
    rules = [r.make_rule("site", "ChatGPT", "chatgpt.com"), r.make_rule("site", "Очень длинное название сайта для "
             "проверки переноса строк", "a-very-long-subdomain-name.of-some-service.example.com", route="direct"),
             r.make_rule("app", "Telegram", sys.executable)]
    r.save(rules)
    s.save_appearance(theme=theme, scale=scale, setup_declined=[])
    s.set_language(language)
    app = s.create_application()
    s.set_scale(scale)
    s.apply_theme(app)
    window = s.Window()
    window.resize(width, height)
    window.show()

    def spin(ms):
        end = time.perf_counter() + ms / 1000
        worst = 0.0
        while time.perf_counter() < end:
            start = time.perf_counter()
            app.processEvents()
            app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
            worst = max(worst, time.perf_counter() - start)
            time.sleep(.002)
        return worst * 1000
    servers = [Profile(str(i), name, "g", "203.0.113.7", 443, "vless", (str(i), "d"), "Слабое шифрование" if i == 2 else "")
               for i, name in enumerate(("🇩🇪 Германия, Франкфурт-на-Майне, быстрый сервер номер один", "🇳🇱 Амстердам",
                                         "Server without a flag", "🇫🇮 Helsinki"))]
    client = SimpleNamespace(name="v2rayN", key="v", family="v2rayn", running=True, proxy_port=lambda: 10808,
                             info=SimpleNamespace(exe=Path(sys.executable), locked=False, controller=None))
    data = {"at": time.monotonic() + 99, "client": client, "clients": [client], "client_running": True,
            "client_keys": (("v", True),), "servers": servers, "selected": "0", "delays": {"0": 84, "1": 1200},
            "groups": ["Основная", "Запасная"], "group": "Основная", "approved": {("0", "d")}, "priority": ("0", "d"),
            "client_start": True, "vpn_start": None, "tun": True, "vpn_port": 10808, "neighbors": [], "bypass": set(),
            "status": {"mode": "global"}, "installed": True, "strict": dict(s.strict_gate.settings(), enabled=True),
            "gateway": None, "unresolved_apps": [], "rules_changed": 1, "configuration": None, "links_ready": False,
            "firewall": (3, False), "kill": {"requested": True, "status": "on", "state": {}}, "findings": []}
    window.remember_check("attention", "VPN работает в браузерах", "Через него идут браузеры и программы с прокси. "
                          "Включите TUN, и через VPN пойдут игры, консоль и все остальные программы.", "setup",
                          "Включить TUN", [("ok", "Сервер отвечает · Германия"), ("warn", "TUN выключен")])
    window.apply_snapshot(data)
    spin(2600)
    from ui import setup_sheet
    from ui.settings_area import GROUPS

    def look(name, root):
        for line in dict.fromkeys(cut(root)):
            print(line, "|", name, flush=True)
        if shots:
            root.grab().save(f"{shots}/{name}.png")
    places = [0, 1, 3, *(key for key, *_rest in GROUPS), "app/history", "mydata/sending"]
    for place in places:
        start = time.perf_counter()
        window.select_page(place)
        click = 1000 * (time.perf_counter() - start)
        worst = max(click, spin(420))
        print(f"time {str(place):16} click {click:5.0f} ms, longest frame {worst:5.0f} ms", flush=True)
        if worst > SLOW:
            print(f"SLOW {place}: {worst:.0f} ms", flush=True)
        look(str(place).replace("/", "-"), window)
    window.select_page("protect")
    card = window.kill_card
    held = [{"name": "Steam", "exe": sys.executable}, {"name": "Игра с очень длинным названием, которое не влезает", "exe": "C:\\gone.exe"}]
    for name, strict in (("all", {"kill_firewall": True, "kill_mode": "all"}),
                         ("apps", {"kill_firewall": True, "kill_mode": "apps", "kill_apps": held})):
        card.show_data(strict, {"status": "on" if name == "all" else "off", "state": {"profiles": {}, "at": 1}})
        spin(350)
        look("kill-" + name, card)
    window.select_page("browsers")
    place = window.place_card
    place.pick.setCurrentIndex(1)
    place.extension.show()
    spin(300)
    look("place", place)
    window.select_page(1)
    for rule in rules:
        start = time.perf_counter()
        window.catalog.open_card(rule.id)
        worst = max(1000 * (time.perf_counter() - start), spin(420))
        print(f"time card {worst:5.0f} ms", flush=True)
        look("record-" + rule.name[:8], window.catalog.card)
        next(b for b in window.catalog.card.findChildren(QPushButton) if b.text() in ("Подробнее", "Details")).click()
        spin(200)
        look("record-all-" + rule.name[:8], window.catalog.card)
        window.catalog.close_card()
    window.catalog.show_add(True)
    spin(350)
    look("add", window)
    for _ in range(7):                      # opened and closed faster than the animation
        window.catalog.open_card(rules[0].id)
        spin(40)
        window.catalog.close_card()
    spin(500)
    look("record-fast", window)
    window.sidebar.search.setText("брау" if language == "ru" else "brow")
    spin(500)
    look("search", window)
    window.sidebar.search.setText("")
    spin(300)
    sheet = setup_sheet.SetupSheet(window, setup_sheet.items(True))
    sheet.show()
    sheet.show_ready({"autostart", "firewall"})
    spin(500)
    look("sheet", sheet)
    sheet.close()
    window.select_page(0)
    window.hero.show_state("working", *window.hero.shown[1:3])
    window.hero.show_steps([(text, "done") for text in ("Адаптер TUN включён", "Автозапуск v2rayN настроен в Яйцегейте",
                            "Есть отдельный сценарий запуска v2rayN. Его запуск не проверен.")], .5)
    spin(600)
    look("steps", window)
    print("DONE", flush=True)
    os._exit(0)


if __name__ == "__main__":
    if "--probe" in sys.argv:
        at = sys.argv.index("--probe") + 1
        w, h, zoom, lang, look_of, folder = sys.argv[at:at + 6]
        probe(int(w), int(h), float(zoom), lang, look_of, folder)
    elif "--shots" in sys.argv:             # python test_layout.py --shots <folder> <number of the size>
        folder, number = sys.argv[-2], int(sys.argv[-1])
        Path(folder).mkdir(parents=True, exist_ok=True)
        print(*run(SIZES[number], folder), sep="\n")
    else:
        unittest.main()
