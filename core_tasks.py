"""Short jobs the Rust core (yaytsegate-core.exe) hands to this exe while they are not ported yet.

`Yaytsegate.exe --core-task <name> [argument]`. Started before the window code is imported, so a job
that shows nothing loads no Qt. The answer is one line on the pipe the core gave (see `answer`).
"""
import ctypes
import json
import sys
from pathlib import Path

CORE = "yaytsegate-core.exe"


def answer(text, which=-11):
    """Write to the core's pipe (a windowed exe has no sys.stdout)."""
    data = (str(text) + "\n").encode("utf-8")
    kernel = ctypes.WinDLL("kernel32")
    kernel.GetStdHandle.restype = ctypes.c_void_p
    handle = kernel.GetStdHandle(which)
    if handle and handle != ctypes.c_void_p(-1).value:
        written = ctypes.c_ulong(0)
        kernel.WriteFile(ctypes.c_void_p(handle), data, len(data), ctypes.byref(written), None)


def log(area, text):
    try:
        import diagnostics
        diagnostics.log(area, text)
    except Exception:
        pass


def tray_notice(title, text):
    """A balloon from the core's tray icon (the core shows and removes tray-notices.json)."""
    import gate
    path = gate.ENV / "tray-notices.json"
    try:
        items = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
    except (OSError, ValueError):
        items = []
    items = (items if isinstance(items, list) else [])[-4:] + [{"title": title, "text": text}]
    try:
        path.write_text(json.dumps(items, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass


# ------------------------------------------------------------------ handing the background to the core

def core_exe():
    import os
    if os.environ.get("YG_CORE"):
        return Path(os.environ["YG_CORE"])
    candidate = Path(sys.executable).with_name(CORE)
    return candidate if getattr(sys, "frozen", False) and candidate.is_file() else None


def core_suits():
    """The core handles v2rayN only for now; other clients keep the Python background."""
    import gate
    if (gate.ENV / "python-background").exists():
        return False
    try:
        import clients
        return isinstance(clients.active(clients.discover(30.0)), clients.V2rayN)
    except Exception:
        return False


def run_core(exe):
    """Run the core and wait for it with almost no memory: the scheduled task keeps running while we wait,
    and stopping the task ends the core with us (same job)."""
    import subprocess
    process = subprocess.Popen([str(exe)], close_fds=True, creationflags=0x08000000)
    kernel = ctypes.WinDLL("kernel32")
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    kernel.K32EmptyWorkingSet.argtypes = [ctypes.c_void_p]
    kernel.K32EmptyWorkingSet(kernel.GetCurrentProcess())
    return process.wait()


# ------------------------------------------------------------------ jobs

def start_vpn():
    import client_autostart
    client_autostart.start_quietly(lambda text: log("vpn", text))


def vpn_watch():
    """v2rayN set up by «Настроить»: remember the server, notice TUN or server trouble (once per problem)."""
    import json as _json
    import gate
    import v2rayn_setup
    from i18n import tr
    told = gate.ENV / "vpn-watch.json"     # a new process each run: what was told is kept on disk
    try:
        v2rayn_setup.WATCH["told"] = set(_json.loads(told.read_text(encoding="utf-8")).get("told", []))
        v2rayn_setup.WATCH["down_checked"] = float(_json.loads(told.read_text(encoding="utf-8")).get("down", 0))
    except (OSError, ValueError, TypeError):
        pass
    problem = v2rayn_setup.watch(lambda text: log("vpn start", text))
    try:
        told.write_text(_json.dumps({"told": sorted(v2rayn_setup.WATCH["told"]),
                                     "down": v2rayn_setup.WATCH["down_checked"]}), encoding="utf-8")
    except OSError:
        pass
    if problem:
        tray_notice(tr("TUN не работает", "TUN is down") if problem[0] == "no-tun" else
                    tr("Нужно подтвердить v2rayN", "v2rayN needs confirming") if problem[0] == "changed" else
                    tr("Проверь сервер VPN", "Check the VPN server"),
                    problem[1] + " " + tr("Открой Яйцегейт.", "Open Yaytsegate."))


def lists():
    import privacy_guard
    settings = privacy_guard.settings()
    if settings["block_trackers"] or settings["clean_links"]:
        import filter_lists
        log("lists", str(filter_lists.refresh()))


def forget_old():
    import privacy_guard
    privacy_guard.forget_old()


def cleanup():
    import site_cleanup
    site_cleanup.run_due()


def risk_check(port):
    """Ask the VPN's exit country; answer {"risk": text, "zone": iana} (empty when the clocks agree)."""
    import risk_check as risks
    risks.refresh(int(port))
    answer(json.dumps({"risk": risks.current() or "", "zone": risks.zone_name()}, ensure_ascii=False))


def browser_offer(item):
    """A rule site was opened in the wrong browser: Yaytsegate did not let it through and offers the
    right one. Answers "open" (opened there), "later" (don't ask about this site for a while) or ""."""
    import subprocess
    from PySide6.QtCore import QFileInfo, Qt
    from PySide6.QtWidgets import QFileIconProvider, QHBoxLayout, QPushButton
    import settings_app
    from i18n import tr
    from interface import Dialog, Handoff, px
    from widgets import label, wrapped
    item = json.loads(item)
    settings_app.create_application()
    browser, url, name = item.get("browser", ""), item.get("url", ""), item.get("name", "")
    stem = settings_app.browser_title(browser)
    import site_icons
    from interface import tile

    def picture(exe):
        if not exe:
            return None
        return tile(site_icons.package_logo(exe) or QFileIconProvider().icon(QFileInfo(exe)), px(64))
    dialog = Dialog(None)
    dialog.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, True)
    dialog.setWindowTitle("Яйцегейт")
    dialog.setFixedWidth(px(440))
    body = dialog.content()
    body.setContentsMargins(px(28), 0, px(28), px(24))
    body.setSpacing(px(10))
    body.addWidget(Handoff(picture(item.get("from", "")), picture(browser)))
    title = label(tr(f"Яйцегейт не пустил на «{name}»", f"Yaytsegate stopped “{name}”"), "sheetTitle")
    title.setWordWrap(True)
    title.setAlignment(Qt.AlignmentFlag.AlignCenter)
    body.addWidget(title)
    why = (tr("Этот сайт открывается только в приватном браузере — так его не свяжут с тобой.",
              "This site opens only in the private browser, so it can't be tied to you.")
           if item.get("private") else
           tr(f"Для этого сайта выбран {stem}.", f"{stem} is chosen for this site."))
    text = wrapped(why, "muted")
    text.setAlignment(Qt.AlignmentFlag.AlignCenter)
    body.addWidget(text)
    body.addSpacing(px(8))
    row = QHBoxLayout()
    row.setSpacing(px(8))
    later = QPushButton(tr("Не сейчас", "Not now"), objectName="quiet")
    go = QPushButton(tr(f"Открыть в {stem}", f"Open in {stem}"), objectName="primary")
    go.setDefault(True)
    for button in (later, go):
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.setMinimumHeight(px(38))
        row.addWidget(button, 1)
    later.clicked.connect(lambda: dialog.done(2))
    go.clicked.connect(lambda: dialog.done(1))
    body.addLayout(row)
    result = dialog.exec()
    if result == 1:
        try:
            import link_router
            link_router.open_url(url)
        except OSError as error:
            from widgets import alert
            alert(None, "Яйцегейт", str(error))
            answer("later")
            return
        answer("open")
    elif result == 2:
        answer("later")
    else:
        answer("")


def clock_match(port):
    """For an app with "the VPN country's zone": Windows takes the VPN exit's zone.
    Answers "matched <zone>|<country>", "same <zone>" (nothing to change) or an error."""
    import clock
    import leak_check
    info = leak_check.exit_info(int(port), timeout=10)
    if not leak_check.zone_mismatch(info.get("offset")):
        answer("same " + info.get("zone", ""))
        return
    clock.match(info["zone"])
    answer(f"matched {info['zone']}|{info.get('country', '')}")


def clock_restore():
    import clock
    if clock.pinned():   # the person chose this zone by the button: it stays
        answer("restored ")
        return
    zone = clock.restore() if clock.changed() else None
    answer("restored " + (zone or ""))


def zone_check():
    """Open the page that shows which time zone a site sees (in the zoned browser when one is used)."""
    import zone_browser
    zone_browser.check()


def tunnel_config(root, ports):
    """Our own xray for rules with their own server (xray_config.py). Answers one JSON line."""
    import gate
    import xray_config
    ports = {str(key): int(value) for key, value in json.loads(ports).items()}
    answer(json.dumps(xray_config.write(root, ports, gate.ENV / "tunnels"), ensure_ascii=False))


def update():
    """One look for an update. Installs it quietly when the window is closed; answers
    "installing <version>", "available <version>" or nothing."""
    import automatic
    import gate
    import integration
    import updates
    from PySide6.QtCore import QLockFile
    record = integration.state()
    if not getattr(sys, "frozen", False) or not record or not record.get("ready"):
        return
    if Path(record["exe"]).resolve() != Path(sys.executable).resolve():
        return
    cache = gate.ENV / "updates"
    try:
        pending = updates.get_update(cache)
        (cache / "update-error.txt").unlink(missing_ok=True)
    except Exception as error:
        cache.mkdir(parents=True, exist_ok=True)
        (cache / "update-error.txt").write_text(str(error), encoding="utf-8")
        return
    if not pending:
        return
    name = pending.tag.removeprefix(updates.TAG_PREFIX)
    lock = QLockFile(str(gate.ENV / "settings.lock"))
    lock.setStaleLockTime(0)
    if automatic.PURGING.exists() or not lock.tryLock(0):
        answer("available " + name)
        return
    lock.unlock()
    try:
        updates.schedule(pending)
    except Exception as error:
        log("update", f"{type(error).__name__}: {error}")
        answer("available " + name)
        return
    answer("installing " + name)


def install_update():
    """From the tray menu: ask, then restart into the downloaded update."""
    import gate
    import product
    import updates
    import settings_app
    from i18n import tr
    from widgets import alert, confirm
    settings_app.create_application()
    pending = updates.get_update(gate.ENV / "updates")
    if not pending:
        return
    name = pending.tag.removeprefix(updates.TAG_PREFIX)
    if confirm(None, product.NAME, tr(f"Перезапустить {product.NAME} и установить {name}?",
                                      f"Restart {product.NAME} and install {name}?"),
               action=tr("Перезапустить и обновить", "Restart and update")):
        try:
            updates.schedule(pending)
        except Exception as error:
            alert(None, product.NAME, str(error))


def confirm_off():
    """From the tray menu: ask, then turn Yaytsegate off (the core gives the proxy back)."""
    import product
    import settings_app
    from i18n import tr
    from widgets import confirm
    settings_app.create_application()
    if confirm(None, product.NAME, tr(f"Выключить {product.NAME}?", f"Turn {product.NAME} off?"),
               tr("Сайты и приложения из правил будут работать как обычно, без своего сервера, строгий "
                  "режим выключится. Включить снова можно в окне Яйцегейта.",
                  "Rule sites and apps will work as usual without their server and strict mode turns off. "
                  "You can turn it back on in the Yaytsegate window."),
               action=tr("Выключить", "Turn off"), danger=True):
        answer("off")


def privacy_watch(force=""):
    """Background privacy round, called by the core every half hour (chores.rs). Every call is recorded, so
    the window can say honestly whether background checks really run. It audits only when the user picked a
    frequency in Privacy and that many hours have passed since the last complete audit (a round missed while
    the computer slept runs at the next call). Light checks, the automatic restore of the settings the user
    ticked and one tray notice for what matters; it never deletes anything."""
    import time
    import privacy_audit
    now = time.time()
    privacy_audit.note_watch(seen=now)
    options = privacy_audit.settings()
    last = (privacy_audit.last_summary() or {}).get("at", 0)
    if force != "now" and (options["interval_hours"] <= 0 or now - last < options["interval_hours"] * 3600):
        answer("skipped")
        return
    try:
        found, _summary = privacy_audit.watch_tick(tray_notice)
    except privacy_audit.Busy:
        answer("busy")
        return
    except Exception as error:
        privacy_audit.note_watch(ran=time.time(), result="error", error=f"{type(error).__name__}: {error}")
        raise
    privacy_audit.note_watch(ran=time.time(), result="ok", error="")
    answer(f"done {len(found)}")


def lift_kill():
    """Tray → "Restore internet" when the helper task is missing: lifts the block with one administrator prompt."""
    import firewall
    import strict_gate
    strict_gate.update(kill_firewall=False)
    try:
        firewall.lift_kill(allow_prompt=True)
        answer("ok")
    except OSError as error:
        tray_notice("Яйцегейт", str(error))
        answer("error")


def package_watch():
    import package_watch as watcher
    answer("ok" if watcher.check() else "retry")


JOBS = {"package-watch": package_watch, "start-vpn": start_vpn, "vpn-watch": vpn_watch, "lists": lists, "forget-old": forget_old, "cleanup": cleanup,
        "risk-check": risk_check, "update": update,
        "install-update": install_update, "confirm-off": confirm_off, "clock-match": clock_match,
        "clock-restore": clock_restore, "zone-check": zone_check,
        "tunnel-config": tunnel_config, "browser-offer": browser_offer,
        "privacy-watch": privacy_watch, "lift-kill": lift_kill}


def main(args):
    if not args or args[0] not in JOBS:
        answer("unknown job", -12)
        return 2
    try:
        JOBS[args[0]](*args[1:])
    except Exception as error:
        log("core task", f"{args[0]}: {type(error).__name__}: {error}")
        answer(f"{type(error).__name__}: {error}", -12)
        return 1
    return 0
