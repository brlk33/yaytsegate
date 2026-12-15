"""Live launch checks shared by the card, tray and Windows link handler."""
from fnmatch import fnmatchcase
import hashlib
import json
from pathlib import Path
import sqlite3
import time
from urllib.parse import urlsplit

import automatic
import clients
from gate import Closed
import global_mode
from i18n import tr
import link_router
import neighbors
import privacy_guard
import routing_rules
import strict_gate


def worker_status():
    try:
        data = automatic.read_json(automatic.STATUS)
        if 0 <= time.time() - data["time"] < 12:
            return data
    except (OSError, ValueError, TypeError, KeyError):
        pass
    return {}


def live_proxy_port(client):
    if client is None or not client.running:
        return None
    port = client.proxy_port()
    if not port:
        return None
    owners = getattr(getattr(client, "info", None), "pids", None)
    for pid, ports in clients.listening().items():
        if port in ports and (not owners or pid in owners):
            return port
    return None


def current():
    import firewall
    client = clients.active()
    return dict(client=client, selected=client.selected() if client and client.running else None,
                servers=client.servers() if client else [], approved=automatic.preferences()[0],
                vpn_port=live_proxy_port(client), tun=firewall.tun_up(), strict=strict_gate.settings(),
                status=worker_status(), bypass=neighbors.bypass_apps())


def gateway(data):
    state = data.get("strict") or {}
    worker = (data.get("status") or {}).get("strict") or {}
    port = state.get("port")
    if (state.get("enabled") and state.get("claimed") and isinstance(port, int) and 0 < port <= 65535
            and worker.get("enabled") and worker.get("port") == port and not worker.get("yielded")
            and data.get("vpn_port") and worker.get("upstream") == data["vpn_port"]):
        proxy = strict_gate.read_proxy()
        if proxy[:2] == (1, f"127.0.0.1:{port}"):
            return proxy
    return None


def configuration(data):
    """Fingerprint only, never store the user's browser, sites or server details in appearance.json."""
    if not (data.get("strict") or {}).get("enabled"):
        return None
    try:
        proxy = gateway(data)
        if not proxy or not data.get("selected") or data.get("client_error"):
            return None
        client = data["client"]
        prefs = privacy_guard.settings()
        rows = sorted((s.id, s.approval) for s in data["servers"])
        rules = routing_rules.load()
        import package_watch
        if package_watch.missing(rules) or data.get("unresolved_apps"):
            return None
        browsers = {r.browser for r in rules if r.browser}
        if any(r.kind == "site" and not r.browser for r in rules):
            browsers.add(link_router.fallback())
        if any(r.private_only for r in rules):
            import browser_roles
            browsers.add(browser_roles.private_exe())
        files = sorted((str(path), Path(path).stat().st_mtime_ns) for path in browsers if path)
        facts = [client.name, str(getattr(getattr(client, "info", None), "exe", "")),
                 data["selected"], rows, sorted(data["approved"]), data["vpn_port"], data.get("tun"),
                 proxy, sorted(data.get("bypass", [])), data["status"].get("pid"), [vars(r) for r in rules], global_mode.pinned(),
                 files, link_router.user_choice("http"), link_router.user_choice("https"),
                 prefs["daily_browser"], prefs["private_browser"], prefs["private_options"],
                 privacy_guard.guard_status(), privacy_guard.brave_startup()]
        return hashlib.sha256(json.dumps(facts, sort_keys=True, default=str).encode()).hexdigest()
    except (OSError, TypeError, KeyError, ValueError, Closed):
        return None


def verified(data, check):
    fw = data.get("firewall")
    return bool(not data.get("unresolved_apps") and fw and fw[1] and check and check.get("ok") and data.get("configuration")
                and data["configuration"] == check.get("configuration"))


def bypassed(url, proxy):
    host = (urlsplit(url).hostname or "").casefold().rstrip(".")
    for item in proxy[2].casefold().split(";"):
        pattern = item.strip().split("://")[-1].split(":")[0]
        if (pattern == "<local>" and "." not in host) or (pattern and fnmatchcase(host, pattern)):
            return True
    return False


def reason(rule, data, browser=None, url=None):
    if rule.route == "direct":
        return ""
    exe = browser if rule.kind == "site" else rule.target
    if Path(exe or "").name.casefold() in data.get("bypass", ()):
        return tr("Программа в исключениях VPN. Убери её из исключений.", "Remove the app from VPN exceptions.")
    if not data.get("vpn_port") or not data.get("selected"):
        return tr("VPN недоступен. Прямой запуск запрещён.", "VPN unavailable. Direct launch blocked.")
    if (data.get("strict") or {}).get("enabled"):
        proxy = data.get("gateway")
        if not proxy:
            return tr("Защита ещё не готова. Запуск приостановлен.", "Protection isn't ready. Launch paused.")
        if rule.kind == "site":
            if bypassed(url or rule.target, proxy):
                return tr("Убери сайт из исключений прокси Windows.", "Remove the site from Windows proxy exceptions.")
            if not data.get("tun") and Path(browser or "").name.casefold() not in SUPPORTED:
                return tr("Выбери браузер с системным прокси.", "Choose a browser using the system proxy.")
    elif not data.get("tun"):
        return tr("Нет туннеля. Включи TUN или усиленную защиту.", "No tunnel. Turn on TUN or enhanced protection.")
    elif not global_mode.satisfied(data["selected"], global_mode.rule_profile(rule, data.get("approved")),
                                   data.get("approved")):
        return tr("Нужен другой сервер. Общий сервер не изменён.", "Another server is needed. Shared server unchanged.")
    return ""


SUPPORTED = {"brave.exe": "Brave", "chrome.exe": "Google Chrome", "msedge.exe": "Microsoft Edge",
             "browser.exe": "Yandex", "vivaldi.exe": "Vivaldi"}


def require_route(rule, browser=None, url=None):
    if rule.route == "direct":
        return
    try:
        data = current()
        data["gateway"] = gateway(data)
        problem = reason(rule, data, browser, url)
        if not problem and data["gateway"] and rule.kind == "app":
            import firewall
            import os
            if os.path.normcase(rule.target) not in {os.path.normcase(path) for path in firewall.current()}:
                problem = tr("Правила Windows ещё не готовы. Повтори запуск позже.", "Windows rules pending. Try again later.")
        if not problem and data["gateway"] and not strict_gate.alive(data["strict"]["port"]):
            problem = tr("Шлюз не отвечает. Запуск остановлен.", "Gateway unavailable. Launch blocked.")
        if problem:
            raise OSError(problem)
        if not data["gateway"] and rule.keep_server and not rule.profile:
            global_mode.remember(rule, data["selected"])
    except (Closed, ValueError, TypeError, KeyError, sqlite3.Error) as error:
        raise OSError(tr("Не удалось проверить VPN. Запуск остановлен.", "Cannot verify the VPN. Launch blocked.")) from error
