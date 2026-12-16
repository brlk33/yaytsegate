"""What protects the user right now and what doesn't, in a few words each.

`collect()` builds the list the overview page shows and the start-up suggestions use. Every item says
what it is, whether it is on, why it matters in one short line, and which fix the window can apply.
`vpn_findings()` looks at the VPN client's own settings and servers and says what a careful setup
would change; `ip_kinds()` tells servers with a fixed address from those whose address changes.
"""
from dataclasses import dataclass
import ipaddress
import json
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import automatic
import gate
from i18n import tr

ON, OFF, WARN, INFO = "on", "off", "warn", "info"
CHINESE_DNS = {"119.29.29.29", "223.5.5.5", "223.6.6.6", "114.114.114.114", "180.76.76.76", "1.12.12.12",
               "120.53.53.53", "https://doh.pub/dns-query", "https://dns.alidns.com/dns-query"}
KINDS = gate.ENV / "server-ip-kinds.json"


@dataclass
class Item:
    key: str
    group: str
    icon: str
    title: str
    state: str
    note: str = ""
    fix: str | None = None
    important: bool = False


# ------------------------------------------------------------------ the VPN client's own settings

def v2rayn_settings(root):
    try:
        data = json.loads((gate.configs(root) / "guiNConfig.json").read_bytes())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def active_routing(root):
    import sqlite3
    try:
        connection = sqlite3.connect((gate.configs(root) / "guiNDB.db").as_uri() + "?mode=ro", uri=True, timeout=.3)
        try:
            row = connection.execute("SELECT Remarks FROM RoutingItem WHERE IsActive=1 LIMIT 1").fetchone()
        finally:
            connection.close()
        return row[0] if row else ""
    except sqlite3.Error:
        return ""


def vpn_findings(client, servers):
    """[(state, title, note)] about the VPN setup: what is good and what is missing."""
    findings = []
    risky = [server for server in servers if getattr(server, "risk", "")]
    if servers:
        if risky:
            findings.append((WARN, tr(f"Слабые серверы: {len(risky)} из {len(servers)}",
                                      f"Weak servers: {len(risky)} of {len(servers)}"),
                             risky[0].risk))
        else:
            findings.append((ON, tr("Все серверы с современным шифрованием", "Every server uses modern encryption"),
                             tr("Провайдер не видит, какие сайты вы открываете через VPN.",
                                "Your provider doesn't see which sites you open through the VPN.")))
    if client is None or getattr(client, "family", "") != "v2rayn":
        return findings
    root = client.root
    settings = v2rayn_settings(root)
    tun = (settings.get("TunModeItem") or {}).get("EnableTun")
    if tun:
        findings.append((ON, tr("Режим TUN: через VPN идёт всё", "TUN mode: everything goes through the VPN"), ""))
    else:
        findings.append((WARN, tr("Только системный прокси", "System proxy only"),
                         tr("Игры, консоль и другие программы без прокси идут мимо VPN. Включите TUN, чтобы через VPN "
                            "шёл весь компьютер.",
                            "Games, the console and other programs without a proxy go around the VPN. Turn on TUN to "
                            "send the whole computer through it.")))
    routing = active_routing(root)
    if routing and ("whitelist" in routing.casefold() or "绕过" in routing):
        findings.append((INFO, tr("Часть сайтов идёт напрямую", "Some sites go direct"),
                         tr(f"В v2rayN включена маршрутизация «{routing}». Сайты из её списка открываются без VPN.",
                            f"v2rayN uses the “{routing}” routing. Sites on its list open without the VPN.")))
    dns = settings.get("SimpleDNSItem") or {}
    direct = str(dns.get("DirectDNS") or "").strip()
    remote = str(dns.get("RemoteDNS") or "").strip()
    if direct in CHINESE_DNS or str(dns.get("BootstrapDNS") or "") in CHINESE_DNS:
        findings.append((WARN, tr("DNS по умолчанию из Китая", "Default DNS from China"),
                         tr(f"Когда сайт открывается без VPN, v2rayN сообщает его название серверу {direct}. Кнопка "
                            f"справа поменяет DNS.",
                            f"When a site opens without the VPN, v2rayN tells its name to {direct}. The button on "
                            f"the right changes the DNS."), "dns"))
    if remote.startswith(("https://", "tls://", "quic://")):
        findings.append((ON, tr("Зашифрованный DNS через VPN", "Encrypted DNS through the VPN"), ""))
    inbound = (settings.get("Inbound") or [{}])
    if isinstance(inbound, list) and inbound and isinstance(inbound[0], dict) and inbound[0].get("AllowLANConn"):
        findings.append((WARN, tr("Прокси открыт для локальной сети", "The proxy is open to the local network"),
                         tr("Через ваш VPN может выйти любой, кто подключён к вашему Wi-Fi. Выключите в v2rayN "
                            "«Разрешить подключения из локальной сети».",
                            "Anyone on your Wi-Fi can use your VPN. Turn off “Allow connections from the LAN” in "
                            "v2rayN.")))
    core = settings.get("CoreBasicItem") or {}
    if core.get("LogEnabled") and str(core.get("Loglevel", "")).casefold() in ("debug", "info"):
        findings.append((INFO, tr("v2rayN пишет подробный журнал", "v2rayN keeps a detailed log"),
                         tr("В нём остаются адреса сайтов, которые вы открывали. Поставьте в v2rayN уровень журнала "
                            "«warning».",
                            "It keeps the addresses of sites you opened. Set the log level to “warning” in v2rayN.")))
    bare = sum(1 for server in servers if getattr(server, "bare_tls", False))
    if bare:
        findings.append((WARN, tr(f"Серверы без маскировки TLS: {bare}", f"Servers without TLS disguise: {bare}"),
                         tr("Провайдеру легче понять, что это VPN, и заблокировать его. В настройках этих серверов "
                            "не указан fingerprint (uTLS).",
                            "It's easier for your provider to spot the VPN and block it. These servers have no "
                            "fingerprint (uTLS) set.")))
    return findings


def search_hint():
    return tr("VPN без логов с независимым аудитом, RAM-only серверы, VLESS Reality",
              "no-logs VPN independent audit RAM-only servers VLESS Reality")


# ------------------------------------------------------------------ fixed or changing server addresses

_KIND_LOCK = threading.Lock()


def _stored_kinds():
    try:
        data = automatic.read_json(KINDS) if KINDS.exists() else {}
    except (OSError, ValueError):
        data = {}
    return data if isinstance(data, dict) else {}


def ip_kind(address):
    """"fixed" for an IP address or a name with one address, "changing" for a name with several."""
    try:
        ipaddress.ip_address(address.strip("[]"))
        return "fixed"
    except ValueError:
        pass
    try:
        found = {item[4][0] for item in socket.getaddrinfo(address, None, proto=socket.IPPROTO_TCP)}
    except (OSError, UnicodeError):
        return "unknown"
    return "changing" if len(found) > 1 else "fixed"


def ip_kinds(servers, max_age=24 * 3600):
    """{server id: kind}. Names are looked up at most once a day; only the kind is stored, not the address."""
    with _KIND_LOCK:
        stored = _stored_kinds()
        now = time.time()
        fresh = {key: value for key, value in stored.items()
                 if isinstance(value, list) and len(value) == 2 and now - value[1] < max_age}
        missing = {}
        for server in servers:
            if server.id not in fresh and getattr(server, "address", ""):
                missing.setdefault(server.address, []).append(server.id)
        if missing:
            with ThreadPoolExecutor(max_workers=8) as pool:
                kinds = dict(zip(missing, pool.map(ip_kind, missing)))
            for address, ids in missing.items():
                for key in ids:
                    fresh[key] = [kinds[address], now]
            try:
                automatic.write_json(KINDS, fresh)
            except OSError:
                pass
        return {key: value[0] for key, value in fresh.items()}


def cached_kinds():
    return {key: value[0] for key, value in _stored_kinds().items() if isinstance(value, list) and value}


# ------------------------------------------------------------------ the whole picture

_BROWSERS = [0.0, []]


def browsers():
    import browser_roles
    if time.monotonic() - _BROWSERS[0] > 30:
        _BROWSERS[:] = [time.monotonic(), browser_roles.installed()]
    return list(_BROWSERS[1])


def collect(data):
    """Items for the overview from a window snapshot (see settings_app.Snapshot.collect)."""
    import privacy_guard
    items = []
    client = data.get("client")
    running = bool(client is not None and client.running)
    items.append(Item("vpn", "vpn", "server", tr("Программа VPN", "VPN app"),
                      ON if running else OFF if client is not None else WARN,
                      client.name if client is not None else tr("Не найдена", "Not found"),
                      "launch_vpn" if client is not None and not running else "find_vpn" if client is None else None,
                      True))
    exe = getattr(getattr(client, "info", None), "exe", None)
    if exe:
        items.append(Item("vpn_start", "vpn", "power", tr("VPN с Windows", "VPN with Windows"),
                          ON if data.get("client_start") else OFF, "", "vpn_autostart", True))
    installed = bool(data.get("installed"))
    items.append(Item("setup", "guard", "shield", tr("Работа в фоне", "Background"),
                      ON if installed else OFF, "", "setup", True))
    strict = data.get("strict") or {}
    items.append(Item("strict", "guard", "lock", tr("Kill switch для сайтов", "The kill switch for sites"),
                      ON if strict.get("enabled") else OFF, "", "strict", True))
    firewall = data.get("firewall")
    if strict.get("enabled") and firewall:
        count, in_sync = firewall
        if count:
            items.append(Item("firewall", "guard", "wall", tr("Брандмауэр", "Firewall"),
                              ON if in_sync else WARN, "", None if in_sync else "firewall", True))
    kill = data.get("kill") or {}
    import strict_gate
    mode = strict_gate.kill_mode(strict)
    if mode == "all":
        # The system-wide block: its state is what Windows has in force, not the switch.
        status = kill.get("status")
        state, note = ((ON, tr("все программы", "all programs")) if status == "on" else
                       (WARN, tr("не подтверждено", "not confirmed")))
    elif mode == "apps":
        count = len(strict_gate.kill_apps(strict))
        state, note = ON, tr(f"программ: {count}", f"programs: {count}")
    elif strict.get("kill_all"):
        state, note = ON, tr("через Яйцегейт", "through Yaytsegate")
    else:
        state, note = OFF, ""
    items.append(Item("kill", "guard", "plug", "Kill switch", state, note,
                      "kill_all"))
    guarded = privacy_guard.settings()
    items.append(Item("guard", "browser", "globe", tr("Защита браузеров", "Browser protection"),
                      ON if guarded["browser_guard"] else OFF, "", "guard", True))
    found = browsers()
    names = {name for name, _exe in found}
    private = guarded["private_browser"]
    items.append(Item("private", "browser", "egg", tr("Приватный браузер", "Private browser"),
                      ON if private and private in names else OFF, private or "", "browsers", True))
    items.append(Item("trackers", "browser", "block", tr("Трекеры", "Trackers"),
                      ON if guarded["block_trackers"] and strict.get("enabled") else OFF, "", "trackers", True))
    items.append(Item("links", "browser", "link", tr("Чистые ссылки", "Clean links"),
                      ON if guarded["clean_links"] else OFF, "", "links"))
    items.append(Item("windows", "windows", "windows", tr("Приватность Windows", "Windows privacy"),
                      ON if guarded["windows_privacy"] else OFF, "", "windows", True))
    return items


# Fixes "Turn on all protection" may run: each turns something on and is undone by its own switch. Finding a
# VPN folder, choosing a browser or a DNS need the person's own choice and stay single buttons.
AUTOMATIC = ("launch_vpn", "vpn_autostart", "setup", "strict", "firewall", "guard", "trackers", "links",
             "windows")


def to_turn_on(items):
    """[(fix, title)] that "Turn on all protection" would do, in a safe order (background work first)."""
    found = [(item.fix, item.title) for item in items if item.state != ON and item.fix in AUTOMATIC]
    return sorted(found, key=lambda pair: AUTOMATIC.index(pair[0]))


def score(items):
    """(protected, total) over the important items."""
    important = [item for item in items if item.important]
    return sum(item.state == ON for item in important), len(important)
