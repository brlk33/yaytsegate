"""One leak check that runs every test (spec item 13) and returns honest, structured results.

run() is the single entry point behind the "Check for leaks" button. It runs on the user's action only and
gathers, in this order:
* sites    — what a site sees: VPN exit and country, time zone, WebRTC/QUIC, location, IPv6 (leak_check);
* apps     — console programs: curl, PowerShell, Python, Node.js, WSL, Git (console_leaks, TCP);
* udp      — a UDP test: a STUN request (the same mechanism WebRTC uses) tells which address UDP leaves with;
* dns      — DNS settings and encryption (dns_audit.audit) and the real resolver test (dns_audit.resolver_test);
* proxy    — the Windows system proxy;
* routes   — network adapters and default routes: is there a VPN adapter (TUN) catching every program;
* rules    — the kill switch for programs ("No VPN, no internet").
Every check is FOUND (confirmed), POSSIBLE (the setup allows a leak, none was seen), CLEAR (nothing found by
this test) or UNCHECKED (with the reason). One test passing does not prove that every connection is safe:
each check's `method` says what exactly was tested.

Outside servers contacted, and what they receive (Report.services lists those actually used):
* ipwho.is, through the VPN — the VPN server's address;
* api.ipify.org, once per console program — the address the program went out with, and its name;
* stun.cloudflare.com (UDP 3478) — the address UDP went out with and a random 12-byte request number;
* the system DNS server, then Akamai's name server — the name whoami.akamai.net and the resolver's address.
Nothing personal is sent; real addresses are shown masked and nothing is written to disk here.
"""
from dataclasses import dataclass, field
import os
import socket
import struct
import time

from i18n import tr
import net_checks
from net_checks import CLEAR, FOUND, POSSIBLE, UNCHECKED, Check

STUN_SERVER = ("stun.cloudflare.com", 3478)
STUN_COOKIE = 0x2112A442
TUN_WORDS = ("tun", "wintun", "tap", "wireguard", "v2ray", "sing-box", "singbox", "xray", "clash", "mihomo",
             "outline", "openvpn", "nekoray", "hiddify")

SERVICES = {
    "ipwho.is": ("через VPN: видит только адрес VPN-сервера", "through the VPN: sees the VPN server's address only"),
    "api.ipify.org": ("по запросу от каждой консольной программы: адрес, с которым она вышла, и её название",
                      "one request per console program: the address it went out with and its name"),
    "stun.cloudflare.com": ("UDP-запрос STUN: адрес, с которым вышел UDP, и случайный номер запроса",
                            "a STUN UDP request: the address UDP went out with and a random request number"),
    "whoami.akamai.net": ("DNS-серверу из настроек и серверу имён Akamai: имя whoami.akamai.net и адрес резолвера",
                          "the DNS server from settings and Akamai's name server: the name whoami.akamai.net and "
                          "the resolver's address"),
}


@dataclass
class Context:
    port: int | None = None
    selected: str | None = None
    strict: bool = False
    firewall: bool = False
    kill_all: bool = False
    vpn_exit: str = ""
    exit_info: dict | None = None
    exit_error: Exception | None = None
    dns_servers: list = field(default_factory=list)
    used: list = field(default_factory=list)       # services contacted


@dataclass
class Report:
    checks: list
    started: float
    finished: float
    services: list           # [(name, what it received)]
    exit_country: str = ""

    def by_group(self, group):
        return [check for check in self.checks if check.group == group]

    @property
    def state(self):
        return net_checks.worst(self.checks)

    @property
    def counts(self):
        return net_checks.counts(self.checks)

    def legacy_items(self):
        """(state, title, detail, fix) rows for the current dialog and privacy_audit.remember_leaks."""
        return [check.legacy() for check in self.checks]


# ------------------------------------------------------------------ the VPN's exit


def _exit(ctx, fetch):
    if not ctx.port:
        return
    try:
        ctx.used.append("ipwho.is")
        ctx.exit_info = fetch(ctx.port)
        ctx.vpn_exit = str(ctx.exit_info.get("ip") or "")
    except (OSError, ValueError) as error:
        ctx.exit_error = error


def _cached_exit(ctx):
    def fetch(_port):
        if ctx.exit_error:
            raise ctx.exit_error
        if ctx.exit_info is None:
            raise OSError(tr("VPN не отвечает", "The VPN does not answer"))
        return ctx.exit_info
    return fetch


# ------------------------------------------------------------------ parts

LEGACY_STATE = {"ok": CLEAR, "warn": POSSIBLE, "bad": FOUND}


def part_sites(ctx):
    import leak_check
    rows = leak_check.run(ctx.port, ctx.selected, strict=ctx.strict, firewall=ctx.firewall, fetch=_cached_exit(ctx))
    method = tr("Адрес и страну выхода сообщил ipwho.is через VPN; остальное — по настройкам браузеров, Windows "
                "и пробному соединению по IPv6.", "The exit address and country came from ipwho.is through the "
                "VPN; the rest from browser and Windows settings and a trial IPv6 connection.")
    checks = []
    for index, (state, title, detail, fix) in enumerate(rows):
        key = {"guard": "browser", "strict": "strict", "windows": "windows"}.get(fix or "", "")
        if not key and fix and fix.startswith("zone:"):
            key = "zone"
        checks.append(Check(f"sites.{index}" + (f".{key}" if key else ""), "sites", LEGACY_STATE.get(state, UNCHECKED),
                            title, detail or "", method, sent=tr(*SERVICES["ipwho.is"]) if index == 0 and ctx.port
                            else "", fix=fix))
    return checks


def part_apps(ctx):
    import console_leaks
    if not ctx.vpn_exit:
        return [Check("apps", "apps", UNCHECKED, tr("Консольные программы не проверены", "Console programs not checked"),
                      tr("Адрес VPN неизвестен — не с чем сравнить ответы программ.",
                         "The VPN address is unknown — nothing to compare the programs' answers with."))]
    ctx.used.append("api.ipify.org")
    results = console_leaks.check(ctx.vpn_exit)
    state_of = {"vpn": CLEAR, "leak": FOUND, "proxy-only": CLEAR, "error": UNCHECKED, "missing": None,
                "offline": CLEAR if ctx.kill_all else UNCHECKED}
    checks = []
    for result, row in zip([r for r in results if r.state != "missing"], console_leaks.items(results, kill_on=ctx.kill_all)):
        state = state_of.get(result.state)
        if result.state == "proxy-only" and not result.note and not ctx.kill_all:
            state = POSSIBLE
        checks.append(Check("apps." + result.tool.casefold().replace(".", ""), "apps", state, row[1], row[2],
                            tr("Программа сама спросила api.ipify.org свой адрес (TCP, HTTPS); ответ сравнён с "
                               "адресом VPN.", "The program asked api.ipify.org for its address (TCP, HTTPS); the "
                               "answer was compared with the VPN address.") if result.tool != "Git" else
                            tr("Прочитаны настройки прокси Git.", "Git's proxy settings were read."),
                            tr(*SERVICES["api.ipify.org"]) if result.tool != "Git" else "", fix=row[3],
                            data={"tool": result.tool, "result": result.state, "address": result.address}))
    return checks


def stun_request(transaction):
    return struct.pack("!HHI", 0x0001, 0, STUN_COOKIE) + transaction


def stun_parse(packet, transaction):
    """The address from a STUN binding response (XOR-MAPPED-ADDRESS, else MAPPED-ADDRESS), or ""."""
    if len(packet) < 20:
        return ""
    kind, length, cookie = struct.unpack("!HHI", packet[:8])
    if kind != 0x0101 or cookie != STUN_COOKIE or packet[8:20] != transaction:
        return ""
    position, end, plain = 20, min(len(packet), 20 + length), ""
    while position + 4 <= end:
        attribute, size = struct.unpack("!HH", packet[position:position + 4])
        value = packet[position + 4:position + 4 + size]
        if attribute in (0x0020, 0x0001) and len(value) >= 8:
            family = value[1]
            raw = value[4:8] if family == 1 else value[4:20]
            if attribute == 0x0020:
                key = struct.pack("!I", STUN_COOKIE) + (transaction if family == 2 else b"")
                raw = bytes(a ^ b for a, b in zip(raw, key))
            try:
                address = socket.inet_ntop(socket.AF_INET if family == 1 else socket.AF_INET6, raw)
            except (OSError, ValueError):
                address = ""
            if attribute == 0x0020 and address:
                return address
            plain = plain or address
        position += 4 + size + (-size % 4)
    return plain


def stun_probe(server=STUN_SERVER, *, timeout=3.0, tries=2, make_socket=socket.socket, resolve=socket.getaddrinfo):
    """The public address UDP leaves this computer with, or "" when no answer came."""
    try:
        target = resolve(server[0], server[1], socket.AF_INET, socket.SOCK_DGRAM)[0][4]
    except (OSError, IndexError, UnicodeError):
        return ""
    transaction = os.urandom(12)
    with make_socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        for _ in range(tries):
            try:
                sock.sendto(stun_request(transaction), target)
                packet, _peer = sock.recvfrom(2048)
            except OSError:
                continue
            address = stun_parse(packet, transaction)
            if address:
                return address
    return ""


def part_udp(ctx, probe=None):
    method = tr("Программа отправила UDP-запрос STUN (так работают звонки WebRTC и игры) напрямую, без прокси; "
                "сервер ответил, с каким адресом пришёл UDP. Проверен один путь UDP, не каждая программа.",
                "A STUN UDP request (how WebRTC calls and games work) was sent directly, without a proxy; the server "
                "answered which address the UDP came from. One UDP path was tested, not every program.")
    ctx.used.append("stun.cloudflare.com")
    sent = tr(*SERVICES["stun.cloudflare.com"])
    address = (probe or stun_probe)()
    if not address:
        if ctx.kill_all:
            return [Check("udp.stun", "udp", CLEAR, tr("UDP мимо VPN не выходит", "UDP does not get out around the VPN"),
                          tr("Ответа нет: блокировка «Для всех программ» не выпускает UDP.",
                             "No answer: the “For all programs” block stops UDP."), method, sent)]
        return [Check("udp.stun", "udp", UNCHECKED, tr("UDP не проверен", "UDP not checked"),
                      tr("Ответа нет: UDP закрыт сетью, брандмауэром или сервер недоступен. Утечку это не исключает "
                         "для других адресов.", "No answer: UDP is closed by the network or firewall, or the server is "
                                                 "down. That does not rule out a leak to other addresses."),
                      method, sent)]
    data = {"address": net_checks.mask(address)}
    if ctx.vpn_exit and address == ctx.vpn_exit:
        return [Check("udp.stun", "udp", CLEAR, tr("UDP идёт через VPN", "UDP goes through the VPN"),
                      tr("UDP вышел с адресом VPN — вероятно, работает режим TUN.",
                         "UDP went out with the VPN's address — TUN mode is probably on."), method, sent, data=data)]
    if not ctx.vpn_exit:
        return [Check("udp.stun", "udp", POSSIBLE, tr("UDP выходит напрямую", "UDP goes out directly"),
                      tr(f"UDP вышел с адресом {data['address']}. Адрес VPN неизвестен, сравнить не с чем.",
                         f"UDP went out with {data['address']}. The VPN address is unknown, nothing to compare with."),
                      method, sent, fix="strict", data=data)]
    return [Check("udp.stun", "udp", FOUND, tr("UDP идёт мимо VPN", "UDP goes around the VPN"),
                  tr(f"UDP вышел с адресом {data['address']}, а не с адресом VPN. Звонки, игры и QUIC в программах "
                     "без защиты могут раскрыть настоящий адрес. Закрыть: «Без VPN — без интернета» → «Для всех "
                     "программ» или режим TUN.",
                     f"UDP went out with {data['address']}, not the VPN's address. Calls, games and QUIC in "
                     "unprotected programs can reveal the real address. To close it: “No VPN, no internet” → “For "
                     "all programs”, or TUN mode."), method, sent, fix="strict", data=data)]


def part_dns(ctx):
    import dns_audit
    checks = dns_audit.audit()
    for check in checks:
        for adapter in (check.data or {}).get("adapters", []):
            ctx.dns_servers.extend(server["address"] for server in adapter["servers"])
    ctx.used.append("whoami.akamai.net")
    checks.append(dns_audit.resolver_test(ctx.vpn_exit, servers=ctx.dns_servers))
    return checks


def part_proxy(ctx, read=None):
    method = tr("Прочитаны настройки прокси Windows.", "Read Windows proxy settings.")
    if read is None:
        import strict_gate
        read = strict_gate.read_proxy
    try:
        enabled, server, _override = read()
    except OSError:
        return [Check("proxy.system", "proxy", UNCHECKED, tr("Системный прокси не проверен", "System proxy not checked"),
                      "", method)]
    local = server.startswith(("127.", "localhost", "[::1]", "::1"))
    if enabled and local:
        return [Check("proxy.system", "proxy", CLEAR, tr("Системный прокси ведёт в VPN", "The system proxy leads to the VPN"),
                      tr(f"Программы, которые слушают настройки Windows, идут через {server}.",
                         f"Programs that follow Windows settings go through {server}."), method)]
    if enabled:
        return [Check("proxy.system", "proxy", POSSIBLE, tr("Системный прокси — внешний узел", "The system proxy is an outside host"),
                      tr(f"Трафик программ идёт через {server}. Если адрес незнаком — выключи прокси в «Параметрах».",
                         f"App traffic goes through {server}. If you do not know it, turn the proxy off in Settings."),
                      method, advice=tr("«Параметры» → «Сеть и Интернет» → «Прокси».",
                                                     "Settings → Network & internet → Proxy."),
                      data={"open_uri": "ms-settings:network-proxy"})]
    return [Check("proxy.system", "proxy", POSSIBLE, tr("Системный прокси выключен", "The system proxy is off"),
                  tr("Программы, которые сами не знают о VPN, выходят напрямую — если нет режима TUN или блокировки "
                     "«Для всех программ».", "Programs that do not know about the VPN go direct — unless TUN mode or "
                     "the “For all programs” block is on."), method, fix="strict")]


def part_routes(ctx, adapters=None, routes=None):
    import privacy_audit
    method = tr("Прочитаны работающие сетевые адаптеры и маршруты по умолчанию.",
                "Read the active network adapters and default routes.")
    adapters = privacy_audit.adapters() if adapters is None else adapters
    routes = privacy_audit.default_routes() if routes is None else routes
    if not adapters:
        return [Check("routes.tun", "routes", UNCHECKED, tr("Адаптеры не прочитаны", "Adapters could not be read"), "",
                      method)]
    tunnels = [name for name in adapters if any(word in name.casefold() for word in TUN_WORDS)]
    data = {"adapters": adapters, "routes": routes, "tunnels": tunnels}
    if tunnels:
        return [Check("routes.tun", "routes", CLEAR, tr("Есть адаптер VPN (TUN)", "A VPN adapter (TUN) is up"),
                      tr(f"{', '.join(tunnels)}: весь трафик программ может идти через VPN. Маршрутов по умолчанию: "
                         f"{len(routes)}.", f"{', '.join(tunnels)}: all program traffic can go through the VPN. Default "
                                            f"routes: {len(routes)}."), method, data=data)]
    return [Check("routes.tun", "routes", POSSIBLE, tr("VPN работает только как прокси", "The VPN works as a proxy only"),
                  tr("Адаптера VPN нет: через VPN идут только программы, настроенные на прокси. Остальные (раздельное "
                     "туннелирование) выходят напрямую.", "There is no VPN adapter: only programs set to the proxy use "
                     "the VPN. Others (split tunnelling) go direct."), method, fix="strict", data=data)]


def part_rules(ctx):
    method = tr("Прочитаны настройки защиты Яйцегейта.", "Read Yaytsegate's protection settings.")
    if ctx.kill_all:
        return [Check("rules.kill", "rules", CLEAR, tr("Без VPN программы без интернета", "Without the VPN programs have no internet"),
                      tr("Блокировка «Для всех программ» включена.", "The “For all programs” block is on."), method)]
    if ctx.strict:
        return [Check("rules.kill", "rules", POSSIBLE, tr("Защищены только программы из правил",
                                                          "Only rule programs are protected"),
                      tr("Усиленная защита держит программы из списка в VPN; остальные выходят как обычно.",
                         "Enhanced protection keeps listed programs in the VPN; the others go out as usual."), method, fix="strict")]
    return [Check("rules.kill", "rules", POSSIBLE, tr("Блокировка без VPN выключена", "The no-VPN block is off"),
                  tr("Если VPN упадёт, программы продолжат работать напрямую.",
                     "If the VPN drops, programs keep working directly."), method, fix="strict")]


PARTS = (("sites", part_sites), ("apps", part_apps), ("udp", part_udp), ("dns", part_dns), ("proxy", part_proxy),
         ("routes", part_routes), ("rules", part_rules))


def protection_settings():
    try:
        import strict_gate
        data = strict_gate.settings()
        return bool(data.get("enabled")), bool(data.get("kill_all"))
    except Exception:
        return False, False


def run(port=None, *, selected=None, strict=None, firewall=False, kill_all=None, parts=None, progress=None,
        cancel=None, fetch=None):
    """Run every leak test. port: the VPN client's local proxy port (updates.vpn_port()), None when the VPN is off.
    parts: names from PARTS to run (default all). progress(name, index, total) is called before each part;
    cancel() -> True stops after the current part (the rest become UNCHECKED). Returns a Report."""
    started = time.time()
    if strict is None or kill_all is None:
        saved_strict, saved_kill = protection_settings()
        strict = saved_strict if strict is None else strict
        kill_all = saved_kill if kill_all is None else kill_all
    ctx = Context(port=port, selected=selected, strict=strict, firewall=firewall, kill_all=kill_all)
    if fetch is None:
        import leak_check
        fetch = leak_check.exit_info
    wanted = [(name, call) for name, call in PARTS if parts is None or name in parts]
    if any(name in ("sites", "apps", "udp", "dns") for name, _call in wanted):
        _exit(ctx, fetch)
    checks = []
    for index, (name, call) in enumerate(wanted):
        if cancel and cancel():
            checks.append(Check(name, name, UNCHECKED, tr("Проверка остановлена", "The check was stopped"), ""))
            continue
        if progress:
            progress(name, index, len(wanted))
        try:
            checks.extend(call(ctx))
        except Exception as error:   # one broken part must not hide the others
            checks.append(Check(name, name, UNCHECKED, tr("Часть проверки не выполнилась", "Part of the check failed"),
                                f"{type(error).__name__}: {error}"))
    used = list(dict.fromkeys(ctx.used))
    return Report(checks, started, time.time(), [(service, tr(*SERVICES[service])) for service in used],
                  str((ctx.exit_info or {}).get("country") or ""))


def explain():
    """What the check does and what outside servers receive — for the window, before the run."""
    return tr("Проверка запускает несколько тестов: что видят сайты, выходят ли консольные программы и UDP мимо VPN, "
              "какой DNS работает на самом деле, системный прокси, адаптеры и блокировку. Каждый тест проверяет "
              "только свой путь — «не найдено» не значит, что безопасны все соединения. Внешние серверы получат: ",
              "The check runs several tests: what sites see, whether console programs and UDP go around the VPN, "
              "which DNS really works, the system proxy, adapters and the block. Each test checks only its own path — "
              "“not found” does not mean every connection is safe. Outside servers receive: ") + \
        "; ".join(f"{name} — {tr(*text)}" for name, text in SERVICES.items()) + "."
