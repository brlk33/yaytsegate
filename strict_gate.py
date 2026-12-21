"""Strict mode: a local gate in front of the proxy client.

The Windows system proxy points to this gate. For every connection the gate decides:

* the site or app has a rule → it goes only through the client's local proxy, and only while the
  rule's server is active. The gate switches the server itself and holds the connection until the
  switch is confirmed. If the VPN is down or the switch fails, the connection is refused, so the
  site behaves as if there were no internet;
* the app is served by a neighbouring tool the user keeps ("coexist") → straight out;
* anything else → through the VPN while it works, otherwise straight out (or refused when the
  user asked for a full kill switch).

Open tunnels of a rule are closed as soon as its server stops being active.
"""
from dataclasses import dataclass
import os
from pathlib import Path
import select
import socket
import threading

ZONED = threading.local()   # set per connection: the client is a browser on the VPN zone
import time
from urllib.parse import urlsplit
import winreg

import automatic
import gate
from i18n import tr

STATE = gate.ENV / "strict.json"
DEFAULT_PORT = 10850
HEAD_LIMIT = 64 * 1024
FAMILIES = {
    "youtube.com": ("youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com", "youtube-nocookie.com",
                    "youtubei.googleapis.com", "youtube.googleapis.com", "yt.be"),
    "instagram.com": ("cdninstagram.com", "fbcdn.net", "igcdn.com"),
    "facebook.com": ("fbcdn.net", "fb.com", "facebook.net", "fbsbx.com"),
    "x.com": ("twitter.com", "twimg.com", "t.co"),
    "twitter.com": ("x.com", "twimg.com", "t.co"),
    "discord.com": ("discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com"),
    "chatgpt.com": ("openai.com", "oaistatic.com", "oaiusercontent.com", "chat.openai.com"),
    "openai.com": ("chatgpt.com", "oaistatic.com", "oaiusercontent.com"),
    "claude.ai": ("anthropic.com", "claudeusercontent.com", "claude.com"),
    "netflix.com": ("nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"),
    "tiktok.com": ("tiktokcdn.com", "tiktokv.com", "ttwstatic.com", "byteoversea.com", "ibytedtos.com"),
    "spotify.com": ("scdn.co", "spotifycdn.com", "spotify.net"),
    "twitch.tv": ("ttvnw.net", "jtvnw.net", "twitchcdn.net"),
    "linkedin.com": ("licdn.com",),
    "soundcloud.com": ("sndcdn.com",),
    "medium.com": ("medium.org",),
    "notion.so": ("notion.site", "notion.com"),
    "figma.com": ("figma.net",),
    "gemini.google.com": ("bard.google.com",),
}
BLOCK_PAGE = """<!doctype html><meta charset="utf-8"><title>Яйцегейт</title>
<body style="font:16px system-ui;background:#171614;color:#f1ede6;display:grid;place-items:center;height:90vh">
<div style="max-width:460px;text-align:center"><div style="font-size:54px">🥚</div>
<h2>Яйцегейт закрыл доступ</h2><p style="color:#b9b2a7">{reason}</p></div></body>"""


# ------------------------------------------------------------------ state

def settings():
    try:
        data = automatic.read_json(STATE)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def update(**changes):
    data = settings()
    data.update(changes)
    automatic.write_json(STATE, data)
    return data


def enabled():
    return settings().get("enabled") is True


def kill_mode(data=None):
    """The kill switch: "off", "all" (only the VPN app reaches the internet) or "apps" (only the chosen programs are
    held). It is its own switch. Settings from before 1.19 have no kill_mode: there it took three switches."""
    data = settings() if data is None else data
    if not data.get("kill_firewall"):
        return "off"
    if "kill_mode" in data:
        return "apps" if data["kill_mode"] == "apps" else "all"
    return "all" if data.get("enabled") and data.get("kill_all") else "off"


def kill_apps(data=None):
    """[{"name", "exe"}] the person chose for the kill switch, whether it is on or not."""
    items = (settings() if data is None else data).get("kill_apps")
    return [item for item in items if isinstance(item, dict) and isinstance(item.get("exe"), str)
            and isinstance(item.get("name"), str)] if isinstance(items, list) else []


def no_direct(data=None):
    """Nothing may go out around the VPN while it is down."""
    data = settings() if data is None else data
    return bool(data.get("kill_all")) or kill_mode(data) == "all"


def held(exe, data=None):
    """This program is on the kill switch's own list and the list is in force."""
    import os
    data = settings() if data is None else data
    return bool(exe) and kill_mode(data) == "apps" and any(
        os.path.normcase(item["exe"]) == os.path.normcase(str(exe)) for item in kill_apps(data))


def upstream_hint():
    data = settings()
    if data.get("enabled") and data.get("claimed") and isinstance(data.get("upstream"), int):
        return data["upstream"]
    return None


# ------------------------------------------------------------------ registry

INET = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def read_proxy():
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET) as key:
        values = {}
        for name, default in (("ProxyEnable", 0), ("ProxyServer", ""), ("ProxyOverride", "")):
            try:
                values[name] = winreg.QueryValueEx(key, name)[0]
            except OSError:
                values[name] = default
    return int(values["ProxyEnable"] or 0), str(values["ProxyServer"] or ""), str(values["ProxyOverride"] or "")


def write_proxy(enable, server, override):
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, int(enable))
        winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, server)
        winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, override)
    try:
        import ctypes
        wininet = ctypes.WinDLL("wininet")
        wininet.InternetSetOptionW(None, 39, None, 0)  # settings changed
        wininet.InternetSetOptionW(None, 37, None, 0)  # refresh
    except OSError:
        pass


def local_port(server):
    for part in server.split(";"):
        value = part.split("=", 1)[-1].strip()
        host, _, port = value.rpartition(":")
        if host.casefold() in ("127.0.0.1", "localhost", "[::1]") and port.isdigit():
            return int(port)
    return None


# ------------------------------------------------------------------ decisions

@dataclass(frozen=True)
class Decision:
    action: str  # "vpn", "direct" or "block"
    reason: str = ""
    rule: object = None
    tracker: bool = False


def site_domains(rule):
    import routing_rules
    host = routing_rules.site_domain(rule.target)
    domains = {host}
    if getattr(rule, "route", "vpn") == "direct":
        return domains
    for root, related in FAMILIES.items():
        if host == root or host.endswith("." + root):
            domains |= set(related)
    return domains


def matches(host, domains):
    import routing_rules
    host = routing_rules.canonical_host(host)
    return any(host == item or host.endswith("." + item) for item in domains)


def site_rule(host, rules):
    """Same priority as the native gateway. VPN beats direct, then the most specific site wins."""
    import routing_rules
    host = routing_rules.canonical_host(host)
    rules = list(rules)

    def priority(rule):
        own = routing_rules.site_domain(rule.target)
        return getattr(rule, "route", "vpn") != "direct", len(own) if matches(host, {own}) else 0
    match = max((rule for rule in rules if rule.kind == "site" and matches(host, site_domains(rule))),
                key=priority, default=None)
    if not match and host in {"ir.ozone.ru", "cdn.ozone.ru", "cdn1.ozone.ru"}:
        shop = site_rule("ozon.ru", rules)
        if shop and shop.route == "direct":
            return shop
    return match


class Policy:
    """Decides where each connection goes. All collaborators are replaceable for tests."""

    def __init__(self, *, client=None, rules=None, bypass=None, prepare=None, approvals=None, port_alive=None):
        import clients
        import global_mode
        import neighbors
        import routing_rules
        self.client = client or (lambda: clients.active(clients.discover(30.0)))   # VPN apps rarely change
        self.rules = rules or routing_rules.load
        self.bypass = bypass or neighbors.bypass_apps
        self.prepare = prepare or global_mode.prepare
        self.approvals = approvals or (lambda: automatic.preferences()[0])
        self.port_alive = port_alive or alive
        self.lock = threading.Lock()
        self.cache = {}
        self.last_switch = (0.0, None)

    def cached(self, name, seconds, produce):
        value, stamp = self.cache.get(name, (None, None))
        if stamp is None or time.monotonic() - stamp > seconds:
            value = produce()
            self.cache[name] = (value, time.monotonic())
        return value

    def forget(self, *names):
        for name in names:
            self.cache.pop(name, None)

    def upstream(self):
        def find():
            try:
                port = self.client().proxy_port()
            except Exception:
                return None
            return port if isinstance(port, int) and self.port_alive(port) else None
        return find()

    def selected(self):
        def read():
            try:
                client = self.client()
                return client.selected() if client.running else None
            except Exception:
                return None
        return read()

    def rule_for(self, host, exe, rules=None):
        rules = list(self.rules()) if rules is None else rules
        # A site keeps its rule whichever program opens it; then the program's own rule.
        site = site_rule(host, rules)
        if site:
            return site
        for rule in rules:
            if rule.kind == "app" and exe and os.path.normcase(rule.target) == os.path.normcase(exe):
                return rule
        return None

    def risky(self, rule, host, name):
        """A rule site in a browser with a leak risk: the tray moves Windows' clock to the VPN country."""
        import browser_roles
        import risk_check
        if rule.kind != "site" or name not in browser_roles.BROWSER_EXES or getattr(ZONED, "value", False):
            return None
        if not self.cached("warn", 5.0, warn_enabled):
            return None
        risk = risk_check.blocking(rule)
        if not risk:
            return None
        risk_check.warn(host, rule, risk)   # the tray moves the clock to the VPN country; the site is not held
        return None

    def not_private(self, rule, host, exe):
        """A private-only site asked for by an ordinary browser: refused without interrupting the desktop."""
        import browser_roles
        if Path(exe).name.casefold() not in browser_roles.BROWSER_EXES:
            return None
        if rule.kind != "site":
            return None
        private = (self.cached("private", 300.0, browser_roles.private_exe) if getattr(rule, "private_only", False)
                   else rule.browser)
        if not private or same_program(private, exe):
            return None
        # A proxy connection is not evidence that the user opened a tab.
        return Decision("block", tr(f"«{rule.name}» открывается только в {Path(private).stem}. Так выбрано в "
                                    f"карточке сайта.",
                                    f"“{rule.name}” opens only in {Path(private).stem}. That's set in the site's "
                                    f"card."), rule)

    def profile(self, rule):
        import global_mode
        return global_mode.rule_profile(rule, self.approvals())

    def satisfied(self, rule):
        import global_mode
        if not global_mode.satisfied(self.selected(), self.profile(rule), self.approvals()):
            return False
        global_mode.remember(rule, self.selected())  # "keep the server": the first fitting server becomes its own
        return True

    def decide(self, host, exe=None):
        try:
            decision = self.choose(host, exe)
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            return Decision("block", tr("Не удалось проверить правила.", "Cannot verify rules."))
        if decision.action == "direct":
            state = settings()
            if no_direct(state) or held(exe, state) or (not exe and kill_mode(state) == "apps"):
                return Decision("block", tr("Kill switch запрещает прямое соединение.",
                                            "The kill switch forbids a direct connection."))
        return decision

    def choose(self, host, exe=None):
        import neighbors
        name = Path(exe).name.casefold() if exe else ""
        import firewall
        denied = {os.path.normcase(path) for path in firewall.blocked()}
        path = os.path.normcase(exe or "")
        rules = list(self.rules())
        apps = {os.path.normcase(r.target): r for r in rules if r.kind == "app"}
        if not exe and (denied or apps):
            return Decision("block", tr("Не удалось определить программу.", "Unknown application."))
        if path in denied:
            return Decision("block", tr("Доступ программе запрещён.", "Application blocked."))
        rule = self.rule_for(host, exe, rules)
        app = apps.get(path)
        if app and rule.kind == "site" and (rule.route, rule.profile, rule.keep_server) != (app.route, app.profile, app.keep_server):
            return Decision("block", tr("Конфликт маршрутов сайта и программы.", "Site and app routes conflict."))
        if rule is None and name and neighbors.bypassed(exe, self.cached("bypass", 5.0, lambda: set(self.bypass()))):
            return Decision("direct")
        if rule is not None and name and (getattr(rule, "private_only", False) or getattr(rule, "browser", None)):
            refusal = self.not_private(rule, host, exe)
            if refusal:
                return refusal
        if rule is None and self.cached("trackers", 3.0, trackers_blocked):
            import privacy_guard
            if privacy_guard.is_tracker(host):
                return Decision("block", tr("Это адрес рекламы или слежки. Яйцегейт его закрыл.", "This is an ad or tracking address. Yaytsegate closed it."), tracker=True)
        if rule is not None and getattr(rule, "route", "vpn") == "direct":
            return Decision("direct", rule=rule)
        upstream = self.upstream()
        if rule is None:
            if upstream:
                return Decision("vpn")
            if no_direct():
                return Decision("block", tr("VPN не работает, а kill switch закрывает интернет без него. Запустите VPN.",
                                            "The VPN is down, and the kill switch closes the internet without it. "
                                            "Start the VPN."))
            return Decision("direct")
        if not upstream:
            return Decision("block", tr(f"«{rule.name}» открывается только через VPN, а он не работает. Запустите VPN.",
                                        f"“{rule.name}” opens only through the VPN, and it's down. Start the VPN."), rule)
        refusal = self.risky(rule, host, name)
        if refusal:
            return refusal
        if self.satisfied(rule):
            return Decision("vpn", rule=rule)
        # v2rayN's shared server is never switched for a rule: that cut every other program's connections.
        # The rule stays, its traffic is held (never direct) and the limit is shown.
        return Decision("block", tr(
            f"Для «{rule.name}» выбран другой сервер. Переключите сервер в v2rayN или выберите в карточке сайта тот, "
            f"который работает сейчас.",
            f"“{rule.name}” is set to another server. Switch the server in v2rayN, or choose the current one in the "
            f"site's card."), rule)



def same_program(wanted, running):
    """The same browser, also when it was started through a launcher next to its real exe."""
    canonical = lambda path: os.path.normcase(os.path.realpath(path))
    a, b = canonical(wanted), canonical(running)
    if a == b:
        return True
    folder = os.path.dirname(a)
    shared = {"program files", "program files (x86)", "programs", "local", "roaming", "appdata", "users", "windows"}
    return (folder.count(os.sep) >= 2 and os.path.basename(folder) not in shared
            and b.startswith(folder + os.sep))


def warn_enabled():
    import privacy_guard
    return privacy_guard.settings()["warn_risks"]


def trackers_blocked():
    import privacy_guard
    return privacy_guard.settings()["block_trackers"]


def alive(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=.4):
            return True
    except OSError:
        return False


# ------------------------------------------------------------------ the gate

def read_head(connection):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = connection.recv(8192)
        if not chunk:
            return None, b""
        data += chunk
        if len(data) > HEAD_LIMIT:
            return None, b""
    head, _, rest = data.partition(b"\r\n\r\n")
    return head.decode("latin-1"), rest


def pipe(left, right):
    sockets = [left, right]
    try:
        while True:
            readable, _, broken = select.select(sockets, [], sockets, 30)
            if broken:
                return
            if not readable:
                continue
            for source in readable:
                data = source.recv(65536)
                if not data:
                    return
                (right if source is left else left).sendall(data)
    except (OSError, ValueError):
        return


def close(*items):
    for item in items:
        try:
            item.close()
        except OSError:
            pass


class Gate:
    def __init__(self, policy, port=DEFAULT_PORT, *, owner=None):
        self.policy = policy
        self.owner = owner or self.find_owner
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.listener.bind(("127.0.0.1", port))
        except OSError:
            self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(256)
        self.port = self.listener.getsockname()[1]
        self.tunnels = {}
        self.guard = threading.Lock()
        self.running = True
        self.counts = {"vpn": 0, "direct": 0, "block": 0, "trackers": 0}
        self.last_block = ""
        threading.Thread(target=self.serve, daemon=True, name="strict-gate").start()

    def find_owner(self, peer):
        try:
            pid = gate.connection_owner(peer, ("127.0.0.1", self.port))
            ZONED.value = False
            if pid:
                import zone_browser
                ZONED.value = zone_browser.controlled(pid)
            return str(gate.process_details(pid)[0]) if pid else None
        except (OSError, gate.Closed):
            return None

    def serve(self):
        while self.running:
            try:
                connection, peer = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(connection, peer), daemon=True).start()

    def stop(self):
        self.running = False
        close(self.listener)
        with self.guard:
            for sockets in self.tunnels.values():
                close(*sockets)
            self.tunnels.clear()

    def drop_unsatisfied(self):
        """Close open tunnels whose rule no longer has its server active."""
        with self.guard:
            rules = [rule for rule in self.tunnels if rule is not None]
        for rule in rules:
            if not self.policy.satisfied(rule) or not self.policy.upstream():
                with self.guard:
                    close(*self.tunnels.pop(rule, set()))

    def track(self, rule, *sockets):
        with self.guard:
            self.tunnels.setdefault(rule, set()).update(sockets)

    def untrack(self, rule, *sockets):
        with self.guard:
            bucket = self.tunnels.get(rule)
            if bucket:
                bucket.difference_update(sockets)
                if not bucket:
                    self.tunnels.pop(rule, None)

    def handle(self, client, peer):
        upstream = None
        decision = None
        try:
            client.settimeout(20)
            head, rest = read_head(client)
            if not head:
                return
            lines = head.split("\r\n")
            method, target, _version = (lines[0].split(" ") + ["", ""])[:3]
            connect = method.upper() == "CONNECT"
            if connect:
                host, _, port = target.rpartition(":")
                host, port = host.strip("[]"), int(port or 443)
            else:
                parts = urlsplit(target)
                if parts.scheme != "http" or not parts.hostname:
                    client.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    return
                host, port = parts.hostname, parts.port or 80
            decision = self.policy.decide(host, self.owner(peer))
            self.counts[decision.action] += 1
            if decision.tracker:
                self.counts["trackers"] += 1
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                return
            if decision.action == "block":
                self.last_block = tr("Соединение заблокировано.", "Connection blocked.")
                body = BLOCK_PAGE.format(reason=decision.reason).encode("utf-8")
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\n"
                               b"Connection: close\r\nContent-Length: " + str(len(body)).encode() +
                               b"\r\n\r\n" + body)
                return
            headers = [line for line in lines[1:] if line and not line.casefold().startswith(
                ("proxy-connection:", "connection:", "keep-alive:"))]
            if decision.action == "vpn":
                upstream = socket.create_connection(("127.0.0.1", self.policy.upstream()), timeout=10)
                if connect:
                    endpoint = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
                    upstream.sendall(f"CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\n".encode())
                    reply, extra = read_head(upstream)
                    if not reply or reply.split(" ")[1:2] != ["200"]:
                        client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                        return
                    client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n" + extra)
                else:
                    upstream.sendall(f"{method} {target} HTTP/1.1\r\n".encode("latin-1") +
                                     "\r\n".join([*headers, "Connection: close"]).encode("latin-1") +
                                     b"\r\n\r\n")
            else:
                upstream = socket.create_connection((host, port), timeout=10)
                if connect:
                    client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                else:
                    parts = urlsplit(target)
                    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
                    upstream.sendall(f"{method} {path} HTTP/1.1\r\n".encode("latin-1") +
                                     "\r\n".join([*headers, "Connection: close"]).encode("latin-1") +
                                     b"\r\n\r\n")
            if rest:
                upstream.sendall(rest)
            client.settimeout(None)
            upstream.settimeout(None)
            self.track(decision.rule, client, upstream)
            pipe(client, upstream)
        except (OSError, ValueError, IndexError):
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
        finally:
            if decision is not None and upstream is not None:
                self.untrack(decision.rule, client, upstream)
            close(client, *(item for item in (upstream,) if item))


# ------------------------------------------------------------------ keeper (runs in the background worker)

class Keeper:
    """Starts the gate, keeps the system proxy pointed at it and restores everything when disabled."""

    def __init__(self, *, policy=None, registry=(None, None), scan=None):
        self.gate = None
        self.policy = policy
        self.read, self.write = registry[0] or read_proxy, registry[1] or write_proxy
        self.scan = scan
        self.issue = ""
        self.yielded = ""
        self.checked = 0.0
        self.found = []

    def neighbours(self):
        if time.monotonic() - self.checked > 10:
            import neighbors
            self.found = (self.scan or neighbors.scan)()
            self.checked = time.monotonic()
        return self.found

    def tick(self):
        state = settings()
        if not state.get("enabled"):
            if self.gate or state.get("claimed"):
                self.release(state)
            self.issue = ""
            return
        if self.gate is None:
            self.gate = Gate(self.policy or Policy(), int(state.get("port") or DEFAULT_PORT))
            if state.get("port") != self.gate.port:
                state = update(port=self.gate.port)
        ours = f"127.0.0.1:{self.gate.port}"
        enable, server, override = self.read()
        self.yielded = ""
        if not (enable == 1 and server == ours):
            port = local_port(server) if enable == 1 else None
            holder = self.holder(port) if port else None
            if holder is not None:
                self.yielded = holder
            else:
                if not state.get("claimed"):
                    state = update(saved={"enable": enable, "server": server, "override": override})
                if port and port != self.gate.port:
                    state = update(upstream=port)
                if "<local>" not in override:
                    override = ";".join(item for item in (override, "localhost;127.*;<local>") if item)
                self.write(1, ours, override)
                state = update(claimed=True)
        self.gate.drop_unsatisfied()
        self.issue = tr(f"Kill switch для сайтов не работает: прокси Windows занял {self.yielded}. Закройте эту программу.",
                        f"The kill switch for sites isn't working: {self.yielded} took the Windows proxy. Close that "
                        f"program.") if self.yielded else ""

    def holder(self, port):
        """Name of a neighbouring tool that owns the proxy port and should be left alone."""
        import neighbors
        try:
            pid = next((row.pid for row in gate.tcp_table()
                        if row.state == 2 and gate.local_side(row)[1] == port), None)
        except (OSError, gate.Closed):
            return None
        if pid is None:
            return None
        tool = neighbors.owner_tool(pid, self.neighbours())
        if tool and neighbors.mode(tool.key) == "coexist":
            return tool.name
        return None

    def release(self, state):
        if self.gate:
            self.gate.stop()
            self.gate = None
        saved = state.get("saved") or {}
        if state.get("claimed"):
            try:
                enable, server, _override = self.read()
                if enable == 1 and server == f"127.0.0.1:{state.get('port')}":
                    self.write(saved.get("enable", 0), saved.get("server", ""), saved.get("override", ""))
            finally:
                update(claimed=False, saved=None)

    def snapshot(self):
        if not self.gate:
            return {"enabled": False}
        return {"enabled": True, "port": self.gate.port, "upstream": self.gate.policy.upstream(),
                "yielded": self.yielded, "counts": dict(self.gate.counts), "last_block": self.gate.last_block}
