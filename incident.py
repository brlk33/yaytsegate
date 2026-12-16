"""A crash report that is safe to paste anywhere, Claude included.

Events are recorded from an allow-list only: a component, an action, a result, a normalized code and a few
technical states, each from a fixed vocabulary. Free text never enters: no names, paths, PC name,
clipboard, IP or MAC addresses, host names, URLs, server names, secrets, configs or lasting identifiers.
A value outside the vocabulary is stored as "other". Errors from commands and exceptions become codes
(`code_for`). Raw logs are never part of the export.

The events live in a bounded file (the core writes the same format, core/src/events.rs), so after a
sudden exit the last safe events are still there on the next start.
"""
import json
import os
import platform
import sys
import threading
import time
from pathlib import Path

import gate
import product

FORMAT = 1
FILE = gate.ENV / "logs" / "events.jsonl"
KEEP = 400            # events kept in the file
SHOWN = 40            # events shown around the failure
LOCK = threading.Lock()

COMPONENTS = {"app", "core", "gate", "proxy", "vpn", "tun", "firewall", "dns", "route", "rules", "tunnel",
              "update", "report", "zone"}
ACTIONS = {
    "start", "stop", "exit", "unclean_exit", "crash", "check", "listen", "apply", "restore", "turn_on", "turn_off",
    "set", "lost", "found", "switch", "up", "down", "connect", "probe", "block", "allow", "repair", "copy",
    "save", "send", "build", "wait",
}
# technical states: key -> allowed values
STATES = {
    "proxy": {"on_gate", "on_vpn", "on_other", "off", "dead_port", "unknown"},
    "dns": {"router", "public", "loopback", "vpn", "none", "unknown"},
    "route": {"default_ok", "default_tun", "no_default", "unknown"},
    "vpn": {"up", "down", "starting", "unknown"},
    "tun": {"on", "off", "starting", "unknown"},
    "firewall": {"allow", "block", "block_no_vpn", "off", "conflict", "unknown"},
    "rule": {"applied", "not_applied", "removed", "unknown"},
    "mode": {"global", "strict", "off", "unknown"},
}
# normalized result codes; anything else becomes "other"
CODES = {
    "ok", "timeout", "refused", "reset", "unreachable", "no_route", "dns_fail", "access_denied", "not_found",
    "busy", "port_dead", "port_busy", "no_vpn", "vpn_down", "tun_timeout", "tun_failed", "proxy_lost",
    "proxy_foreign", "firewall_off", "firewall_policy", "helper_missing", "helper_failed", "uac_cancelled",
    "config_error", "server_dead", "crash", "killed", "unknown", "other", "not_admin", "exit_nonzero",
}
PREFIXED = ("winerror_", "exit_", "exc_", "http_")
EXCEPTIONS = {
    "TimeoutError", "ConnectionRefusedError", "ConnectionResetError", "ConnectionAbortedError", "PermissionError",
    "FileNotFoundError", "OSError", "ValueError", "KeyError", "TypeError", "RuntimeError", "JSONDecodeError",
    "CalledProcessError", "TimeoutExpired", "URLError", "HTTPError", "BrokenPipeError", "UnicodeDecodeError",
}


def _clean_code(code):
    code = str(code or "unknown")
    if code in CODES:
        return code
    for prefix in PREFIXED:
        if code.startswith(prefix):
            rest = code[len(prefix):]
            if prefix == "exc_" and rest in EXCEPTIONS:
                return code
            if prefix != "exc_" and rest.lstrip("-").isdigit() and len(rest) <= 11:
                return code
    return "other"


def code_for(error):
    """A stable, safe code for an exception or a failed command (never its message)."""
    import socket
    import subprocess
    if error is None:
        return "ok"
    if isinstance(error, (TimeoutError, socket.timeout, subprocess.TimeoutExpired)):
        return "timeout"
    if isinstance(error, ConnectionRefusedError):
        return "refused"
    if isinstance(error, ConnectionResetError):
        return "reset"
    if isinstance(error, PermissionError):
        return "access_denied"
    if isinstance(error, FileNotFoundError):
        return "not_found"
    if isinstance(error, socket.gaierror):
        return "dns_fail"
    if isinstance(error, subprocess.CalledProcessError):
        return f"exit_{int(error.returncode)}"
    winerror = getattr(error, "winerror", None)
    if isinstance(winerror, int):
        return {1223: "uac_cancelled", 5: "access_denied", 10060: "timeout", 10061: "refused",
                10051: "unreachable", 10065: "no_route"}.get(winerror, f"winerror_{winerror}")
    status = getattr(error, "code", None)
    if type(error).__name__ == "HTTPError" and isinstance(status, int):
        return f"http_{status}"
    name = type(error).__name__
    return f"exc_{name}" if name in EXCEPTIONS else "exc_other"


def _clean(event):
    """Keep only allowed keys and values."""
    out = {"t": round(float(event.get("t", 0)), 3)}
    comp, act = event.get("comp"), event.get("act")
    out["comp"] = comp if comp in COMPONENTS else "other"
    out["act"] = act if act in ACTIONS else "other"
    ok = event.get("ok")
    out["ok"] = ok if ok in (True, False, None) else None
    out["code"] = _clean_code(event.get("code", "ok" if ok else "unknown"))
    op = event.get("op")
    out["op"] = op if isinstance(op, int) and 0 <= op < 2 ** 31 else None
    pid = event.get("pid")
    out["pid"] = pid if isinstance(pid, int) and 0 < pid < 2 ** 31 else None   # only to tell runs apart; never shown
    state = event.get("state") or {}
    if isinstance(state, dict):
        kept = {key: (value if value in STATES[key] else "unknown")
                for key, value in state.items() if key in STATES}
        if kept:
            out["state"] = kept
    return out


_ops = [int(time.time() * 1000) % 1_000_000]


def operation():
    """A number that ties the events of one operation together (renumbered inside each report)."""
    with LOCK:
        _ops[0] += 1
        return _ops[0]


def record(comp, act, ok=True, code=None, op=None, **state):
    """One safe event; never raises."""
    try:
        event = _clean({"t": time.time(), "comp": comp, "act": act, "ok": ok,
                        "code": code if code is not None else ("ok" if ok else "unknown"),
                        "op": op, "pid": os.getpid(), "state": state})
        line = json.dumps(event, separators=(",", ":")) + "\n"
        with LOCK:
            FILE.parent.mkdir(parents=True, exist_ok=True)
            with open(FILE, "a", encoding="utf-8") as handle:
                handle.write(line)
            if FILE.stat().st_size > KEEP * 300:
                _trim()
    except Exception:
        pass


def _trim():
    lines = FILE.read_text(encoding="utf-8", errors="replace").splitlines()[-KEEP:]
    temporary = FILE.with_suffix(".tmp")
    temporary.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.replace(temporary, FILE)


def events():
    """Saved events, cleaned again on reading (the file may come from an older or a broken writer)."""
    try:
        text = FILE.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [], True
    items, damaged = [], False
    for line in text.splitlines()[-KEEP:]:
        try:
            value = json.loads(line)
            if isinstance(value, dict):
                items.append(_clean(value))
                continue
        except ValueError:
            pass
        damaged = True
    items.sort(key=lambda item: item["t"])
    return items, damaged


# --- marking runs, so a sudden exit is visible after the next start ---------------------------------

RUN = gate.ENV / "logs" / "run.json"


def started(component="app"):
    """At start: if the previous run of this component did not end cleanly, say so."""
    try:
        runs = json.loads(RUN.read_text(encoding="utf-8")) if RUN.exists() else {}
    except (OSError, ValueError):
        runs = {}
    if not isinstance(runs, dict):
        runs = {}
    previous = runs.get(component)
    if isinstance(previous, int) and previous != os.getpid() and _alive(previous) is False:
        record(component if component in COMPONENTS else "app", "unclean_exit", False, "crash")
    runs[component] = os.getpid()
    _write_runs(runs)
    record(component if component in COMPONENTS else "app", "start")


def stopped(component="app"):
    try:
        runs = json.loads(RUN.read_text(encoding="utf-8")) if RUN.exists() else {}
        if isinstance(runs, dict) and runs.get(component) == os.getpid():
            runs.pop(component)
            _write_runs(runs)
    except (OSError, ValueError):
        pass
    record(component if component in COMPONENTS else "app", "stop")


def _write_runs(runs):
    try:
        RUN.parent.mkdir(parents=True, exist_ok=True)
        RUN.write_text(json.dumps(runs), encoding="utf-8")
    except OSError:
        pass


def _alive(pid):
    try:
        import psutil
        return psutil.pid_exists(pid)
    except Exception:
        return None


# --- the current state, as states only ---------------------------------------------------------------

def snapshot():
    """What the network looks like now, in words from STATES. Each probe is local and quick."""
    state = {}
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
            enabled = winreg.QueryValueEx(key, "ProxyEnable")[0]
            try:
                server = str(winreg.QueryValueEx(key, "ProxyServer")[0])
            except OSError:
                server = ""
        state["proxy"] = _proxy_state(bool(enabled), server)
    except Exception:
        state["proxy"] = "unknown"
    state["firewall"] = _firewall_state()
    state["tun"] = _tun_state()
    return state


def _proxy_state(enabled, server):
    if not enabled:
        return "off"
    port = None
    for part in server.split(";"):
        host, _, number = part.rpartition("=")[-1].rpartition(":")
        if host in ("127.0.0.1", "localhost") and number.isdigit():
            port = int(number)
            break
    if port is None:
        return "on_other"
    import socket
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=.4):
            pass
    except OSError:
        return "dead_port"
    try:
        import strict_gate
        if port == int((strict_gate.settings() or {}).get("port") or 0):
            return "on_gate"
    except Exception:
        pass
    return "on_vpn"


def _firewall_state():
    try:
        import firewall
        return {"on": "block", "off": "allow", "firewall-off": "off", "overridden": "allow", "conflict": "conflict"}.get(
            firewall.kill_status(), "unknown")
    except Exception:
        return "unknown"


def _tun_state():
    try:
        import v2rayn_tun
        return "on" if v2rayn_tun.enabled(gate.root()) else "off"
    except Exception:
        return "unknown"


def _mode():
    try:
        import integration
        import strict_gate
        record_ = integration.state()
        if not record_ or not record_.get("ready"):
            return "off"
        return "strict" if strict_gate.enabled() else "global"
    except Exception:
        return "unknown"


# --- the report ---------------------------------------------------------------------------------------

def build_id():
    try:
        import build_info
        return str(build_info.COMMIT)[:12]
    except Exception:
        return "source" if not getattr(sys, "frozen", False) else "unknown"


def _windows():
    version = platform.version()
    return version if all(ch.isdigit() or ch == "." for ch in version) else "unknown"


NAMES = {
    "app": "окно", "core": "ядро", "gate": "шлюз", "proxy": "прокси", "vpn": "VPN", "tun": "TUN",
    "firewall": "брандмауэр", "dns": "DNS", "route": "маршрут", "rules": "правила", "tunnel": "свой сервер",
    "update": "обновление", "report": "отчёт", "zone": "часовой пояс", "other": "другое",
}
STATE_WORDS = {
    ("proxy", "on_gate"): "прокси включён (Яйцегейт)", ("proxy", "on_vpn"): "прокси включён (VPN)",
    ("proxy", "on_other"): "прокси включён (чужой)", ("proxy", "off"): "прокси выключен",
    ("proxy", "dead_port"): "прокси указывает на закрытый порт",
    ("firewall", "allow"): "брандмауэр пропускает", ("firewall", "block"): "блок без VPN действует",
    ("firewall", "block_no_vpn"): "блок действует, VPN не разрешён", ("firewall", "off"): "брандмауэр выключен",
    ("firewall", "conflict"): "блок включён, но чужое правило разрешает всем",
    ("tun", "on"): "TUN включён", ("tun", "off"): "TUN выключен", ("tun", "starting"): "TUN включается",
    ("vpn", "up"): "VPN работает", ("vpn", "down"): "VPN не работает", ("vpn", "starting"): "VPN запускается",
    ("rule", "applied"): "правило применилось", ("rule", "not_applied"): "правило не применилось",
    ("rule", "removed"): "правило снято",
    ("dns", "router"): "DNS роутера", ("dns", "public"): "публичный DNS", ("dns", "loopback"): "DNS на этом ПК",
    ("dns", "vpn"): "DNS через VPN", ("dns", "none"): "DNS не задан",
    ("route", "default_ok"): "маршрут по умолчанию есть", ("route", "default_tun"): "маршрут через TUN",
    ("route", "no_default"): "нет маршрута по умолчанию",
    ("mode", "global"): "обычный режим", ("mode", "strict"): "kill switch для сайтов", ("mode", "off"): "выключен",
}


def _states(state):
    return ", ".join(STATE_WORDS.get((key, value), f"{NAMES.get(key, key)}: неизвестно") for key, value in sorted(state.items()))


def report(now=None):
    """The exact text that is previewed, copied, saved and sent. Built only from cleaned values."""
    now = time.time() if now is None else now
    items, damaged = events()
    lines = [
        f"Отчёт о сбое Яйцегейта · формат {FORMAT}",
        f"Версия: {product.VERSION} · сборка: {build_id()} · Windows: {_windows()}",
        f"Режим: {STATE_WORDS.get(('mode', _mode()), 'неизвестно')}",
        f"Сейчас: {_states(snapshot())}",
        "",
    ]
    failures = [index for index, item in enumerate(items) if item["ok"] is False]
    if not items:
        lines.append("Событий нет: журнал пуст (данные неполные).")
        return _finish(lines, damaged)
    if failures:
        first = failures[0]
        recent = [index for index in failures if now - items[index]["t"] < 3 * 3600]
        if recent:
            first = recent[0]
        start = max(0, first - 8)
        window = items[start:start + SHOWN]
    else:
        first = None
        window = items[-SHOWN:]
    zero = (items[first] if first is not None else window[0])["t"]
    ops, runs = {}, {}

    def op_name(op):
        if op is None:
            return "—"
        ops.setdefault(op, f"оп{len(ops) + 1}")
        return ops[op]

    def run_name(pid):
        if pid is None:
            return "?"
        runs.setdefault(pid, f"запуск{len(runs) + 1}")
        return runs[pid]

    def line(item):
        result = "успех" if item["ok"] else ("ОТКАЗ" if item["ok"] is False else "—")
        text = (f"{item['t'] - zero:+9.1f} с | {NAMES.get(item['comp'], item['comp'])} | {item['act']} | "
                f"{result} | {item['code']} | {op_name(item['op'])} | {run_name(item['pid'])}")
        if item.get("state"):
            text += " | " + _states(item["state"])
        return text

    if first is not None:
        failure = items[first]
        lines.append(f"Первый отказ: {NAMES.get(failure['comp'], failure['comp'])} · {failure['act']} · "
                     f"код {failure['code']}" + (" (причина не выяснена)" if failure["code"] in
                                                  ("unknown", "other", "exc_other") else ""))
        later = [items[index] for index in failures if index > first]
        lines.append(f"Дальше отказов: {len(later)}" + (
            " (" + ", ".join(sorted({f"{NAMES.get(i['comp'], i['comp'])}/{i['code']}" for i in later})) + ")"
            if later else ""))
        recovery = next((item for item in items[first + 1:] if item["ok"] and item["act"] in
                         ("restore", "repair", "up", "connect", "found", "listen", "start")), None)
        lines.append("Восстановление: " + (
            f"{NAMES.get(recovery['comp'], recovery['comp'])} · {recovery['act']} через "
            f"{recovery['t'] - failure['t']:.1f} с" if recovery else "не зафиксировано"))
    else:
        lines.append("Отказов в журнале нет. Ниже последние события.")
    lines += ["", "Время от первого отказа | компонент | действие | итог | код | операция | запуск"]
    lines += [line(item) for item in window]
    if len(items) > len(window):
        lines.append(f"(всего событий в журнале: {len(items)}, показано: {len(window)})")
    return _finish(lines, damaged)


def _finish(lines, damaged):
    if damaged:
        lines.append("Часть журнала повреждена и пропущена (данные неполные).")
    lines.append("Отчёт собран на этом компьютере; имена, пути, адреса, серверы и ключи в него не попадают.")
    return "\n".join(lines)


UNSAFE = __import__("re").compile(
    r"(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){3,}|[a-z]:\\|\\\\|://|@|"
    r"(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|[0-9a-f]{8}-[0-9a-f]{4}-", __import__("re").I)


def looks_safe(text):
    """A last guard for every way out (send, save): the text must look like a report and carry nothing that
    looks like an address, a path, a link, an e-mail or a key."""
    return text.startswith("Отчёт о сбое Яйцегейта") and not UNSAFE.search(text)


def save(text, folder=None):
    if not looks_safe(text):
        raise ValueError("not a safe report")
    folder = Path(folder or Path.home() / "Desktop")
    if not folder.is_dir():
        folder = Path.home()
    target = folder / f"Yaytsegate crash report {time.strftime('%Y-%m-%d %H-%M')}.txt"
    target.write_text(text, encoding="utf-8")
    return target
