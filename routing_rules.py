"""User-defined triggers for the shared v2rayN route."""
from i18n import tr
from dataclasses import asdict, dataclass, replace
import os
from contextlib import contextmanager
from pathlib import Path
import re
from urllib.parse import urlsplit
from uuid import uuid4

import psutil

import automatic
from gate import ENV, Closed

FILE = ENV / "routing-rules.json"


@dataclass(frozen=True)
class Rule:
    id: str
    kind: str
    name: str
    target: str
    profile: str | None = None
    browser: str | None = None
    clean_before: bool = False  # delete the site's cookies before opening it from Yaytsegate
    cache_days: int = 0         # clear the site's browser cache every N days (0: never)
    isolated: bool = False      # open the site in its own browser profile
    keep_server: bool = False   # with "any ticked server": stay on the first one picked (sites with accounts)
    private_only: bool = False  # the site may open only in the private browser
    parent: str | None = None   # an app: the site rule it belongs to (shown under that site)
    zone: bool = False          # an app: while it runs, Windows uses the VPN country's time zone
    route: str = "vpn"          # "vpn": only through the VPN (its own server when set); "direct": never through it


CACHE_PERIODS = (0, 1, 3, 7, 30)


def canonical_host(host):
    """Match the Windows IDN conversion used by the Rust gate."""
    import ipaddress
    host = host.removesuffix(".")
    if ":" in host:
        return str(ipaddress.IPv6Address(host))
    if not host.isascii():
        if os.name == "nt":
            import ctypes
            out = ctypes.create_unicode_buffer(256)
            if not ctypes.windll.normaliz.IdnToAscii(2, host, -1, out, len(out)):
                raise ValueError("IDN")
            host = out.value
        else:
            host = host.encode("idna").decode("ascii")
    host = host.lower()
    if len(host) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                                  for part in host.split(".")):
        raise ValueError(tr("Некорректное имя сайта.", "Invalid host name."))
    return host


def site_domain(target):
    """youtube.com for https://www.youtube.com/watch: the domain whose cookies and cache belong to a site."""
    name = canonical_host(urlsplit(target if "://" in target else "https://" + target).hostname or "")
    return name[4:] if name.startswith("www.") else name


def website(value):
    url = value.strip()
    if "://" not in url:
        url = "https://" + url
    if any(char.isspace() or ord(char) < 32 for char in url) or "\\" in url:
        raise ValueError(tr("В адресе не должно быть пробелов.", "The address can't have spaces."))
    parsed = urlsplit(url)
    if (parsed.scheme not in ("http", "https") or not parsed.hostname or
            parsed.username is not None or parsed.password is not None):
        raise ValueError(tr("Адрес должен начинаться с http:// или https://, без логина и пароля.", "The address must start with "
                                                                                      "http:// or https:// and have "
                                                                                      "no login or password."))
    canonical_host(parsed.hostname)
    port = parsed.port
    if port is not None and port < 1:
        raise ValueError(tr("Порт сайта должен быть больше нуля.", "The port number must be greater than zero."))
    return url


def executable(value, *, must_exist=True):
    path = Path(value.strip().strip('"'))
    if not path.is_absolute() or path.suffix.casefold() != ".exe":
        raise ValueError(tr("Выберите файл .exe на этом компьютере.", "Choose an .exe file on this computer."))
    path = path.resolve()
    if not path.drive or path.drive.startswith("\\") or (must_exist and not path.is_file()):
        raise ValueError(tr("Такого файла нет на диске.", "There's no such file on the disk."))
    return str(path)


def make_rule(kind, name, target, profile=None, id=None, *, must_exist=True, browser=None, clean_before=False,
              cache_days=0, isolated=False, keep_server=False, private_only=False, parent=None, zone=False,
              route="vpn"):
    if kind == "site":
        target = website(target)
    elif kind == "app":
        target = executable(target, must_exist=must_exist)
    else:
        raise ValueError(tr("Запись повреждена. Удалите её и добавьте заново.", "The record is damaged. Delete it and add it again."))
    rule_id = id or uuid4().hex
    if kind != "site" or not isinstance(browser, str) or not browser.casefold().endswith(".exe"):
        browser = None
    if not re.fullmatch(r"[a-z0-9-]{1,64}", rule_id) or (profile is not None and not isinstance(profile, str)):
        raise ValueError(tr("Запись повреждена. Удалите её и добавьте заново.", "The record is damaged. Delete it and add it again."))
    fallback = urlsplit(target).hostname if kind == "site" else Path(target).stem
    if kind != "site":
        clean_before, cache_days, isolated, private_only = False, 0, False, False
    cache_days = cache_days if isinstance(cache_days, int) and cache_days in CACHE_PERIODS else 0
    route = "direct" if route == "direct" else "vpn"
    if route == "direct":
        profile, keep_server, zone = None, False, False
    return Rule(rule_id, kind, name.strip() or fallback, target, profile or None, browser, bool(clean_before),
                cache_days, isolated is True, keep_server is True, private_only is True,
                parent if kind == "app" and isinstance(parent, str) and re.fullmatch(r"[a-z0-9-]{1,64}", parent) else None,
                kind == "app" and zone is True, route)


def load():
    if not FILE.exists():
        return []
    data = automatic.read_json(FILE)
    if not isinstance(data, list):
        raise ValueError(tr("Список сайтов не прочитался. Верните прошлую версию в «Истории».", "The list of sites couldn't be read. Bring back "
                                                                   "an earlier version in History."))
    return [make_rule(item["kind"], item["name"], item["target"], item.get("profile"), item["id"],
                      must_exist=False, browser=item.get("browser"), clean_before=item.get("clean_before") is True,
                      cache_days=item.get("cache_days", 0), isolated=item.get("isolated") is True,
                      keep_server=item.get("keep_server") is True, parent=item.get("parent"),
                      private_only=item.get("private_only") is True, zone=item.get("zone") is True,
                      route=item.get("route", "vpn")) for item in data]


@contextmanager
def write_guard():
    """Never wait in the window if a package update is already committing a new path."""
    import msvcrt
    FILE.parent.mkdir(parents=True, exist_ok=True)
    with FILE.with_suffix(".lock").open("a+b") as lock:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        try:
            yield
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


def save(rules, *, expected=None):
    identifications = [(rule.kind, os.path.normcase(rule.target) if rule.kind == "app" else site_domain(rule.target))
                       for rule in rules]
    if len(set(identifications)) != len(identifications):
        raise ValueError(tr("Такая запись уже есть.", "There's already such a record."))
    with write_guard():
        if expected is not None and load() != expected:
            raise ValueError(tr("Пока вы меняли запись, список обновился. Повторите изменение.", "The list was updated while you were "
                                                                        "editing. Make the change again."))
        automatic.write_json(FILE, [asdict(rule) for rule in rules])


def find(id):
    for rule in load():
        if rule.id == id:
            return rule
    raise Closed(tr("Этой записи уже нет.", "This record is gone."))


def processes(rules):
    app_rules = {os.path.normcase(rule.target): rule for rule in rules if rule.kind == "app"}
    names = {Path(path).name.casefold() for path in app_rules}
    found = {}
    if names:
        user = psutil.Process().username().casefold()
        for process in psutil.process_iter(["name"]):
            if (process.info.get("name") or "").casefold() not in names:
                continue
            try:
                if process.username().casefold() != user:
                    continue
                key = os.path.normcase(str(Path(process.exe()).resolve()))
                if key in app_rules:
                    found[process.pid] = app_rules[key]
            except (psutil.Error, OSError):
                continue
    return found


def site_of(app, sites):
    """Only an explicit relationship can change an app's settings. Unlinking must survive restart."""
    return next((site for site in sites if app.parent == site.id), None)


def same_route(a, b):
    # A sticky selection belongs to a rule id, not its display name.
    if (a.route, a.profile, a.keep_server) != (b.route, b.profile, b.keep_server):
        return False
    if a.keep_server and not a.profile:
        import global_mode
        pins = global_mode.pinned()
        return pins.get(a.id) == pins.get(b.id)
    return True


def service_key(url):
    import site_icons
    try:
        return site_icons.keyword(site_domain(url)).casefold()
    except ValueError:
        return ""


def suggested_app(url, installed, rules=(), site_id=None):
    """A suggestion never mutates the rules, even if the program already has its own route."""
    import site_icons
    key = service_key(url)
    if not key:
        return None
    candidates = {}
    for name, exe in installed:
        path = Path(exe)
        if path.name.casefold() in site_icons.BROWSERS or path.suffix.casefold() != ".exe":
            continue
        if key in (name.casefold(), path.stem.casefold()):
            candidates[os.path.normcase(exe)] = (name, exe)
    if len(candidates) != 1:
        return None
    path, choice = next(iter(candidates.items()))
    if any(r.kind == "app" and r.parent and os.path.normcase(r.target) == path for r in rules):
        return None
    if any(r.kind == "site" and r.id != site_id and service_key(r.target) == key for r in rules):
        return None
    return choice


def migrate_sites():
    """Only add a parent to unambiguous pre-parent records. Preserve ordering, pins and unknown fields.
    A present null parent means the user may have explicitly unlinked the app."""
    if not FILE.exists():
        return []
    import site_icons
    original = FILE.read_bytes()
    rules = load()
    raw = automatic.read_json(FILE)
    if len(raw) != len(rules) or len({r.id for r in rules}) != len(rules):
        raise ValueError(tr("Проверьте список сайтов.", "Check the site list."))
    sites = [r for r in rules if r.kind == "site"]
    apps = [r for r in rules if r.kind == "app"]
    changed = False
    for i, app in enumerate(rules):
        if app.kind != "app" or "parent" in raw[i]:
            continue
        # The old display name alone is not proof of identity.
        key = Path(app.target).stem.casefold()
        matches = [r for r in sites if key and service_key(r.target) == key]
        parent = None
        if len(matches) == 1 and same_route(matches[0], app) and not app.keep_server:
            site = matches[0]
            paths = [(a.name, a.target) for a in apps]
            if suggested_app(site.target, paths, rules, site.id) == (app.name, app.target):
                parent = site.id
        raw[i]["parent"] = parent
        rules[i] = replace(app, parent=parent)
        changed = True
    if changed:
        with write_guard():
            if original != FILE.read_bytes():
                raise ValueError(tr("Список изменился. Откройте его снова.", "The list changed. Reopen it."))
            automatic.write_json(FILE, raw)
    return rules


def bind_program(rules, site, name, exe, *, confirmed=False):
    """Return a new list or None when a reassignment or route change needs confirmation."""
    path = executable(exe)
    existing = next((r for r in rules if r.kind == "app" and
                     os.path.normcase(r.target) == os.path.normcase(path)), None)
    if existing is not None and not confirmed and (
            existing.parent not in (None, site.id) or not same_route(existing, site)):
        return None
    fields = dict(parent=site.id, route=site.route, keep_server=site.keep_server)
    if existing is None:
        return [*rules, make_rule("app", name, path, site.profile, **fields)]
    updated = replace(existing, profile=site.profile, zone=existing.zone and site.route != "direct", **fields)
    return [updated if r.id == existing.id else r for r in rules]


def update_record(rules, old, new):
    """Follow a site only for apps that actually shared its previous connection."""
    result = []
    for item in rules:
        if item.id == old.id:
            item = new
        elif (old.kind == "site" and item.kind == "app" and item.parent == old.id
              and not same_route(old, new) and same_route(item, old)):
            item = replace(item, route=new.route, profile=new.profile, keep_server=new.keep_server,
                           zone=item.zone and new.route != "direct")
        result.append(item)
    return result
