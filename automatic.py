"""Persistent preferences and status for the routing worker."""
from dataclasses import dataclass
import json
import os
import threading
import time

from gate import ENV
from i18n import tr

PREFS = ENV / "automatic.json"
STATUS = ENV / "background.json"
PURGING = ENV / "browser-cleanup.lock"
FAILURES = {
    "config": ("Такой тип сервера Яйцегейт проверить не умеет", "Yaytsegate can't check this kind of server"),
    "core": ("Xray не запустился", "Xray did not start"),
    "job": ("Windows не дала запустить Xray для проверки", "Windows didn't let Xray start for the check"),
    "listener": ("Xray запустился, но не отвечает", "Xray started but doesn't answer"),
    "timeout": ("Сервер не ответил на проверку", "The server did not respond"),
    "tls": ("Сертификат сервера не прошёл проверку", "The server's certificate didn't pass the check"),
    "network": ("Сайты через этот сервер не открываются", "Sites don't open through this server"),
    "pending": ("Проверка…", "Checking…"),
}


def failure(reason, default=""):
    return tr(*FAILURES[reason]) if reason in FAILURES else default


def backup_of(path):
    return path.with_name(path.name + ".bak")


def read_json(path):
    """Settings survive a write cut short by an update, a crash or a power loss: the last good copy is used."""
    try:
        # utf-8-sig: a file written by PowerShell (Start menu recovery) starts with a BOM; without this it
        # would be "damaged" and the older backup copy would win
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except ValueError:
        spare = backup_of(path)
        if not spare.is_file():
            raise
        return json.loads(spare.read_text(encoding="utf-8"))


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data)
    # A name of its own per writer: the window, the tray and the background task may save at the same moment.
    temp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    with temp.open("w", encoding="utf-8") as file:
        file.write(text)
        file.flush()
        os.fsync(file.fileno())
    for attempt in range(20):
        try:
            temp.replace(path)
            break
        except PermissionError:  # another process is reading the file right now
            if attempt == 19:
                temp.unlink(missing_ok=True)
                raise
            time.sleep(.025)
    if path != STATUS:
        try:
            spare = temp.with_name(temp.name + ".bak")
            spare.write_text(text, encoding="utf-8")
            spare.replace(backup_of(path))
        except OSError:
            pass


def preferences():
    if not PREFS.exists():
        return set(), None
    data = read_json(PREFS)
    approved = {tuple(item) for item in data["approved"]}
    priority = tuple(data["priority"]) if data.get("priority") else None
    return approved, priority if priority in approved else None


@dataclass(frozen=True)
class Route:
    upstream: tuple
    pid: int
