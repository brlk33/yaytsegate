"""Brave starts with one new tab, without the tabs of the last time.

The choice is Brave's own setting «On startup» (session.restore_on_startup). Brave protects it with a signature, so
nobody else can write a value there. What works is taking the value out: Brave then falls back to its default, the
new tab page. Windows policies don't help here: a home PC ignores RestoreOnStartup.

The files are touched only while Brave is closed. While it runs the wish waits: the window looks every few seconds,
the background every minute. No Brave window is ever opened for this.
"""
import json
import os
from pathlib import Path

FILES = ("Secure Preferences", "Preferences")
KEY = ("session", "restore_on_startup")
NEW_TAB = 5


def root():
    return Path(os.environ.get("LOCALAPPDATA", "")) / "BraveSoftware" / "Brave-Browser" / "User Data"


def installed():
    return root().is_dir()


def wanted():
    import privacy_guard
    return privacy_guard.settings().get("brave_new_tab") is True


def running():
    import psutil
    for process in psutil.process_iter(["name"]):
        if (process.info["name"] or "").casefold() == "brave.exe":
            return True
    return False


def profiles(folder=None):
    folder = folder or root()
    try:
        return [item for item in sorted(folder.iterdir())
                if item.is_dir() and (item.name == "Default" or item.name.startswith("Profile "))]
    except OSError:
        return []


def _read(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _value(data):
    section = (data or {}).get(KEY[0])
    return section.get(KEY[1]) if isinstance(section, dict) else None


def pending(folder=None):
    """Files of the profiles that still tell Brave to bring the old tabs (or chosen pages) back."""
    return [profile / name for profile in profiles(folder) for name in FILES
            if _value(_read(profile / name)) not in (None, NEW_TAB)]


def status():
    """"off", "ready" (Brave will start with a new tab) or "waiting" (Brave must be closed first)."""
    if not wanted():
        return "off"
    return "waiting" if pending() else "ready"


def apply(folder=None, is_running=running):
    """Take the old choice out of every profile. True: nothing is left to do. Never touches a running Brave."""
    files = pending(folder)
    if not files:
        return True
    if is_running():
        return False
    for path in files:
        data = _read(path)
        if data is None:
            return False
        del data[KEY[0]][KEY[1]]
        spare = path.with_name(path.name + ".yaytsegate")
        spare.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        if is_running():      # opened meanwhile: its file wins
            spare.unlink(missing_ok=True)
            return False
        os.replace(spare, path)
    return not pending(folder)


def follow():
    """The background's turn: do what the switch asks for, quietly."""
    if not wanted() or not installed():
        return None
    return apply()
