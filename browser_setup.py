"""Discover installed Windows browsers."""
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import threading
import time
import winreg as reg

import psutil

@dataclass(frozen=True)
class Browser:
    name: str
    exe: str


KNOWN = [
    Browser("Firefox", "firefox.exe"),
    Browser("Chrome", "chrome.exe"),
    Browser("Edge", "msedge.exe"),
    Browser("Brave", "brave.exe"),
    Browser("Vivaldi", "vivaldi.exe"),
    Browser("Opera", "opera.exe"),
    Browser("Chromium", "chromium.exe"),
    Browser("Яндекс Браузер", "browser.exe"),
    Browser("LibreWolf", "librewolf.exe"),
    Browser("Waterfox", "waterfox.exe"),
    Browser("Floorp", "floorp.exe"),
    Browser("Zen", "zen.exe"),
    Browser("Thorium", "thorium.exe"),
    Browser("Arc", "arc.exe"),
    Browser("Pale Moon", "palemoon.exe"),
    Browser("Basilisk", "basilisk.exe"),
    Browser("Maxthon", "maxthon.exe"),
    Browser("Epic", "epic.exe"),
    Browser("SRWare Iron", "iron.exe"),
    Browser("Mullvad Browser", "mullvadbrowser.exe"),
]
INET = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def subkeys(hive, path, flags=0):
    try:
        with reg.OpenKey(hive, path, 0, reg.KEY_READ | flags) as handle:
            return [reg.EnumKey(handle, i) for i in range(reg.QueryInfoKey(handle)[0])]
    except (FileNotFoundError, PermissionError):
        return []


def values(hive, path, flags=0):
    try:
        with reg.OpenKey(hive, path, 0, reg.KEY_READ | flags) as handle:
            return {name: (value, kind) for name, value, kind in
                    (reg.EnumValue(handle, i) for i in range(reg.QueryInfoKey(handle)[1]))}
    except (FileNotFoundError, PermissionError):
        return {}


def exe_from_command(command):
    match = re.match(r'^\s*(?:"([^"]+)"|(.+?\.exe))(?=\s|,|$)', str(command), re.I)
    return Path(os.path.expandvars(match[1] or match[2])) if match else Path()


_FOUND = {"at": -1e9, "items": None}
_LINKS = {}            # shortcut path -> (modified, target): a shortcut is read once until it changes
_LOCK = threading.Lock()
FRESH = 30.0
LINK_WORDS = ("firefox", "chrome", "chromium", "edge", "brave", "vivaldi", "opera", "yandex", "яндекс",
              "librewolf", "waterfox", "tor", "mullvad", "browser", "браузер")


def discover(max_age=FRESH):
    """Installed browsers. The answer is reused for `max_age` seconds: the search reads many shortcuts."""
    with _LOCK:
        if _FOUND["items"] is not None and time.monotonic() - _FOUND["at"] < max_age:
            return list(_FOUND["items"])
        items = _discover()
        _FOUND.update(at=time.monotonic(), items=items)
        return list(items)


def _discover():
    browsers = {}
    clients = r"Software\Clients\StartMenuInternet"
    app_paths = r"Software\Microsoft\Windows\CurrentVersion\App Paths"

    def add(path, title=None, known=None):
        if not path.is_file():
            return
        known = known or next((item for item in KNOWN if item.exe == path.name.lower()), None)
        if known and known.exe == "firefox.exe" and "tor browser" in str(path).casefold():
            known = Browser("Tor Browser", "firefox.exe")
        browser = known or Browser(title or path.stem, path.name)
        browsers.setdefault(browser.name, (browser, path))

    for hive in (reg.HKEY_CURRENT_USER, reg.HKEY_LOCAL_MACHINE):
        for flags in (reg.KEY_WOW64_64KEY, reg.KEY_WOW64_32KEY):
            for name in subkeys(hive, clients, flags):
                info = values(hive, clients + "\\" + name, flags)
                cmd = values(hive, clients + "\\" + name + r"\shell\open\command", flags)
                add(exe_from_command(cmd.get("", ("",))[0]), info.get("", (name,))[0])
            for browser in KNOWN:
                value = values(hive, app_paths + "\\" + browser.exe, flags).get("", ("",))[0]
                add(exe_from_command(value), known=browser)
    for process in psutil.process_iter(["name"]):
        browser = next((b for b in KNOWN if b.exe == (process.info.get("name") or "").lower()), None)
        if browser and browser.name not in browsers:
            try:
                add(Path(process.exe()), known=browser)
            except psutil.Error:
                pass
    folders = {
        "Firefox": "Mozilla Firefox/firefox.exe", "Chrome": "Google/Chrome/Application/chrome.exe",
        "Edge": "Microsoft/Edge/Application/msedge.exe", "Brave": "BraveSoftware/Brave-Browser/Application/brave.exe",
        "Vivaldi": "Vivaldi/Application/vivaldi.exe", "Opera": "Programs/Opera/opera.exe",
        "Яндекс Браузер": "Yandex/YandexBrowser/Application/browser.exe",
        "LibreWolf": "LibreWolf/librewolf.exe", "Mullvad Browser": "Mullvad/MullvadBrowser/Release/mullvadbrowser.exe",
        "Tor Browser": "Tor Browser/Browser/firefox.exe",
    }
    places = []
    for env in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "USERPROFILE"):
        if os.environ.get(env):
            places += [Path(os.environ[env]), Path(os.environ[env]) / "Desktop"]
    for root in local_roots():
        places += [root, root / "Program Files", root / "Browsers"]
    for browser in KNOWN:
        if browser.name in folders and browser.name not in browsers:
            for place in places:
                add(place / folders[browser.name], known=browser)
    for place in places:
        add(place / folders["Tor Browser"])
        add(place / "Brave-Browser/Application/brave.exe")
    for target in shortcut_targets():
        if any(item.exe == target.name.casefold() for item in KNOWN):
            add(target)
    for name, path in saved_paths().items():
        browsers[name] = (Browser(name, path.name), path)
    return list(browsers.values())


def shortcut_targets():
    """Executables behind Start menu and desktop shortcuts (finds browsers installed anywhere)."""
    import windows_shortcuts
    folders = [Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs",
               Path(os.environ.get("ProgramData", "C:/ProgramData")) / "Microsoft" / "Windows" / "Start Menu" / "Programs",
               Path.home() / "Desktop", Path(os.environ.get("PUBLIC", "C:/Users/Public")) / "Desktop"]
    found = []
    for folder in folders:
        try:
            links = list(folder.glob("*.lnk")) + list(folder.glob("*/*.lnk"))
        except OSError:
            continue
        for link in links:
            if not any(word in link.stem.casefold() for word in LINK_WORDS):
                continue   # only shortcuts named like a browser are read: reading one costs a few ms
            try:
                modified = link.stat().st_mtime_ns
                known = _LINKS.get(link)
                if known and known[0] == modified:
                    target = known[1]
                else:
                    target = windows_shortcuts.read(link)[0]
                    _LINKS[link] = (modified, target)
            except Exception:
                continue
            if target:
                found.append(Path(target))
    return found


def local_roots():
    import ctypes
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        root = f"{letter}:\\"
        if ctypes.windll.kernel32.GetDriveTypeW(root) in (2, 3):
            yield Path(root)


def scan(roots, stop):
    """Candidates only. Never register or launch an executable found by filename alone."""
    names = {b.exe: b.name for b in KNOWN}
    hits = []
    pending = list(roots)
    while pending and not stop.is_set():
        folder = pending.pop()
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    if stop.is_set():
                        return hits
                    key = entry.name.casefold()
                    if entry.is_dir(follow_symlinks=False):
                        if key not in ("$recycle.bin", "system volume information") and not (
                                entry.stat(follow_symlinks=False).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                            pending.append(entry.path)
                        continue
                    if key not in names or not entry.is_file(follow_symlinks=False):
                        continue
                    path = Path(entry.path)
                    name = names[key]
                    if key == "msedge.exe" and "edgecore" in str(folder).lower():
                        continue
                    if key == "firefox.exe" and ("tor browser" in str(path).casefold()
                                                  or (path.parent / "TorBrowser").is_dir()):
                        name = "Tor Browser"
                    if key == "browser.exe" and "yandex" not in str(path).casefold():
                        name = path.parent.name + " (browser.exe)"
                    hits.append((name, str(path)))
        except OSError:
            continue
    return hits


def saved_paths():
    import privacy_guard
    paths = privacy_guard.settings().get("browser_paths", {})
    return {name: Path(path) for name, path in paths.items()
            if isinstance(path, str) and Path(path).is_absolute() and Path(path).suffix.lower() == ".exe"
            and Path(path).is_file()} if isinstance(paths, dict) else {}


def remember(name, path):
    import privacy_guard
    paths = {key: str(value) for key, value in saved_paths().items()}
    paths[name] = str(path)
    privacy_guard.update(browser_paths=paths)
    with _LOCK:
        _FOUND["items"] = None
