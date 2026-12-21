"""Discover v2rayN and identify its running local proxy."""
import ctypes as ct
from ctypes import wintypes as wt
import os
from pathlib import Path
import socket
import struct

import psutil

from i18n import tr
import product

V2RAY_NAME = "v2rayN.exe"
ENV = product.data_dir()
V2RAY_PATH = ENV / "v2ray-path.txt"
COMMON_FOLDERS = ("Program Files/v2rayN", "Program Files (x86)/v2rayN", "Programs/v2rayN", "v2rayN",
                  "Soft/v2rayN", "Tools/v2rayN")


LOCAL_FLAG = "V2RAYN_LOCAL_APPLICATION_DATA_V2"
CORE_NAMES = {"xray", "sing-box", "sing-box-client", "mihomo", "mihomo-windows-amd64", "hysteria",
              "tuic-client", "naiveproxy", "clash", "clash-meta", "v2ray"}


def stores(root):
    own = Path(root).resolve()
    local = os.environ.get("LOCALAPPDATA")
    return own, (Path(local) / "v2rayN").resolve() if local else own


def conflict():
    return OSError(tr("Не удалось определить копию или данные v2rayN. В «Подключении» выберите папку "
                      "и откройте нужную копию через «Пуск» с теми же правами.",
                      "Cannot identify v2rayN or its data. Select the folder in Connection and open the "
                      "intended copy from Start with the same permissions."))


def instance(root):
    """Only one same-user process with a verified image can be controlled."""
    expected = (Path(root) / V2RAY_NAME).resolve()
    found = None
    for proc in psutil.process_iter(["name"]):
        if (proc.info.get("name") or "").casefold() != V2RAY_NAME.casefold():
            continue
        try:
            image, born = process_details(proc.pid)
            if found or image != expected or proc.username().casefold() != psutil.Process().username().casefold():
                raise conflict()
            found = (proc, born)
        except (psutil.Error, Closed, OSError) as exc:
            raise conflict() from exc
    return found


def live_store(root, proc, born):
    own, local = stores(root)
    try:
        # AppManager.InitApp sets this process flag on write failure. Elevated
        # processes can deny environment access. A child image is independent evidence.
        try:
            flag = proc.environ().get(LOCAL_FLAG)
        except psutil.AccessDenied:
            flag = None
        observed = set()
        for child in proc.children():
            if Path(child.name()).stem.casefold() not in CORE_NAMES:
                continue
            image, created = process_details(child.pid)
            if created < born:
                raise conflict()
            matches = {d for d in (own, local) if image.is_relative_to(d / "bin")}
            if len(matches) != 1:
                raise conflict()
            observed.update(matches)
        if flag == "1":
            observed.add(local)
        if len(observed) == 1:
            return observed.pop()
        if not observed and (local == own or not (local / "guiConfigs/guiNDB.db").exists()):
            return own
    except (Closed, psutil.Error, OSError) as exc:
        raise conflict() from exc
    raise conflict()


def preference(root):
    import json
    try:
        item = json.loads(V2RAY_PATH.with_name("v2ray-store.json").read_bytes())
        if Path(item["root"]) == Path(root).resolve():
            if item["mode"] not in ("local", "portable"):
                raise ValueError("store")
            return item["mode"]
    except FileNotFoundError:
        return None
    except (OSError, KeyError, ValueError, TypeError) as exc:
        raise conflict() from exc
    return None


def choose_store(root, mode):
    import json
    if mode not in ("local", "portable"):
        raise ValueError(mode)
    path = V2RAY_PATH.with_name("v2ray-store.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps({"root": str(Path(root).resolve()), "mode": mode}), encoding="utf-8")
    tmp.replace(path)


def configs(root):
    own, local = stores(root)
    if local == own:
        return own / "guiConfigs"
    if (own / V2RAY_NAME).is_file():
        live = instance(own)
        if live:
            store = live_store(own, *live)
            mode = preference(own)
            if mode and (mode == "local") != (store == local):
                raise conflict()
            return store / "guiConfigs"
    mode = preference(own)
    if mode:
        folder = (local if mode == "local" else own) / "guiConfigs"
        if not (folder / "guiNDB.db").is_file():
            raise conflict()
        return folder
    if os.environ.get(LOCAL_FLAG) == "1" or ("Users" in str(own) and "WinGet" in str(own)):
        return local / "guiConfigs"
    if (local / "guiConfigs/guiNDB.db").is_file():
        if not (own / "guiConfigs/guiNDB.db").is_file():
            return local / "guiConfigs"
        raise conflict()
    return own / "guiConfigs"


def verified_route(root):
    """Bind the profile, configured inbound and actual listener to one process generation."""
    import json
    try:
        live = instance(root)
        if not live:
            return None
        proc, born = live
        store = live_store(root, proc, born)
        mode = preference(root)
        if mode and (mode == "local") != (store == stores(root)[1]):
            return None
        cfg = store / "guiConfigs/guiNConfig.json"
        raw = cfg.read_bytes()
        data = json.loads(raw)
        profile = data["IndexId"]
        port = (data.get("Inbound") or data.get("inbound"))[0]["LocalPort"]
        if not isinstance(profile, str) or not profile or type(port) is not int or not 0 < port < 65536:
            return None
        owners = {r.pid for r in tcp_table() if r.state == 2 and local_side(r) in
                  (("127.0.0.1", port), ("0.0.0.0", port))}
        if len(owners) != 1:
            return None
        pid = owners.pop()
        image, epoch = process_details(pid)
        if (epoch < born or image.stem.casefold() not in CORE_NAMES or image.suffix.lower() != ".exe"
                or not image.is_relative_to(store / "bin") or psutil.Process(pid).ppid() != proc.pid
                or process_details(proc.pid)[1] != born or raw != cfg.read_bytes()):
            return None
        return (str(Path(root).resolve()), proc.pid, born, str(store), profile, pid, epoch, port)
    except (Closed, OSError, psutil.Error, ValueError, TypeError, KeyError, IndexError, AttributeError):
        return None


def core_files(root):
    """Only allow known binaries inside the selected data store, including during TUN setup."""
    folder = configs(root).parent / "bin"
    if not folder.is_dir() or folder.resolve() != folder:
        return
    for path in folder.glob("*/*.exe"):
        if (path.stem.casefold() in CORE_NAMES and path.is_file()
                and path.resolve() == path):
            yield path
    for path in folder.glob("*.exe"):
        if path.stem.casefold() in CORE_NAMES and path.is_file() and path.resolve() == path:
            yield path


def launch_env(exe):
    """Match 7.25.6 Utils.HasWritePermission without touching either profile."""
    import tempfile
    root = Path(exe).resolve().parent
    store = configs(root).parent
    env = os.environ.copy()
    if store != root:
        env[LOCAL_FLAG] = "1"
    else:
        if "Users" in str(root) and "WinGet" in str(root):
            raise conflict()
        temp = root / "guiTemps"
        temp.mkdir(exist_ok=True)
        with tempfile.TemporaryFile(dir=temp):
            pass
        env.pop(LOCAL_FLAG, None)
    return env


def _shortcut_targets():
    """v2rayN.exe paths named in Start menu and desktop shortcuts and in the Windows autostart list."""
    import re
    import winreg
    found = []
    places = [Path(os.environ.get(name, "")) for name in ("APPDATA", "ProgramData", "USERPROFILE", "PUBLIC")
              if os.environ.get(name)]
    folders = []
    for base in places:
        folders += [base / "Microsoft/Windows/Start Menu/Programs", base / "Desktop",
                    base / "OneDrive/Desktop", base / "OneDrive/Рабочий стол"]
    pattern = re.compile(r"[A-Za-z]:\\[^\x00<>\"|?*]{1,240}?v2rayN\.exe", re.I)
    for folder in folders:
        try:
            links = list(folder.glob("*.lnk")) + list(folder.glob("*/*.lnk"))
        except OSError:
            continue
        for link in links[:400]:
            if "v2ray" not in link.name.casefold():
                continue
            try:
                raw = link.read_bytes()[:20000]
            except OSError:
                continue
            for text in (raw.decode("utf-16-le", "ignore"), raw.decode("mbcs", "ignore")):
                found += [Path(match).parent for match in pattern.findall(text)]
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try:
            with winreg.OpenKey(hive, r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
                for index in range(winreg.QueryInfoKey(key)[1]):
                    value = str(winreg.EnumValue(key, index)[1])
                    found += [Path(match).parent for match in pattern.findall(value)]
        except OSError:
            continue
    return found


def drives():
    for drive in os.listdrives():
        if ct.windll.kernel32.GetDriveTypeW(drive) == 3:  # local fixed drives, including H: through Z:
            yield Path(drive)


def _searched():
    """Portable v2rayN unpacked into a usual folder: Downloads, Desktop, Documents, a drive root."""
    home = Path(os.environ.get("USERPROFILE", ""))
    places = []
    if os.environ.get("USERPROFILE"):
        places += [(home / name, 3) for name in ("Downloads", "Desktop", "Documents", "OneDrive/Desktop")] + [(home, 2)]
    if os.environ.get("LOCALAPPDATA"):
        places.append((Path(os.environ["LOCALAPPDATA"]) / "Microsoft" / "WinGet" / "Packages", 3))
    for drive in drives():
        places.append((drive, 2))
        for folder in ("Program Files", "Program Files (x86)", "Programs", "Soft", "Tools"):
            places.append((drive / folder, 2))
    for root, depth in places:
        for level in range(1, depth + 1):
            try:
                for exe in root.glob("/".join(["*"] * level) + "/" + V2RAY_NAME):
                    yield exe.parent
            except OSError:
                break


SEARCHED = [0.0]


def remembered():
    try:
        path = Path(V2RAY_PATH.read_text(encoding="utf-8-sig").strip())
        return path if path.is_absolute() else None
    except (OSError, ValueError):
        return None


def running_folders():
    for process in psutil.process_iter(["name"]):
        if (process.info.get("name") or "").casefold() == V2RAY_NAME.casefold():
            try:
                yield Path(process.exe()).resolve().parent
            except (OSError, psutil.Error):
                try:
                    yield process_details(process.pid)[0].parent
                except (Closed, OSError):
                    yield None  # an unreadable process is not permission to start a second copy


def candidates():
    saved = remembered()
    if saved:
        yield saved
    yield from (folder for folder in running_folders() if folder)
    for folder in ("ProgramFiles", "LOCALAPPDATA", "ProgramFiles(x86)", "APPDATA"):
        if os.environ.get(folder):
            yield Path(os.environ[folder]) / "v2rayN"
    if os.environ.get("LOCALAPPDATA"):
        yield Path(os.environ["LOCALAPPDATA"]) / "Programs" / "v2rayN"
    for drive in drives():
        for relative in COMMON_FOLDERS:
            yield drive / relative
    yield from _shortcut_targets()


def find_v2ray(deep=False):
    """deep: also look through Downloads, Desktop and drive roots (slow; at most every 10 minutes)."""
    import time
    saved = remembered()
    if saved:
        # Never silently replace a user's explicit choice when the drive is offline.
        return saved
    found = candidates()
    if deep and time.monotonic() - SEARCHED[0] > 600:
        SEARCHED[0] = time.monotonic()
        import itertools
        found = itertools.chain(found, _searched())
    for root in found:
        if valid_v2ray(root):
            remember(root)
            return root
    return Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "v2rayN"


def remember(root, *, required=False):
    global _root, ROOT
    root = Path(root)
    try:
        if remembered() != root:
            V2RAY_PATH.parent.mkdir(parents=True, exist_ok=True)
            temp = V2RAY_PATH.with_suffix(f".{os.getpid()}.{ct.windll.kernel32.GetCurrentThreadId()}.tmp")
            temp.write_text(str(root), encoding="utf-8")
            temp.replace(V2RAY_PATH)
    except OSError:
        if required:
            raise
    _root = ROOT = root


def valid_v2ray(root):
    try:
        return root.is_absolute() and (root / V2RAY_NAME).is_file() and any(
            (d / "guiConfigs/guiNDB.db").is_file() for d in stores(root))
    except OSError:
        return False


_root = None


def root():
    """The v2rayN folder, looked up again whenever the remembered one disappears."""
    global _root, ROOT
    saved = remembered()
    if saved:
        _root = ROOT = saved
        return saved
    if _root is None or not valid_v2ray(_root):
        _root = find_v2ray()
        ROOT = _root
    return _root


class Closed(Exception):
    pass


class TcpRow(ct.Structure):
    _fields_ = [(name, wt.DWORD) for name in ("state", "local", "local_port", "remote", "remote_port", "pid")]


def tcp_table():
    load = ct.WinDLL("iphlpapi").GetExtendedTcpTable
    load.argtypes = (ct.c_void_p, ct.POINTER(wt.DWORD), wt.BOOL, wt.ULONG, ct.c_int, wt.ULONG)
    size = wt.DWORD(0)
    load(None, ct.byref(size), False, socket.AF_INET, 5, 0)
    for _ in range(4):
        buffer = ct.create_string_buffer(size.value)
        result = load(buffer, ct.byref(size), False, socket.AF_INET, 5, 0)
        if result == 0:
            count = wt.DWORD.from_buffer_copy(buffer).value
            return (TcpRow*count).from_buffer_copy(buffer, 4)
        if result != 122:
            break
    raise Closed(tr("Windows не сказала, какие программы сейчас в интернете.", "Windows didn't say which programs are online."))


def local_side(row):
    return socket.inet_ntoa(struct.pack("<I", row.local)), socket.ntohs(row.local_port & 65535)


def remote_side(row):
    return socket.inet_ntoa(struct.pack("<I", row.remote)), socket.ntohs(row.remote_port & 65535)


def connection_owner(peer, server):
    """Process id of a local TCP client connected from `peer` to our `server` address."""
    for row in tcp_table():
        if row.state == 5 and local_side(row) == peer and remote_side(row) == server:
            return row.pid
    return None


def process_details(pid):
    api = ct.WinDLL("kernel32", use_last_error=True)
    api.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    api.OpenProcess.restype = wt.HANDLE
    api.CloseHandle.argtypes = [wt.HANDLE]
    api.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR, ct.POINTER(wt.DWORD)]
    api.GetProcessTimes.argtypes = [wt.HANDLE] + [ct.POINTER(wt.FILETIME)]*4
    handle = api.OpenProcess(0x1000, False, pid)
    if not handle:
        raise Closed(tr("Xray остановился или его заменили.", "Xray stopped or was replaced."))
    try:
        path = ct.create_unicode_buffer(32768)
        length = wt.DWORD(len(path))
        times = [wt.FILETIME() for _ in range(4)]
        if not (api.QueryFullProcessImageNameW(handle, 0, path, ct.byref(length)) and
                api.GetProcessTimes(handle, *(ct.byref(value) for value in times))):
            raise Closed(tr("Не удалось прочитать путь и время запуска Xray.", "Could not read the Xray path or launch time."))
        creation = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
        return Path(path.value).resolve(), (creation-116444736000000000)*100
    finally:
        api.CloseHandle(handle)


def ensure_single(exe):
    if Path(exe).name.casefold() != V2RAY_NAME.casefold():
        return
    others = list(running_folders())
    if len(others) > 1 or any(other != Path(exe).resolve().parent for other in others):
        raise conflict()
    return instance(Path(exe).parent)


def profile_count(folder):
    import sqlite3
    from contextlib import closing
    try:
        uri = (folder / "guiNDB.db").as_uri() + "?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True, timeout=0.2)) as db:
            return db.execute("SELECT COUNT(*) FROM ProfileItem").fetchone()[0]
    except (sqlite3.Error, ValueError):
        return None


def installation_info(folder):
    own = folder / "guiConfigs"
    local = Path(os.environ.get("LOCALAPPDATA", "")) / "v2rayN" / "guiConfigs"
    lines = []
    for path in dict.fromkeys((own, local)):
        if path.is_absolute() and (path / "guiNDB.db").is_file():
            count = profile_count(path)
            number = str(count) if count is not None else "?"
            lines.append(tr(f"Профилей — {number}", f"Profiles — {number}") + f" · {path}")
    if len(lines) > 1:
        lines.append(tr("Найдены две базы. При разных правах запуска v2rayN может открыть разные профили.",
                        "Two databases found. Running v2rayN with different permissions may change the profiles shown."))
    return "\n".join(lines)


def installations():
    """Explicit scan for the picker. Never launch a candidate or change the selection here."""
    from itertools import chain
    running = set(running_folders())
    found = {}
    for folder in chain(candidates(), _searched()):
        if not valid_v2ray(folder):
            continue
        folder = folder.resolve()
        if folder not in found:
            found[folder] = (folder in running, installation_info(folder))
    return sorted(found.items(), key=lambda item: (not item[1][0], item[0] != remembered()))


def v2ray_running(root):
    try:
        return bool(instance(root))
    except OSError:
        return False


ROOT = root()
