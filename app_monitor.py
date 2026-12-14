"""Watch one app while the user looks: its processes and their children, file events in its folders,
its registry keys, startup and services, and where it connects. Everything is read locally.

How each part is seen (and what it cannot see) is listed in CAPABILITIES and shown in the window:
* processes: psutil, every 2 s (the app and all its child processes);
* files: ReadDirectoryChangesW on the app's folders (created, changed, renamed, deleted, folders created —
  event-driven, no polling, but Windows does not say which process did it), plus the files the app's
  processes hold open (read or write, with PID; sampled every 6 s);
* registry: RegNotifyChangeKeyValue on the app's keys, Run keys and services, then a diff of values;
* network: the TCP table (gate.tcp_table, IPv4 with PID and state) and psutil for IPv6 and UDP;
  host names only from Windows' DNS cache, never guessed.
A kernel ETW session would give the process of every file operation, but needs administrator rights;
it is not used, and the window says so.
"""
from collections import deque
from dataclasses import dataclass, field
import ctypes
from ctypes import wintypes as wt
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import threading
import time

import psutil

import app_cleanup
from i18n import tr
import product

KNOWN = product.data_dir() / "known-destinations.json"
SNAPSHOTS = product.data_dir() / "snapshots"
RUN_KEYS = (r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce")
SERVICES = r"SYSTEM\CurrentControlSet\Services"
TELEMETRY_WORDS = re.compile(r"telemetry|analytic|metric|statistic|sentry|crash|bugsnag|appcenter|segment\.io|"
                             r"mixpanel|amplitude|datadog|newrelic|appsflyer|app-measurement|clarity\.ms|hotjar|"
                             r"beacon|pixel|vortex|watson", re.I)
MULTI_SUFFIX = {"co.uk", "com.au", "co.jp", "com.br", "com.tr", "co.kr", "com.cn", "com.ru", "org.ru", "net.ru"}
EVENT_LIMIT = 5000
OPEN_FILES_BATCH = 2         # processes whose open files are read per look (the query costs ~70 ms each)

# What a connection is known to be. Only "listed" and "local" are facts; "named" is a guess from the name.
PURPOSES = {
    "listed": ("реклама или слежка — адрес в списке трекеров", "ads or tracking — the address is on the tracker list"),
    "named": ("похоже на диагностику — по имени адреса, не проверено",
              "looks like diagnostics — by the address name, not verified"),
    "local": ("этот компьютер или локальная сеть", "this computer or the local network"),
    "unknown": ("назначение неизвестно (трафик зашифрован)", "purpose unknown (traffic is encrypted)"),
}

CAPABILITIES = [
    (True, ("Процессы программы и все дочерние процессы, их запуск и завершение",
            "The app's processes and all child processes, their start and end")),
    (True, ("Создание, изменение, переименование и удаление файлов и папок в папках программы — сразу, "
            "по событиям Windows", "Files and folders created, changed, renamed and deleted in the app's folders — "
                                   "as Windows reports them")),
    (True, ("Файлы, которые процессы программы держат открытыми (чтение или запись), с PID",
            "Files the app's processes hold open (read or write), with PID")),
    (True, ("Изменения реестра в разделах программы, автозагрузке и службах", "Registry changes in the app's keys, "
                                                                            "startup and services")),
    (True, ("Сетевые соединения TCP (IPv4 и IPv6) и открытые UDP-порты с процессом и PID",
            "TCP connections (IPv4 and IPv6) and open UDP ports with process and PID")),
    (False, ("Какой именно процесс изменил файл в папке — нужен ETW с правами администратора",
             "Which process changed a file in a folder — needs ETW with administrator rights")),
    (False, ("Короткие чтения файлов: открытые файлы читаются по очереди, по два процесса раз в 4 секунды, "
             "поэтому файл, открытый на несколько секунд, может быть не замечен",
             "Short file reads: open files are read in turn, two processes every 4 seconds, so a file open for a "
             "few seconds may be missed")),
    (False, ("Объём переданных данных по каждому соединению — Windows отдаёт его только администратору",
             "Bytes sent per connection — Windows reports it only to administrators")),
    (False, ("Содержимое трафика и адреса внутри VPN/HTTPS — зашифровано", "Traffic content and addresses inside "
                                                                         "VPN/HTTPS — encrypted")),
    (False, ("Имя сайта, если его нет в DNS-кэше Windows (например, DNS идёт через VPN)",
             "The site name when it is not in Windows' DNS cache (for example DNS goes through the VPN)")),
]


# ------------------------------------------------------------------ names of addresses


class DNS_CACHE_ENTRY(ctypes.Structure):
    pass


DNS_CACHE_ENTRY._fields_ = [("next", ctypes.POINTER(DNS_CACHE_ENTRY)), ("name", wt.LPWSTR),
                            ("type", wt.WORD), ("length", wt.WORD), ("flags", wt.DWORD)]


class DNS_RECORD(ctypes.Structure):
    pass


DNS_RECORD._fields_ = [("next", ctypes.POINTER(DNS_RECORD)), ("name", wt.LPWSTR), ("type", wt.WORD),
                       ("length", wt.WORD), ("flags", wt.DWORD), ("ttl", wt.DWORD), ("reserved", wt.DWORD),
                       ("data", ctypes.c_ubyte * 16)]


def dns_names():
    """{ip: host} from Windows' own DNS cache. DNS_QUERY_NO_WIRE_QUERY: nothing leaves the computer."""
    found = {}
    try:
        api = ctypes.WinDLL("dnsapi")
        table = api.DnsGetCacheDataTable
        table.argtypes = [ctypes.POINTER(ctypes.POINTER(DNS_CACHE_ENTRY))]
        query = api.DnsQuery_W
        query.argtypes = [wt.LPCWSTR, wt.WORD, wt.DWORD, ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(DNS_RECORD)),
                          ctypes.c_void_p]
        free = api.DnsRecordListFree
        free.argtypes = [ctypes.POINTER(DNS_RECORD), ctypes.c_int]
    except (OSError, AttributeError):
        return found
    head = ctypes.POINTER(DNS_CACHE_ENTRY)()
    if not table(ctypes.byref(head)):
        return found
    names, entry = set(), head
    while entry and len(names) < 5000:
        if entry.contents.name and entry.contents.type in (1, 28):
            names.add((entry.contents.name, entry.contents.type))
        entry = entry.contents.next
    for name, kind in names:
        result = ctypes.POINTER(DNS_RECORD)()
        if query(name, kind, 0x10, None, ctypes.byref(result), None) != 0:
            continue
        record = result
        while record:
            data = bytes(record.contents.data)
            if record.contents.type == 1:
                found.setdefault(socket.inet_ntop(socket.AF_INET, data[:4]), name.casefold())
            elif record.contents.type == 28:
                found.setdefault(socket.inet_ntop(socket.AF_INET6, data[:16]), name.casefold())
            record = record.contents.next
        free(result, 1)
    return found


def company(host):
    """The registrable domain: mail.google.com -> google.com."""
    parts = (host or "").casefold().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_SUFFIX:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host or ""


def purpose(host, address):
    try:
        ip = ipaddress.ip_address(address)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return "local"
    except ValueError:
        pass
    if host:
        import privacy_guard
        if privacy_guard.is_tracker(host):
            return "listed"
        if TELEMETRY_WORDS.search(host):
            return "named"
    return "unknown"


def interfaces():
    """{local ip: interface name}."""
    found = {}
    try:
        for name, addresses in psutil.net_if_addrs().items():
            for address in addresses:
                if address.family in (socket.AF_INET, socket.AF_INET6):
                    found[address.address.split("%")[0]] = name
    except (OSError, psutil.Error):
        pass
    return found


TCP_STATES = {1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RECEIVED", 5: "ESTABLISHED", 6: "FIN_WAIT1",
              7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING", 10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE_TCB"}


def connections_of(pids, errors=None):
    """[(pid, protocol, local ip, remote ip, remote port, state)] of these processes. A query Windows refuses
    is added to `errors` (when given) instead of passing for "no connections"."""
    found = []
    try:
        import gate
        for row in gate.tcp_table():
            if row.pid in pids and row.state not in (1, 2):
                local = gate.local_side(row)[0]
                address, port = gate.remote_side(row)
                found.append((row.pid, "TCP", local, address, port, TCP_STATES.get(row.state, str(row.state))))
    except Exception as error:  # ctypes and Windows errors of every kind: reported, never taken for "none"
        if errors is not None:
            errors.append(("tcp", f"{type(error).__name__}: {error}"))
    for pid in pids:
        try:
            for item in psutil.Process(pid).net_connections(kind="inet"):
                v6 = item.family == socket.AF_INET6
                if item.type == socket.SOCK_DGRAM:
                    found.append((pid, "UDP", item.laddr.ip if item.laddr else "", "", item.laddr.port if item.laddr
                                  else 0, ""))
                elif v6 and item.raddr and item.status != "LISTEN":
                    found.append((pid, "TCP", item.laddr.ip, item.raddr.ip, item.raddr.port, item.status))
        except psutil.NoSuchProcess:
            continue
        except (psutil.Error, OSError, RuntimeError) as error:
            if errors is not None:
                errors.append((pid, f"{type(error).__name__}: {error}"))
    return found


# ------------------------------------------------------------------ registry


def registry_keys(group, hive=None):
    """HKCU\\Software subkeys named after the app, its publisher or its exe."""
    import winreg
    hive = hive if hive is not None else winreg.HKEY_CURRENT_USER
    matcher = app_cleanup.Matcher(group.apps or [app_cleanup.App(group.name)])
    wanted = {app_cleanup.key(group.name)}
    found = []
    for base in ("Software", r"Software\WOW6432Node"):
        try:
            with winreg.OpenKey(hive, base) as root:
                names = [winreg.EnumKey(root, i) for i in range(winreg.QueryInfoKey(root)[0])]
        except OSError:
            continue
        for name in names:
            if name.casefold() in ("microsoft", "classes", "policies", "wow6432node", product.APP_ID.casefold()):
                continue
            if matcher.match(name) or app_cleanup.key(name) in wanted:
                found.append(base + "\\" + name)
    return found


def registry_snapshot(paths, hive=None, depth=4, limit=4000):
    """{key\\value: digest} under the given keys."""
    import winreg
    hive = hive if hive is not None else winreg.HKEY_CURRENT_USER
    values, stack = {}, [(path, 0) for path in paths]
    while stack and len(values) < limit:
        path, level = stack.pop()
        try:
            with winreg.OpenKey(hive, path) as key:
                subkeys, count, _ = winreg.QueryInfoKey(key)
                values[path + "\\"] = "key"
                for index in range(count):
                    name, data, kind = winreg.EnumValue(key, index)
                    values[path + "\\" + name] = hashlib.blake2b(repr((kind, data)).encode(), digest_size=8).hexdigest()
                if level < depth:
                    stack.extend((path + "\\" + winreg.EnumKey(key, i), level + 1) for i in range(subkeys))
        except OSError:
            continue
    return values


def run_entries():
    import winreg
    found = {}
    for hive, label in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
        for path in RUN_KEYS:
            try:
                with winreg.OpenKey(hive, path) as key:
                    for index in range(winreg.QueryInfoKey(key)[1]):
                        name, data, _kind = winreg.EnumValue(key, index)
                        found[f"{label}\\{path}\\{name}"] = str(data)
            except OSError:
                continue
    return found


def service_entries():
    """{service: image path} — read only on change notifications."""
    import winreg
    found = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES) as root:
            names = [winreg.EnumKey(root, i) for i in range(winreg.QueryInfoKey(root)[0])]
    except OSError:
        return found
    for name in names:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES + "\\" + name) as key:
                found[name] = str(winreg.QueryValueEx(key, "ImagePath")[0])
        except OSError:
            continue
    return found


class RegistryWatch(threading.Thread):
    """Calls back when anything under one key changes (RegNotifyChangeKeyValue, event-driven)."""

    def __init__(self, hive, path, callback, stop):
        super().__init__(daemon=True)
        self.hive, self.path, self.callback, self.stop = hive, path, callback, stop

    def run(self):
        import winreg
        advapi = ctypes.WinDLL("advapi32")
        kernel = ctypes.WinDLL("kernel32")
        kernel.CreateEventW.restype = wt.HANDLE
        kernel.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
        kernel.CloseHandle.argtypes = [wt.HANDLE]
        advapi.RegNotifyChangeKeyValue.argtypes = [wt.HANDLE, wt.BOOL, wt.DWORD, wt.HANDLE, wt.BOOL]
        try:
            key = winreg.OpenKey(self.hive, self.path, 0, winreg.KEY_NOTIFY | winreg.KEY_READ)
        except OSError:
            return
        event = kernel.CreateEventW(None, False, False, None)
        try:
            while not self.stop.is_set():
                # name, attributes, value and security changes of the whole subtree
                if advapi.RegNotifyChangeKeyValue(wt.HANDLE(key.handle), True, 0xF, event, True) != 0:
                    return
                while not self.stop.is_set():
                    if kernel.WaitForSingleObject(event, 500) == 0:
                        self.callback(self.path)
                        break
        finally:
            kernel.CloseHandle(event)
            key.Close()


# ------------------------------------------------------------------ folders

FILE_ACTIONS = {1: "created", 2: "deleted", 3: "changed", 4: "renamed_from", 5: "renamed_to"}


class FolderWatch(threading.Thread):
    """ReadDirectoryChangesW on one folder tree: Windows pushes events, nothing is polled."""

    def __init__(self, folder, callback, stop):
        super().__init__(daemon=True)
        self.folder, self.callback, self.stop = str(folder), callback, stop
        self.handle = None

    def run(self):
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateFileW.restype = wt.HANDLE
        kernel.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
        kernel.ReadDirectoryChangesW.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD, wt.BOOL, wt.DWORD,
                                                 ctypes.POINTER(wt.DWORD), ctypes.c_void_p, ctypes.c_void_p]
        kernel.CloseHandle.argtypes = [wt.HANDLE]
        # FILE_LIST_DIRECTORY, share all, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS
        handle = kernel.CreateFileW(self.folder, 0x1, 0x7, None, 3, 0x02000000, None)
        if handle in (None, wt.HANDLE(-1).value):
            return
        self.handle = handle
        buffer = ctypes.create_string_buffer(64 * 1024)
        returned = wt.DWORD()
        try:
            while not self.stop.is_set():
                # file name, folder name, size, last write, creation
                ok = kernel.ReadDirectoryChangesW(handle, buffer, len(buffer), True, 0x1 | 0x2 | 0x8 | 0x10 | 0x40,
                                                  ctypes.byref(returned), None, None)
                if not ok or self.stop.is_set():
                    return
                offset = 0
                raw = buffer.raw[:returned.value]
                while raw and offset < len(raw):
                    following, action, length = wt.DWORD.from_buffer_copy(raw, offset).value, \
                        wt.DWORD.from_buffer_copy(raw, offset + 4).value, wt.DWORD.from_buffer_copy(raw, offset + 8).value
                    name = raw[offset + 12: offset + 12 + length].decode("utf-16-le", "replace")
                    self.callback(os.path.join(self.folder, name), FILE_ACTIONS.get(action, "changed"))
                    if not following:
                        break
                    offset += following
        finally:
            kernel.CloseHandle(handle)

    def close(self):
        """Wake the blocked ReadDirectoryChangesW call so the thread ends."""
        if not self.is_alive() or not self.native_id:
            return
        kernel = ctypes.WinDLL("kernel32")
        kernel.OpenThread.restype = wt.HANDLE
        kernel.CancelSynchronousIo.argtypes = [wt.HANDLE]
        kernel.CloseHandle.argtypes = [wt.HANDLE]
        thread = kernel.OpenThread(0x0001, False, self.native_id)   # THREAD_TERMINATE
        if thread:
            kernel.CancelSynchronousIo(thread)
            kernel.CloseHandle(thread)


# ------------------------------------------------------------------ watching


@dataclass
class Endpoint:
    protocol: str
    address: str
    port: int
    host: str = ""
    kind: str = "unknown"
    first: float = 0.0
    last: float = 0.0
    seen: int = 0
    state: str = ""
    interface: str = ""
    new: bool = False
    processes: set = field(default_factory=set)

    @property
    def label(self):
        return self.host or self.address or tr("входящие на свой порт", "incoming on its own port")


@dataclass
class Event:
    at: float
    kind: str            # process, file, open, registry, autostart, service, network
    text: str
    process: str = ""
    pid: int = 0
    operation: str = ""
    target: str = ""
    result: str = ""

    def row(self):
        return {"time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.at)), "kind": self.kind,
                "process": self.process, "pid": self.pid, "operation": self.operation, "target": self.target,
                "result": self.result, "text": self.text}


OPERATIONS = {"created": ("создан", "created"), "deleted": ("удалён", "deleted"), "changed": ("изменён", "changed"),
              "renamed_from": ("переименован из", "renamed from"), "renamed_to": ("переименован в", "renamed to"),
              "folder": ("создана папка", "folder created"), "opened": ("открыт процессом", "open by process")}


def known_destinations():
    try:
        data = json.loads(KNOWN.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


class Monitor:
    def __init__(self, group, *, rules=None, roots=None, clock=time.time, folders=None, watch_system=True):
        self.group = group
        self.rules = rules or app_cleanup.load_rules()
        self.clock = clock
        self.started = clock()
        self.ticks = 0
        self.roots = roots          # callable returning the app's main processes (tests replace it)
        self.processes = {}         # pid -> (name, exe, parent pid)
        self.endpoints = {}
        self.files = {}             # path -> (kind, last operation)
        self.opened = set()         # (pid, path) already logged as open
        self.events = deque(maxlen=EVENT_LIMIT)
        self.count = 0               # events logged in total (the deque keeps the newest)
        self.cursor = 0              # whose open files are read next
        self.denied = set()          # processes whose open files Windows does not show without admin rights
        self.network_errors = {}     # source -> first error text (logged once)
        self.lock = threading.Lock()
        self.names = {}
        self.names_at = 0.0
        self.local = interfaces()
        self.known = set(known_destinations().get(group.name, []))
        self.stop_flag = threading.Event()
        self.threads = []
        folders = list(folders if folders is not None else group.folders) + [
            item.root for item in group.items if item.root is not None]
        self.folders = [Path(folder) for folder in dict.fromkeys(map(str, folders)) if Path(folder).is_dir()]
        for folder in self.folders:
            self.threads.append(FolderWatch(folder, self.on_file, self.stop_flag))
        self.registry_paths = []
        self.registry = {}
        self.autostart, self.services = {}, {}
        try:
            import winreg
            self.registry_paths = registry_keys(group)
            self.registry = registry_snapshot(self.registry_paths)
            for path in self.registry_paths:
                self.threads.append(RegistryWatch(winreg.HKEY_CURRENT_USER, path, self.on_registry, self.stop_flag))
            if watch_system:
                self.autostart = run_entries()
                self.services = service_entries()
                for hive, path in ((winreg.HKEY_CURRENT_USER, RUN_KEYS[0]), (winreg.HKEY_LOCAL_MACHINE, RUN_KEYS[0]),
                                   (winreg.HKEY_LOCAL_MACHINE, SERVICES)):
                    self.threads.append(RegistryWatch(hive, path, self.on_system, self.stop_flag))
        except OSError:
            pass
        for thread in self.threads:
            thread.start()

    def close(self):
        self.stop_flag.set()
        for thread in self.threads:
            if isinstance(thread, FolderWatch):
                thread.close()

    def log(self, kind, text, **details):
        with self.lock:
            self.events.append(Event(self.clock(), kind, text, **details))
            self.count += 1

    # -------------------------------------------------------------- event sources

    def on_file(self, path, action):
        if action == "created" and os.path.isdir(path):
            action = "folder"
        kind = self.rules.classify(path)
        self.files[path] = (kind, action)
        what = app_cleanup.CATEGORIES[kind].label if kind else tr("назначение не определено", "purpose unknown")
        self.log("file", f"{tr(*OPERATIONS[action]).capitalize()}: {path} — {what}", operation=action, target=path,
                 result=tr("выполнено", "done"))

    def on_registry(self, path):
        try:
            fresh = registry_snapshot(self.registry_paths)
        except OSError:
            return
        with self.lock:
            before, self.registry = self.registry, fresh
        for name in sorted(fresh.keys() - before.keys()):
            self.log("registry", tr(f"Реестр: создано {name}", f"Registry: created {name}"), operation="created",
                     target="HKCU\\" + name)
        for name in sorted(before.keys() - fresh.keys()):
            self.log("registry", tr(f"Реестр: удалено {name}", f"Registry: deleted {name}"), operation="deleted",
                     target="HKCU\\" + name)
        for name in sorted(fresh.keys() & before.keys()):
            if fresh[name] != before[name]:
                self.log("registry", tr(f"Реестр: изменено {name}", f"Registry: changed {name}"), operation="changed",
                         target="HKCU\\" + name)

    def on_system(self, path):
        if path == SERVICES:
            fresh = service_entries()
            for name in sorted(fresh.keys() - self.services.keys()):
                self.log("service", tr(f"Зарегистрирована служба {name}: {fresh[name]}",
                                       f"Service registered {name}: {fresh[name]}"), operation="created", target=name)
            for name in sorted(self.services.keys() - fresh.keys()):
                self.log("service", tr(f"Удалена служба {name}", f"Service removed {name}"), operation="deleted",
                         target=name)
            self.services = fresh
            return
        fresh = run_entries()
        for name in sorted(fresh.keys() - self.autostart.keys()):
            self.log("autostart", tr(f"Добавлено в автозагрузку: {name} → {fresh[name]}",
                                     f"Added to startup: {name} → {fresh[name]}"), operation="created", target=name)
        for name in sorted(self.autostart.keys() - fresh.keys()):
            self.log("autostart", tr(f"Убрано из автозагрузки: {name}", f"Removed from startup: {name}"),
                     operation="deleted", target=name)
        self.autostart = fresh

    def tree(self):
        roots = self.roots() if self.roots else app_cleanup.processes(self.group)
        found = {}
        for process in roots:
            for item in [process, *self.children(process)]:
                try:
                    found[item.pid] = (item.name(), item.exe(), item.ppid())
                except (psutil.Error, OSError):
                    continue
        return found

    @staticmethod
    def children(process):
        try:
            return process.children(recursive=True)
        except (psutil.Error, OSError):
            return []

    def sample(self):
        """One look at processes and the network. Kept light: the whole process tree is rebuilt every third
        time (in between only the known processes are checked to be alive), and open files are read for a few
        processes per look in turn, because Windows answers that query slowly."""
        self.ticks += 1
        now = self.clock()
        if self.ticks % 3 == 1 or not self.processes:
            current = self.tree()
        else:
            current = {pid: info for pid, info in self.processes.items() if psutil.pid_exists(pid)}
        for pid, (name, exe, parent) in current.items():
            if pid not in self.processes:
                child = parent in current
                self.log("process", tr(f"Работает {'дочерний ' if child else ''}процесс {name} (PID {pid})",
                                       f"{'Child p' if child else 'P'}rocess {name} is running (PID {pid})"),
                         process=name, pid=pid, operation="started", target=exe)
        for pid, (name, exe, _parent) in self.processes.items():
            if pid not in current:
                self.log("process", tr(f"Процесс {name} завершился", f"Process {name} ended"), process=name, pid=pid,
                         operation="ended", target=exe)
        self.processes = current
        self.watch_network(current, now)
        pids = sorted(pid for pid in current if pid not in self.denied)
        if pids and self.ticks % 2 == 1:
            start = self.cursor % len(pids)
            chosen = (pids[start:] + pids[:start])[:OPEN_FILES_BATCH]
            self.cursor = start + OPEN_FILES_BATCH
            self.watch_open_files({pid: current[pid] for pid in chosen})
        return self.ticks

    def watch_network(self, current, now):
        errors = []
        connections = connections_of(set(current), errors)
        for source, text in errors:
            if source not in self.network_errors:
                self.network_errors[source] = text
                name = current.get(source, (str(source),))[0] if isinstance(source, int) else "TCP"
                self.log("error", tr(f"Не удалось получить сетевые соединения ({name}): {text}",
                                     f"Could not read network connections ({name}): {text}"),
                         process=name if isinstance(source, int) else "", pid=source if isinstance(source, int) else 0,
                         operation="error", result=tr("ошибка наблюдения", "monitoring error"))
        if any(remote for _pid, _protocol, _local, remote, _port, _state in connections) and now - self.names_at > 10:
            self.names.update(dns_names())
            self.names_at = now
        for pid, protocol, local, address, port, state in connections:
            slot = (protocol, address, port if address else (pid, port))
            endpoint = self.endpoints.get(slot)
            if endpoint is None:
                host = self.names.get(address, "")
                endpoint = self.endpoints[slot] = Endpoint(protocol, address, port, host, purpose(host, address), now,
                                                           interface=self.local.get(local, ""))
                tag = company(host) if host else address
                endpoint.new = bool(address) and endpoint.kind != "local" and tag not in self.known
                where = f"{endpoint.label}:{port}" if address else f"UDP :{port}"
                self.log("network", tr(f"{protocol} {where} — {tr(*PURPOSES[endpoint.kind])}",
                                       f"{protocol} {where} — {tr(*PURPOSES[endpoint.kind])}") +
                         (tr(" · новый адрес", " · new address") if endpoint.new else ""),
                         process=current.get(pid, ("?",))[0], pid=pid, operation=state or "open",
                         target=f"{address}:{port}" if address else f":{port}")
            endpoint.last, endpoint.state = now, state
            endpoint.seen += 1
            endpoint.processes.add(f"{current.get(pid, ('?',))[0]} ({pid})")

    def watch_open_files(self, current):
        windows = os.environ.get("SystemRoot", r"C:\Windows").casefold()
        for pid, (name, _exe, _parent) in current.items():
            try:
                for item in psutil.Process(pid).open_files():
                    if item.path.casefold().startswith(windows) or (pid, item.path) in self.opened:
                        continue
                    self.opened.add((pid, item.path))
                    kind = self.rules.classify(item.path)
                    self.files[item.path] = (kind, "opened")
                    what = app_cleanup.CATEGORIES[kind].label if kind else tr("назначение не определено",
                                                                                "purpose unknown")
                    self.log("open", tr(f"Открыт файл: {item.path} — {what}", f"File open: {item.path} — {what}"),
                             process=name, pid=pid, operation="opened", target=item.path)
            except psutil.AccessDenied:
                self.denied.add(pid)
                self.log("open", tr(f"Открытые файлы процесса {name} не видны без прав администратора",
                                    f"Open files of {name} are not visible without administrator rights"),
                         process=name, pid=pid, operation="denied", result=tr("нет доступа", "access denied"))
            except (psutil.Error, OSError):
                continue

    # -------------------------------------------------------------- results

    def remember_destinations(self):
        """Mark what was seen as usual for this app: only new addresses are flagged next time."""
        data = known_destinations()
        seen = {company(endpoint.host) if endpoint.host else endpoint.address for endpoint in self.endpoints.values()
                if endpoint.address and endpoint.kind != "local"}
        data[self.group.name] = sorted(set(data.get(self.group.name, [])) | seen)
        import automatic
        automatic.write_json(KNOWN, data)
        self.known = set(data[self.group.name])
        for endpoint in self.endpoints.values():
            endpoint.new = False

    def observed_items(self):
        """Files outside the known folders that the app was seen touching: confirmed by observation."""
        inside = [os.path.normcase(str(folder)) for folder in self.folders]
        items = []
        for path, (kind, _how) in list(self.files.items()):
            normal = os.path.normcase(path)
            if any(normal.startswith(folder + os.sep) for folder in inside) or not os.path.isfile(path):
                continue
            size, created, modified, hidden = app_cleanup.stats(path)
            items.append(app_cleanup.Item(self.group.name, Path(path), kind or "unknown", size, (), 0, created,
                                          modified, hidden, app_cleanup.CONFIRMED, Path(path).parent))
        return items

    def destinations(self):
        """[(company or address, kind, hosts, sightings, new)] grouped, the most worrying first."""
        grouped = {}
        for endpoint in self.endpoints.values():
            if not endpoint.address:
                continue
            name = company(endpoint.host) if endpoint.host else endpoint.address
            slot = grouped.setdefault((name, endpoint.kind), [set(), 0, False])
            slot[0].add(endpoint.label)
            slot[1] += endpoint.seen
            slot[2] = slot[2] or endpoint.new
        order = ["listed", "named", "unknown", "local"]
        return sorted(((name, kind, sorted(hosts), seen, new) for (name, kind), (hosts, seen, new) in grouped.items()),
                      key=lambda row: (order.index(row[1]), not row[4], -row[3]))

    def report(self):
        """Short sentences about what was seen while watching."""
        minutes = max(1, round((self.clock() - self.started) / 60))
        lines = []
        names = sorted({name for name, _exe, _parent in self.processes.values()})
        if names:
            lines.append(tr(f"Сейчас работает процессов: {len(self.processes)} ({', '.join(names[:5])}).",
                            f"Processes running now: {len(self.processes)} ({', '.join(names[:5])})."))
        else:
            lines.append(tr("Программа сейчас не запущена: запусти её, чтобы увидеть, что она делает.",
                            "The app is not running: start it to see what it does."))
        rows = [row for row in self.destinations() if row[1] != "local"]
        if rows:
            lines.append(tr(f"За {minutes} мин. связывалась с адресами ({len(rows)}):",
                            f"In {minutes} min it contacted {len(rows)} addresses:"))
            for name, kind, _hosts, _seen, new in rows[:12]:
                lines.append(f"  • {name} — {tr(*PURPOSES[kind])}" + (tr(" · новый", " · new") if new else ""))
            if not any(endpoint.host for endpoint in self.endpoints.values()):
                lines.append(tr("Имён сайтов нет в DNS-кэше Windows (вероятно, DNS идёт через VPN), поэтому "
                                "показаны только адреса.",
                                "Site names are not in Windows' DNS cache (DNS probably goes through the VPN), so "
                                "only addresses are shown."))
        elif names:
            lines.append(tr("В сеть пока не выходила.", "No network connections so far."))
        network_files = [path for path, (kind, _how) in self.files.items()
                         if kind and app_cleanup.CATEGORIES[kind].network]
        if self.files:
            lines.append(tr(f"Файлов затронуто: {len(self.files)}, из них связанных с сетью: {len(network_files)}.",
                            f"Files touched: {len(self.files)}, network-related: {len(network_files)}."))
        counts = {kind: sum(1 for event in self.events if event.kind == kind)
                  for kind in ("registry", "autostart", "service")}
        if counts["registry"]:
            lines.append(tr(f"Изменений в реестре программы: {counts['registry']}.",
                            f"Changes in the app's registry keys: {counts['registry']}."))
        if counts["autostart"] or counts["service"]:
            lines.append(tr("Во время наблюдения менялись автозагрузка или службы Windows — см. журнал.",
                            "Startup or Windows services changed while watching — see the log."))
        return lines

    def export(self, path):
        """The log and connections as JSON; user names in paths are masked."""
        import diagnostics
        data = {"app": self.group.name, "started": self.started, "exported": time.time(),
                "limits": [tr(*text) for ok, text in CAPABILITIES if not ok],
                "events": [{key: diagnostics.mask(value) if isinstance(value, str) else value
                            for key, value in event.row().items()} for event in list(self.events)],
                "connections": [{"protocol": e.protocol, "address": e.address, "port": e.port, "host": e.host,
                                 "purpose": tr(*PURPOSES[e.kind]), "state": e.state, "interface": e.interface,
                                 "first_seen": e.first, "last_seen": e.last, "processes": sorted(e.processes),
                                 "new": e.new} for e in self.endpoints.values()]}
        Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")


# ------------------------------------------------------------------ before / after snapshots


def snapshot(group):
    """State of one app for a before/after comparison: its registry keys, files, startup and services."""
    files = {}
    for folder in group.folders:
        for root, dirs, names in os.walk(folder):
            dirs[:] = [name for name in dirs if not os.path.islink(os.path.join(root, name))]
            for name in names:
                path = os.path.join(root, name)
                try:
                    info = os.stat(path)
                    files[path] = [info.st_size, int(info.st_mtime)]
                except OSError:
                    continue
                if len(files) > 50000:
                    break
    try:
        registry = registry_snapshot(registry_keys(group))
        autostart, services = run_entries(), service_entries()
    except OSError:
        registry, autostart, services = {}, {}, {}
    return {"app": group.name, "at": time.time(), "files": files, "registry": registry, "autostart": autostart,
            "services": services}


def save_snapshot(group, data=None):
    import automatic
    data = data or snapshot(group)
    SNAPSHOTS.mkdir(parents=True, exist_ok=True)
    automatic.write_json(SNAPSHOTS / (app_cleanup.slug(group.name) + ".json"), data)
    return data


def load_snapshot(group):
    try:
        return json.loads((SNAPSHOTS / (app_cleanup.slug(group.name) + ".json")).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def compare(before, after):
    """{part: (added, removed, changed)} between two snapshots."""
    result = {}
    for part in ("files", "registry", "autostart", "services"):
        old, new = before.get(part, {}), after.get(part, {})
        result[part] = (sorted(new.keys() - old.keys()), sorted(old.keys() - new.keys()),
                        sorted(name for name in new.keys() & old.keys() if new[name] != old[name]))
    return result


def profile(group):
    """What an app keeps on disk that matters for privacy, in short sentences."""
    totals = {}
    for item in group.items:
        totals.setdefault(item.kind, 0)
        totals[item.kind] += item.size
    size = app_cleanup.size_text
    lines = []
    if "login" in totals:
        lines.append(tr("Хранит вход в аккаунты (cookies, сеансы, токены): по ним сайты и сервисы узнают тебя.",
                        "Keeps you signed in (cookies, sessions, tokens): sites and services recognise you by them."))
    if "identity" in totals:
        lines.append(tr("Хранит постоянный идентификатор устройства или лицензию.",
                        "Keeps a permanent device id or license."))
    if "keys" in totals:
        lines.append(tr("Здесь лежат ключи или учётные данные.", "Keys or credentials are stored here."))
    if "telemetry" in totals:
        lines.append(tr(f"Копит телеметрию для отправки разработчику: {size(totals['telemetry'])}.",
                        f"Collects telemetry for its developer: {size(totals['telemetry'])}."))
    if "crash" in totals:
        lines.append(tr(f"Хранит отчёты о сбоях: {size(totals['crash'])}.", f"Keeps crash reports: {size(totals['crash'])}."))
    web = totals.get("cache", 0) + totals.get("sw_cache", 0)
    if web:
        lines.append(tr(f"Хранит копии загруженного из сети: {size(web)}.", f"Keeps copies of downloaded data: {size(web)}."))
    if "logs" in totals:
        lines.append(tr(f"Ведёт журналы: {size(totals['logs'])}.", f"Writes logs: {size(totals['logs'])}."))
    if group.engines:
        lines.append(tr("Устроена на: ", "Built on: ") + ", ".join(sorted(group.engines)) + ".")
    lines.append(tr("Принадлежность данных: ", "Ownership of the data: ") + tr(*app_cleanup.CONFIDENCE[group.confidence]) +
                 ".")
    return lines
