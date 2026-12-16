"""Local data of apps: find it, say what it is and whose it is, clean it, reset an app with a backup.

How data is found (nothing is hard-coded per program):
* installed apps come from the Uninstall registry, Start menu shortcuts and Store (AppX) package folders;
* data folders are looked for in Roaming, Local, LocalLow, ProgramData, Packages, Temp and the hidden
  dot-folders of the profile, plus logs and crash dumps inside each app's install folder;
* `search_everywhere` walks every fixed drive for folders named after one app (on request, cancellable);
* app_monitor adds files the running app was seen touching.

What data is comes from RULES (patterns of names, never program names), extendable with
app-cleanup-rules.json. Ownership is "confirmed" (exe, install folder, observed) or "presumed"
(product or publisher name); a folder that matches nothing is "unknown".
Nothing runs in the background: a scan happens only when asked for.
"""
from dataclasses import dataclass, field
import fnmatch
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile
import threading
import time
import zipfile

from i18n import tr
import product

DAY = 86400
MAX_DEPTH = 8
LEFTOVER_AGE = 180 * DAY
RULES_FILE = product.data_dir() / "app-cleanup-rules.json"
BACKUPS = product.data_dir() / "app-backups"
OPERATION = product.data_dir() / "app-cleanup-operation.json"
BACKUP_DAYS, BACKUPS_PER_APP = 90, 5


class Cancelled(Exception):
    pass


@dataclass(frozen=True)
class Category:
    ru: str
    en: str
    family: str           # one of FAMILIES
    risk: str             # low, medium, high
    then_ru: str          # what happens after deleting it
    then_en: str
    protected: bool = False
    checked: bool = False
    regenerated: bool = False
    network: bool = False
    deletable: bool = True

    @property
    def label(self):
        return tr(self.ru, self.en)

    @property
    def consequence(self):
        return tr(self.then_ru, self.then_en)


FAMILIES = {
    "cache": ("Кэш", "Cache"), "temp": ("Временные данные", "Temporary data"), "logs": ("Журналы", "Logs"),
    "diagnostic": ("Диагностические данные", "Diagnostic data"), "config": ("Конфигурация", "Configuration"),
    "settings": ("Пользовательские настройки", "User settings"), "auth": ("Данные авторизации", "Sign-in data"),
    "project": ("Пользовательские проекты", "User projects"), "service": ("Служебные данные", "Service data"),
    "unknown": ("Неопознанные файлы", "Unidentified files"),
}
SAFE_FAMILIES = {"cache", "temp"}
RISKS = {"low": ("низкий", "low"), "medium": ("средний", "medium"), "high": ("высокий", "high")}
REBUILT = ("Программа создаст их заново. В первый раз она может открыться чуть медленнее.",
           "The program creates them again. It may open a little slower the first time.")

CATEGORIES = {
    "cache": Category("Кэш: файлы, которые программа скачает или создаст заново",
                      "Cache: files the app downloads or rebuilds by itself", "cache", "low", *REBUILT,
                      checked=True, regenerated=True, network=True),
    "code_cache": Category("Кэш скомпилированного кода (Electron, Chromium)", "Compiled code cache (Electron, Chromium)",
                           "cache", "low", *REBUILT, checked=True, regenerated=True),
    "gpu_cache": Category("Кэш шейдеров видеокарты", "Graphics shader cache", "cache", "low", *REBUILT,
                          checked=True, regenerated=True),
    "sw_cache": Category("Сохранённые копии сайтов внутри программы (Service Worker)",
                         "Offline copies of web pages inside the app (Service Worker)", "cache", "low",
                         "Страницы внутри программы загрузятся из сети заново; без сети они не откроются.",
                         "Pages inside the app load from the network again; offline they will not open.",
                         checked=True, regenerated=True, network=True),
    "package_cache": Category("Кэш пакетов разработчика (npm, pip, cargo, go…)",
                              "Developer package cache (npm, pip, cargo, go…)", "cache", "low",
                              "Пакеты скачаются снова при следующей сборке: нужна сеть и время.",
                              "Packages download again on the next build: needs network and time.",
                              checked=True, regenerated=True, network=True),
    "temp": Category("Временные файлы", "Temporary files", "temp", "low",
                     "Ничего: занятые файлы пропускаются.", "Nothing: files in use are skipped.",
                     checked=True, regenerated=True),
    "stale": Category("Остатки обновлений: старые версии и установщики", "Update leftovers: old versions and installers",
                      "temp", "low", "Откатиться на старую версию программы будет нельзя.",
                      "Rolling back to the old version will not be possible.", checked=True, regenerated=True),
    "logs": Category("Журналы работы программы", "The app's logs", "logs", "low",
                     "Пропадёт история ошибок, которая бывает нужна поддержке.",
                     "The error history support may ask for is lost.", checked=True, regenerated=True),
    "telemetry": Category("Телеметрия и аналитика, подготовленные к отправке",
                          "Telemetry and analytics waiting to be sent", "diagnostic", "low",
                          "Не отправленные ещё сведения не уйдут разработчику.",
                          "Data not yet sent will not reach the developer.",
                          checked=True, regenerated=True, network=True),
    "crash": Category("Отчёты о сбоях (могут отправляться разработчику)", "Crash reports (may be sent to the developer)",
                      "diagnostic", "low", "Разработчик не получит эти отчёты о сбоях.",
                      "The developer will not get these crash reports.", checked=True, regenerated=True, network=True),
    "config": Category("Файлы конфигурации", "Configuration files", "config", "medium",
                       "Программа вернётся к настройкам по умолчанию в этой части.",
                       "The app falls back to defaults for this part."),
    "settings": Category("Пользовательские настройки и списки (закладки, история, предпочтения)",
                         "User settings and lists (bookmarks, history, preferences)", "settings", "medium",
                         "Пропадут ваши настройки, закладки или история в этой программе.",
                         "Your settings, bookmarks or history in this app are lost."),
    "leftover": Category("Похоже на остаток удалённой программы", "Looks like a leftover of a removed app",
                         "unknown", "medium", "Если программа всё же нужна, её настройки пропадут. Проверьте путь.",
                         "If the app is still used its settings are lost. Check the path."),
    "login": Category("Данные входа: cookies, сеансы, токены", "Sign-in data: cookies, sessions, tokens", "auth", "high",
                      "Придётся заново входить в аккаунты; открытые сеансы пропадут.",
                      "You will have to sign in again; open sessions are lost.", protected=True, network=True),
    "keys": Category("Ключи и учётные данные", "Keys and credentials", "auth", "high",
                     "Ключи нельзя восстановить без копии: доступ к серверам и подписи пропадёт.",
                     "Keys cannot be recovered without a copy: access to servers and signatures is lost.",
                     protected=True, network=True),
    "identity": Category("Идентификатор устройства или лицензия", "Device identifier or license", "service", "high",
                         "Программа может потребовать заново активировать лицензию или войти.",
                         "The app may ask to activate the license or sign in again.", protected=True, network=True),
    "project": Category("Похоже на проект пользователя", "Looks like a user project", "project", "high",
                        "Ваша работа. Отсюда не удаляется.", "Your work. It is never deleted from here.",
                        protected=True, deletable=False),
    "unknown": Category("Остальные файлы: назначение не определено", "Other files: purpose unknown", "unknown", "high",
                        "Неизвестно — поэтому отсюда не удаляется. Удалить можно только сбросом с копией.",
                        "Unknown — so it is not deleted from here. Only a reset with a backup removes it.",
                        protected=True, deletable=False),
}

RULES = {
    # Folders: the last parts of the path, matched without case; the longest pattern wins.
    "dirs": [
        ["Cache", "cache"], ["Cache_Data", "cache"], ["Code Cache", "code_cache"], ["GPUCache", "gpu_cache"],
        ["DawnCache", "gpu_cache"], ["DawnGraphiteCache", "gpu_cache"], ["DawnWebGPUCache", "gpu_cache"],
        ["GrShaderCache", "gpu_cache"], ["ShaderCache", "gpu_cache"], ["shader-cache", "gpu_cache"],
        ["D3DSCache", "gpu_cache"], ["NVIDIA/DXCache", "gpu_cache"], ["NVIDIA/GLCache", "gpu_cache"],
        ["Service Worker/CacheStorage", "sw_cache"], ["Service Worker/ScriptCache", "sw_cache"],
        ["Application Cache", "sw_cache"], ["OfflineCache", "sw_cache"],
        ["Crashpad", "crash"], ["Crash Reports", "crash"], ["CrashDumps", "crash"], ["crashes", "crash"],
        ["minidumps", "crash"], ["Sentry", "telemetry"], ["*telemetry*", "telemetry"], ["*analytics*", "telemetry"],
        ["BrowserMetrics", "telemetry"], ["DeferredBrowserMetrics", "telemetry"], ["datareporting", "telemetry"],
        ["component_crx_cache", "cache"], ["extensions_crx_cache", "cache"], ["Media Cache", "cache"],
        ["cache2", "cache"], ["startupCache", "cache"], ["jumpListCache", "cache"], ["thumbnails", "cache"],
        ["caches", "cache"], ["AC/INetCache", "cache"], ["AC/Temp", "temp"], ["TempState", "temp"],
        ["logs", "logs"], ["log", "logs"], ["temp", "temp"], ["tmp", "temp"],
        ["SquirrelTemp", "stale"], ["Update/*.tmp", "stale"],
        ["npm-cache", "package_cache"], [".npm/_cacache", "package_cache"], ["pip/cache", "package_cache"],
        ["Yarn/Cache", "package_cache"], ["Yarn/Berry/cache", "package_cache"], ["pnpm-cache", "package_cache"],
        ["pnpm/store", "package_cache"], ["go-build", "package_cache"], ["go/pkg/mod/cache", "package_cache"],
        [".cargo/registry/cache", "package_cache"], [".cargo/registry/src", "package_cache"],
        [".cargo/git/checkouts", "package_cache"], [".gradle/caches", "package_cache"],
        [".m2/repository", "package_cache"], [".nuget/packages", "package_cache"], ["NuGet/v3-cache", "package_cache"],
        [".bun/install/cache", "package_cache"], ["uv/cache", "package_cache"], ["pypoetry/Cache", "package_cache"],
        ["Composer/cache", "package_cache"], ["deno/deps", "package_cache"], ["deno/npm", "package_cache"],
        [".cache/*", "cache"],
        ["User/globalStorage", "settings"], ["User/workspaceStorage", "settings"],
    ],
    # Loose files, collected per folder.
    "files": [
        ["*.log", "logs"], ["*.log.[0-9]*", "logs"], ["*.log.old", "logs"], ["*.dmp", "crash"], ["*.mdmp", "crash"],
        ["*.tmp", "temp"], ["packages/*.nupkg", "stale"], ["*.pma", "telemetry"],
        ["Preferences", "settings"], ["Secure Preferences", "settings"], ["prefs.js", "settings"],
        ["user.js", "settings"], ["Bookmarks*", "settings"], ["History", "settings"], ["places.sqlite", "settings"],
        ["settings.json", "settings"], ["keybindings.json", "settings"],
        ["*.json", "config"], ["*.ini", "config"], ["*.cfg", "config"], ["*.conf", "config"], ["*.config", "config"],
        ["*.toml", "config"], ["*.yaml", "config"], ["*.yml", "config"], ["*.xml", "config"], ["*.plist", "config"],
    ],
    # Never deleted automatically: shown with a lock and left unticked.
    "protect": [
        ["Cookies", "login"], ["Cookies-journal", "login"], ["Login Data*", "login"], ["Local State", "login"],
        ["Web Data*", "login"], ["Network", "login"], ["Local Storage", "login"], ["Session Storage", "login"],
        ["IndexedDB", "login"], ["databases", "login"], ["Safe Browsing Cookies*", "login"],
        ["cookies.sqlite*", "login"], ["logins.json", "login"], ["key4.db", "login"], ["key3.db", "login"],
        ["cert9.db", "login"], ["signons.sqlite", "login"], ["*token*", "login"], ["*session*.json", "login"],
        ["auth*.json", "login"], ["tdata", "login"], ["*keyring*", "keys"], ["*keychain*", "keys"],
        ["*secret*", "keys"], ["*credential*", "keys"], [".git-credentials", "keys"], [".netrc", "keys"],
        ["_netrc", "keys"], [".npmrc", "keys"], [".pypirc", "keys"], [".ssh", "keys"], [".gnupg", "keys"],
        ["gnupg", "keys"], [".aws", "keys"], [".azure", "keys"], [".kube", "keys"], [".docker", "keys"],
        [".pki", "keys"], ["*.pem", "keys"], ["*.key", "keys"], ["*.pfx", "keys"], ["*.p12", "keys"],
        ["*.kdbx", "keys"], ["id_rsa*", "keys"], ["id_ed25519*", "keys"], ["id_ecdsa*", "keys"], ["*.ovpn", "keys"],
        ["machine-id", "identity"], ["machineid*", "identity"], ["machine_id*", "identity"],
        ["*device_id*", "identity"], ["*deviceid*", "identity"], ["*device-id*", "identity"],
        ["*installation_id*", "identity"], ["*install_id*", "identity"], ["*client_id*", "identity"],
        ["*.lic", "identity"], ["*.license", "identity"], ["licen[cs]e*", "identity"],
    ],
    # A folder holding one of these is someone's project.
    "projects": [".git", ".hg", ".svn", "package.json", "Cargo.toml", "pyproject.toml", "setup.py", "go.mod",
                 "pom.xml", "build.gradle", "build.gradle.kts", "CMakeLists.txt", "*.sln", "*.csproj", "*.blend",
                 "*.aep", "*.prproj", "*.psd", "*.kra", "*.drp"],
    # Code and installed tools: never looked into for caches.
    "no_descend": ["node_modules", "site-packages", "extensions", "toolchains", "lib", "include", "bin", "share",
                   "src", "venv", ".venv", "dist-packages", "WindowsApps"],
    # Windows' own folders at the top of a data folder: not an app, never a leftover.
    "system": ["Microsoft", "Packages", "Temp", "Programs", "Comms", "ConnectedDevicesPlatform",
               "PlaceholderTileLogoFolder", "Publishers", "Package Cache", "Microsoft Help", "Application Data",
               "History", "Temporary Internet Files", "VirtualStore", "Windows*", "ssh", "regid.*", "{*}",
               "USOShared", "USOPrivate", "SoftwareDistribution", "Desktop", "Documents", "Start Menu",
               "Templates", "Favorites", "Microsoft OneDrive", "Packages*", "Intel", "IsolatedStorage",
               "Downloaded Installations", "CrashDumps", "D3DSCache"],
    # Folders that hold several app folders (looked into only for installed apps).
    "containers": ["Microsoft"],
    # Versioned siblings: all but the newest are outdated (Squirrel updaters keep app-1.2.3 folders).
    "versions": [r"app-(\d+(?:\.\d+)+)"],
    # Known places outside the usual data folders: [place kind, relative path, kind, owner].
    "spots": [["home", "go/pkg/mod/cache", "package_cache", "Go"]],
    # Kinds looked for inside install folders and folders found elsewhere (program files are never listed).
    "install_kinds": ["logs", "crash", "temp", "telemetry", "stale"],
}

PUBLISHER_NOISE = re.compile(r"\b(inc|llc|ltd|limited|corp|corporation|co|gmbh|s\.?r\.?o|ag|sa|bv|ab|oy|plc|pty|"
                             r"software|technologies|technology|labs?|games|studios?|foundation|group)\b\.?", re.I)
VERSION_NOISE = re.compile(r"\(.*?\)|\bv?\d+(?:\.\d+)+\b|\b(x64|x86|64-bit|32-bit|amd64|arm64)\b", re.I)
JOURNAL = re.compile(r"\d{6}\.log")  # LevelDB write-ahead logs hold data, not messages
GENERIC = {"app", "apps", "common", "data", "user", "users", "local", "roaming", "software", "tools", "tool",
           "driver", "drivers", "runtime", "service", "services", "update", "updater", "setup", "installer",
           "program", "programs", "microsoft", "windows", "system", "helper", "launcher", "client", "desktop",
           "config", "settings", "cache", "temp", "logs", "files", "shared", "default", "documents", "downloads"}
CONFIRMED, PRESUMED, UNKNOWN = "confirmed", "presumed", "unknown"
CONFIDENCE = {CONFIRMED: ("подтверждено", "confirmed"), PRESUMED: ("предположительно", "presumed"),
              UNKNOWN: ("не определено", "unknown")}


def key(text):
    return re.sub(r"[^0-9a-zа-яё]+", "", (text or "").casefold())


def product_key(name):
    return key(VERSION_NOISE.sub(" ", name or ""))


def publisher_key(name):
    return key(PUBLISHER_NOISE.sub(" ", name or ""))


def size_text(value):
    units = (tr("Б", "B"), tr("КБ", "KB"), tr("МБ", "MB"), tr("ГБ", "GB"), tr("ТБ", "TB"))
    value = float(value)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.0f} {unit}" if unit == units[0] else f"{value:.1f} {unit}".replace(".0 ", " ")
        value /= 1024


# ------------------------------------------------------------------ rules


def _pattern(text):
    return tuple(re.compile(fnmatch.translate(part), re.I) for part in PurePosixPath(text).parts)


class Rules:
    """Compiled classifier rules. User rules come first, so they win over the built-in ones."""

    def __init__(self, data):
        def table(name):
            rows = [(_pattern(pattern), kind) for pattern, kind in data.get(name, []) if kind in CATEGORIES]
            return sorted(rows, key=lambda row: -len(row[0]))
        self.dirs, self.files, self.protected = table("dirs"), table("files"), table("protect")
        self.projects = [re.compile(fnmatch.translate(name), re.I) for name in data.get("projects", [])]
        self.skip = {name.casefold() for name in data.get("no_descend", [])}
        self.system = [re.compile(fnmatch.translate(name), re.I) for name in data.get("system", [])]
        self.containers = {name.casefold() for name in data.get("containers", [])}
        self.versions = [re.compile(text, re.I) for text in data.get("versions", [])]
        self.spots = [tuple(row) for row in data.get("spots", []) if len(row) == 4 and row[2] in CATEGORIES]
        self.install_kinds = set(data.get("install_kinds", []))

    @staticmethod
    def _match(table, trail):
        for parts, kind in table:
            if len(trail) >= len(parts) and all(rx.fullmatch(name) for rx, name in zip(parts, trail[-len(parts):])):
                return kind
        return None

    def dir_kind(self, trail):
        return self._match(self.dirs, trail)

    def file_kind(self, trail):
        return self._match(self.files, trail)

    def protect(self, trail):
        return self._match(self.protected, trail)

    def is_project(self, names):
        return any(rx.fullmatch(name) for name in names for rx in self.projects)

    def is_system(self, name):
        return any(rx.fullmatch(name) for rx in self.system)

    def stale_versions(self, names):
        """Names (casefolded) of older versioned siblings."""
        out = set()
        for rx in self.versions:
            found = []
            for name in names:
                match = rx.fullmatch(name)
                if match:
                    found.append((tuple(int(x) for x in match.group(1).split(".")), name.casefold()))
            if len(found) > 1:
                found.sort()
                out.update(name for _, name in found[:-1])
        return out

    def classify(self, path):
        """What a single path is: a CATEGORIES key or None."""
        parts = Path(path).parts
        for end in range(len(parts), 0, -1):
            trail = parts[max(0, end - 5):end]
            kind = self.protect(trail)
            if kind:
                return kind
            if end < len(parts):
                kind = self.dir_kind(trail)
            elif not JOURNAL.fullmatch(parts[-1]):
                kind = self.file_kind(trail) or self.dir_kind(trail)
            if kind:
                return kind
        return None


def merged(extra):
    data = {name: list(value) for name, value in RULES.items()}
    for name, value in (extra or {}).items():
        if name == "categories" and isinstance(value, dict):
            for kind, info in value.items():
                if isinstance(info, dict) and kind not in CATEGORIES:
                    family = info.get("family") if info.get("family") in FAMILIES else "unknown"
                    CATEGORIES[kind] = Category(str(info.get("ru", kind)), str(info.get("en", kind)), family,
                                                str(info.get("risk", "medium")), str(info.get("then_ru", "")),
                                                str(info.get("then_en", "")), bool(info.get("protected")),
                                                bool(info.get("checked")), bool(info.get("regenerated")),
                                                bool(info.get("network")))
        elif name in data and isinstance(value, list):
            data[name] = list(value) + data[name]
    return data


def load_rules(path=None):
    path = Path(path or RULES_FILE)
    extra = {}
    try:
        extra = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(extra, dict):
            extra = {}
    except (OSError, ValueError):
        pass
    return Rules(merged(extra))


# ------------------------------------------------------------------ apps on this computer


@dataclass
class App:
    name: str
    publisher: str = ""
    folder: Path | None = None
    exes: tuple = ()


def registry_apps():
    import winreg
    base = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for flags in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(hive, base, 0, winreg.KEY_READ | flags) as root:
                    names = [winreg.EnumKey(root, i) for i in range(winreg.QueryInfoKey(root)[0])]
            except OSError:
                continue
            for name in names:
                try:
                    with winreg.OpenKey(hive, base + "\\" + name, 0, winreg.KEY_READ | flags) as item:
                        values = {}
                        for value in ("DisplayName", "Publisher", "InstallLocation", "DisplayIcon"):
                            try:
                                values[value] = str(winreg.QueryValueEx(item, value)[0])
                            except OSError:
                                values[value] = ""
                except OSError:
                    continue
                if not values["DisplayName"].strip():
                    continue
                icon = values["DisplayIcon"].split(",")[0].strip().strip('"')
                exes = (Path(icon).name,) if icon.casefold().endswith(".exe") else ()
                folder = values["InstallLocation"].strip().strip('"')
                folder = Path(folder) if folder else (Path(icon).parent if exes else None)
                yield App(values["DisplayName"].strip(), values["Publisher"].strip(), folder, exes)


def shortcut_apps():
    import site_icons
    import windows_shortcuts
    for link in site_icons.start_menu():
        try:
            target, _arguments = windows_shortcuts.read(link)
        except OSError:
            continue
        if not target or not str(target).casefold().endswith(".exe"):
            continue
        if Path(target).name.casefold() in site_icons.BROWSERS and _arguments:
            continue      # a site saved as an app ("Claude" opening firefox.exe): it is the browser, not the app
        yield App(link.stem, "", Path(target).parent, (Path(target).name,))


def pretty_package(name):
    family = name.split("_")[0]
    title = family.split(".", 1)[-1]
    return re.sub(r"(?<=[a-z])(?=[A-Z])", " ", title.replace(".", " ")) or family


def package_apps(packages):
    """Store (AppX) apps from their data folders: Publisher.Name_hash."""
    try:
        names = [entry.name for entry in os.scandir(packages) if entry.is_dir()]
    except OSError:
        return
    for name in names:
        publisher, _, title = name.split("_")[0].partition(".")
        yield App(pretty_package(name), publisher if title else "", None, ())


def installed_apps(places):
    apps = []
    for source in (registry_apps, shortcut_apps):
        try:
            apps.extend(source())
        except OSError:
            continue
    for place in places:
        if place.kind == "packages":
            apps.extend(package_apps(place.path))
    return apps


class Matcher:
    """Which installed app a folder belongs to and how sure that is."""

    def __init__(self, apps):
        self.products, self.publishers, self.apps = {}, {}, {}
        for app in apps:
            label = VERSION_NOISE.sub(" ", app.name).strip(" -") or app.name
            strong = {key(Path(exe).stem) for exe in app.exes}
            if app.folder is not None:
                strong.add(key(Path(app.folder).name))
            for token, how in [(token, CONFIRMED) for token in strong] + [(product_key(app.name), PRESUMED)]:
                if len(token) >= 3 and token not in GENERIC:
                    known = self.products.get(token)
                    if known is None or (how == CONFIRMED and known[1] != CONFIRMED):
                        self.products[token] = (label, how)
                    self.apps.setdefault(label, []).append(app)
            company = publisher_key(app.publisher)
            if len(company) >= 3 and company not in GENERIC and not company.startswith("microsoft"):
                name = PUBLISHER_NOISE.sub(" ", app.publisher).strip(" ,.") or app.publisher
                self.publishers.setdefault(company, name)
                self.apps.setdefault(self.publishers[company], []).append(app)

    def find(self, folder_name):
        """(label, confidence) or (None, UNKNOWN)."""
        value = key(folder_name)
        if len(value) < 3 or value in GENERIC:
            return None, UNKNOWN
        if value in self.products:
            return self.products[value]
        if value in self.publishers:
            return self.publishers[value], PRESUMED
        best = None
        for token, (label, _how) in self.products.items():
            if len(token) >= 5 and len(value) >= 5 and (token.startswith(value) or value.startswith(token)):
                if best is None or len(token) > len(best[0]):
                    best = (token, label)
        return (best[1], PRESUMED) if best else (None, UNKNOWN)

    def match(self, folder_name):
        return self.find(folder_name)[0]

    def tokens(self, label):
        """Names one app is known by, used to look for it everywhere."""
        return {token for token, (name, _how) in self.products.items() if name == label and len(token) >= 4}


# ------------------------------------------------------------------ found data


@dataclass(frozen=True)
class Place:
    kind: str  # roaming, local, locallow, programdata, packages, temp, home
    path: Path


def default_places():
    local = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    found = [Place("roaming", Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")),
             Place("local", local), Place("locallow", local.parent / "LocalLow"),
             Place("programdata", Path(os.environ.get("PROGRAMDATA") or r"C:\ProgramData")),
             Place("packages", local / "Packages"), Place("temp", Path(tempfile.gettempdir())),
             Place("home", Path.home())]
    return [place for place in found if place.path.is_dir()]


@dataclass
class Item:
    owner: str
    path: Path
    kind: str
    size: int
    files: tuple = ()
    min_age: int = 0
    created: float = 0.0
    modified: float = 0.0
    hidden: bool = False
    confidence: str = UNKNOWN
    root: Path | None = None       # the install or found folder an item lies in, when not a data folder

    @property
    def category(self):
        return CATEGORIES[self.kind]

    @property
    def protected(self):
        return self.category.protected

    @property
    def checked(self):
        return self.category.checked

    @property
    def deletable(self):
        return self.category.deletable

    @property
    def safe(self):
        return self.category.family in SAFE_FAMILIES and self.category.regenerated and not self.protected

    @property
    def network(self):
        return self.category.network

    @property
    def family(self):
        return tr(*FAMILIES[self.category.family])

    @property
    def purpose(self):
        text = self.category.label
        if self.files:
            text += tr(f" · файлов: {len(self.files)}", f" · {len(self.files)} files")
        if self.min_age:
            text += tr(" · старше суток", " · older than a day")
        return text


@dataclass
class Group:
    name: str
    folders: list = field(default_factory=list)
    items: list = field(default_factory=list)
    apps: list = field(default_factory=list)
    engines: set = field(default_factory=set)
    size: int = 0
    installed: bool = True
    system: bool = False
    confidence: str = UNKNOWN

    @property
    def cleanable(self):
        return sum(item.size for item in self.items if item.checked and item.deletable)

    @property
    def can_reset(self):
        return bool(self.folders) and not self.system


def stats(path):
    """(size, created, modified, hidden) of one file or folder entry without following links."""
    try:
        info = os.stat(path, follow_symlinks=False)
    except OSError:
        return 0, 0.0, 0.0, False
    created = getattr(info, "st_birthtime", info.st_ctime)
    hidden = bool(getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_HIDDEN) or Path(path).name.startswith(".")
    return info.st_size, created, info.st_mtime, hidden


def linked(entry):
    try:
        return entry.is_symlink() or entry.is_junction()
    except OSError:
        return True


def tree(path, older_than=None, cancel=None):
    """(size, newest change, holds an .exe) of a folder; links are not followed."""
    size, newest, exe = 0, 0.0, False
    stack = [path]
    while stack:
        if cancel is not None and cancel.is_set():
            raise Cancelled()
        try:
            with os.scandir(stack.pop()) as entries:
                for entry in entries:
                    if linked(entry):
                        continue
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                            newest = max(newest, info.st_mtime)
                            continue
                    except OSError:
                        continue
                    if older_than is not None and info.st_mtime > older_than:
                        continue
                    size += info.st_size
                    newest = max(newest, info.st_mtime)
                    exe = exe or entry.name.casefold().endswith(".exe")
        except OSError:
            continue
    return size, newest, exe


# ------------------------------------------------------------------ scanning

SHARED = ("Windows и общие данные", "Windows and shared data")


class Scanner:
    def __init__(self, places=None, apps=None, rules=None, now=None, cancel=None):
        self.places = list(places if places is not None else default_places())
        self.rules = rules or load_rules()
        self.apps = list(apps) if apps is not None else installed_apps(self.places)
        self.matcher = Matcher(self.apps)
        self.now = now or time.time()
        self.cancel = cancel or threading.Event()
        self.groups = {}
        self.skip_names = {product.APP_ID.casefold(), product.NAME.casefold()}
        self.allowed_kinds = None          # inside install folders only some kinds are looked for
        self.root = None
        self.confidence = UNKNOWN

    def check(self):
        if self.cancel.is_set():
            raise Cancelled()

    def group(self, name, *, installed=True, system=False, confidence=UNKNOWN):
        found = self.groups.get(name)
        if found is None:
            found = self.groups[name] = Group(name, apps=list(self.matcher.apps.get(name, [])),
                                              installed=installed, system=system, confidence=confidence)
        elif confidence == CONFIRMED or (confidence == PRESUMED and found.confidence == UNKNOWN):
            found.confidence = confidence
        return found

    def add(self, group, path, kind, size, files=(), min_age=0):
        if self.allowed_kinds is not None and kind not in self.allowed_kinds and kind != "unknown":
            return False
        _size, created, modified, hidden = stats(path)
        group.items.append(Item(group.name, Path(path), kind, size, tuple(files), min_age, created, modified, hidden,
                                CONFIRMED if group.system else self.confidence, self.root))
        if kind == "package_cache":
            group.engines.add(tr("Консольные инструменты", "Command-line tools"))
        return True

    def tree(self, path, older_than=None):
        return tree(path, older_than, self.cancel)

    def note_engine(self, group, names):
        if {"code cache", "gpucache"} & names or "local state" in names:
            group.engines.add("Chromium / Electron / CEF")
        if "ebwebview" in names:
            group.engines.add("WebView2")
        if {"cache2", "prefs.js", "profiles.ini"} & names:
            group.engines.add("Gecko")

    def walk(self, group, path, trail, depth):
        """Classify one folder; returns (size, classified size)."""
        self.check()
        try:
            with os.scandir(path) as listing:
                entries = list(listing)
        except OSError:
            return 0, 0
        names = {entry.name.casefold() for entry in entries}
        if depth > 1 and self.rules.is_project([entry.name for entry in entries]):
            size = self.tree(path)[0]
            return size, size if self.add(group, path, "project", size) else 0
        self.note_engine(group, names)
        leveldb = "current" in names and any(name.startswith("manifest-") for name in names)
        stale = self.rules.stale_versions([entry.name for entry in entries if not linked(entry) and entry.is_dir()])
        total = classified = 0
        loose = {}
        for entry in entries:
            if linked(entry):
                continue
            sub = trail[-4:] + (entry.name,)
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                continue
            if is_dir:
                kind = self.rules.protect(sub) or self.rules.dir_kind(sub) or (
                    "stale" if entry.name.casefold() in stale else None)
                if kind and (self.allowed_kinds is None or kind in self.allowed_kinds):
                    size = self.tree(entry.path)[0]
                    if self.add(group, entry.path, kind, size):
                        classified += size
                elif depth >= MAX_DEPTH or entry.name.casefold() in self.rules.skip or leveldb or kind:
                    size = self.tree(entry.path)[0]
                else:
                    size, inner = self.walk(group, entry.path, sub, depth + 1)
                    classified += inner
                total += size
                continue
            try:
                size = entry.stat(follow_symlinks=False).st_size
            except OSError:
                continue
            total += size
            kind = self.rules.protect(sub)
            if kind:
                if self.add(group, entry.path, kind, size):
                    classified += size
            elif not leveldb and not JOURNAL.fullmatch(entry.name) and (kind := self.rules.file_kind(sub)):
                bucket = loose.setdefault(kind, [0, []])
                bucket[0] += size
                bucket[1].append(entry.name)
        for kind, (size, files) in loose.items():
            if self.add(group, path, kind, size, files):
                classified += size
        return total, classified

    def data_folder(self, place, path, owner, confidence):
        name = path.name
        if owner is None and place.kind in ("roaming", "local", "locallow", "programdata"):
            size, newest, exe = self.tree(path)
            if not exe and self.now - newest > LEFTOVER_AGE:
                group = self.group(name, installed=False)
                group.folders.append(path)
                group.size += size
                self.confidence = UNKNOWN
                self.add(group, path, "leftover", size)
                return
        installed = owner is not None or place.kind not in ("roaming", "local", "locallow", "programdata")
        group = self.group(owner or name, installed=installed, confidence=confidence)
        group.folders.append(path)
        self.confidence = confidence if owner else UNKNOWN
        size, classified = self.walk(group, path, (place.path.name, name), 1)
        group.size += size
        if size - classified > 0:
            self.add(group, path, "unknown", size - classified)

    def top(self, place, path):
        name = path.name
        if name.casefold() in self.skip_names:
            return
        trail = (place.path.name, name)
        kind = self.rules.protect(trail) or self.rules.dir_kind(trail)
        owner, confidence = self.matcher.find(name)
        if place.kind == "home":
            if not name.startswith("."):
                return
            if kind:
                self.confidence = confidence
                self.add(self.group(owner or name, confidence=confidence), path, kind, self.tree(path)[0])
            else:
                self.data_folder(place, path, owner, confidence)
            return
        if place.kind == "packages":
            owner, confidence = self.matcher.find(pretty_package(name))
            # the package folder name is the package identity itself: ownership is certain
            self.data_folder(place, path, owner or pretty_package(name), CONFIRMED)
            return
        if self.rules.is_system(name):
            if name.casefold() in self.rules.containers:
                try:
                    children = [Path(entry.path) for entry in os.scandir(path)
                                if entry.is_dir(follow_symlinks=False) and not linked(entry)]
                except OSError:
                    return
                for child in children:
                    owner, confidence = self.matcher.find(child.name)
                    if owner:
                        self.data_folder(place, child, owner, confidence)
            elif kind in ("crash", "gpu_cache", "logs"):
                self.add(self.group(tr(*SHARED), system=True, confidence=CONFIRMED), path, kind, self.tree(path)[0])
            return
        if kind:
            self.confidence = confidence
            self.add(self.group(owner or name, confidence=confidence), path, kind, self.tree(path)[0])
            return
        self.data_folder(place, path, owner, confidence)

    def temp(self, place):
        size = self.tree(place.path, older_than=self.now - DAY)[0]
        if size:
            self.add(self.group(tr(*SHARED), system=True, confidence=CONFIRMED), place.path, "temp", size,
                     min_age=DAY)

    def install_folders(self):
        """Logs and crash dumps inside install folders. The program's own files are never listed."""
        seen = set()
        for app in self.apps:
            folder = app.folder
            if folder is None or not install_root_ok(folder):
                continue
            marker = os.path.normcase(os.path.abspath(folder))
            inside = any(marker == os.path.normcase(os.path.abspath(place.path)) or
                         marker.startswith(os.path.normcase(os.path.abspath(place.path)) + os.sep)
                         for place in self.places)   # already looked at as a data folder
            if marker in seen or inside or not Path(folder).is_dir():
                continue
            seen.add(marker)
            label, _how = self.matcher.find(Path(folder).name)
            group = self.group(label or VERSION_NOISE.sub(" ", app.name).strip(), confidence=CONFIRMED)
            self.allowed_kinds, self.root, self.confidence = self.rules.install_kinds, Path(folder), CONFIRMED
            try:
                self.walk(group, folder, (Path(folder).parent.name, Path(folder).name), 1)
            finally:
                self.allowed_kinds, self.root = None, None

    def run(self, progress=None, install=True):
        progress = progress or (lambda *_: None)
        work = []
        for place in self.places:
            if place.kind == "temp":
                work.append((place, None))
                continue
            try:
                entries = sorted(os.scandir(place.path), key=lambda entry: entry.name.casefold())
            except OSError:
                continue
            for entry in entries:
                if not linked(entry) and entry.is_dir(follow_symlinks=False):
                    work.append((place, Path(entry.path)))
        for index, (place, path) in enumerate(work):
            self.check()
            progress(index, len(work) + 1, path.name if path else tr("Временные файлы", "Temporary files"))
            if path is None:
                self.temp(place)
            else:
                self.top(place, path)
        if install:
            progress(len(work), len(work) + 1, tr("Папки установки", "Install folders"))
            self.install_folders()
        for place_kind, relative, kind, owner in self.rules.spots:
            for place in self.places:
                spot = place.path / relative
                if place.kind == place_kind and spot.is_dir():
                    self.confidence = CONFIRMED
                    self.add(self.group(owner, confidence=CONFIRMED), spot, kind, self.tree(spot)[0])
        progress(1, 1, "")
        return finish(self.groups.values())


def finish(groups):
    groups = [group for group in groups if group.items or group.folders]
    for group in groups:
        group.items.sort(key=lambda item: (not item.deletable, item.protected, -item.size))
    groups.sort(key=lambda group: (-group.cleanable, group.name.casefold()))
    return groups


def scan(progress=None, places=None, apps=None, rules=None, cancel=None):
    """Scan, returning (groups, matcher) so one app can then be searched for everywhere."""
    scanner = Scanner(places, apps, rules, cancel=cancel)
    return scanner.run(progress), scanner.matcher


def classify(path, rules=None):
    return (rules or load_rules()).classify(path)


def fixed_drives():
    import psutil
    found = []
    for part in psutil.disk_partitions(all=False):
        options = part.opts or ""
        if "cdrom" not in options and ("fixed" in options or part.fstype in ("NTFS", "ReFS")):
            if Path(part.mountpoint).is_dir():
                found.append(Path(part.mountpoint))
    return found


SKIP_EVERYWHERE = {"windows", "$recycle.bin", "system volume information", "$windows.~bt", "$windows.~ws",
                   "recovery", "programdata", "node_modules", ".git", "winsxs", "appdata", "$sysreset", "msocache"}


def search_everywhere(group, matcher, rules=None, drives=None, depth=6, cancel=None, progress=None):
    """Folders on every fixed drive named after the app, outside the folders already known: presumed items.

    A found folder itself is listed as unidentified (it may hold the user's own files, like downloads);
    only caches, logs, temp files and crash dumps inside it are offered for cleaning."""
    rules = rules or load_rules()
    progress = progress or (lambda *_: None)
    cancel = cancel or threading.Event()
    tokens = set(matcher.tokens(group.name))
    if len(key(group.name)) >= 4:
        tokens.add(key(group.name))
    known = [os.path.normcase(os.path.abspath(path)) for path in group.folders]
    known += [os.path.normcase(os.path.abspath(item.root)) for item in group.items if item.root]
    found, items = [], []
    if not tokens:
        return found, items
    drives = fixed_drives() if drives is None else drives
    for index, drive in enumerate(drives):
        progress(index, len(drives) + 1, str(drive))
        stack = [(str(drive), 0)]
        while stack:
            if cancel.is_set():
                raise Cancelled()
            folder, level = stack.pop()
            try:
                with os.scandir(folder) as listing:
                    entries = [entry for entry in listing if not linked(entry) and entry.is_dir(follow_symlinks=False)]
            except OSError:
                continue
            for entry in entries:
                name = entry.name.casefold()
                if name in SKIP_EVERYWHERE or name in rules.skip:
                    continue
                path = os.path.normcase(os.path.abspath(entry.path))
                if any(path == item or path.startswith(item + os.sep) for item in known):
                    continue
                if key(entry.name) in tokens:
                    found.append(Path(entry.path))
                elif level + 1 < depth:
                    stack.append((entry.path, level + 1))
    scanner = Scanner([], [], rules, cancel=cancel)
    for folder in found:
        holder = Group(group.name)
        scanner.confidence, scanner.root = PRESUMED, folder
        scanner.allowed_kinds = rules.install_kinds | {"cache", "code_cache", "gpu_cache", "sw_cache"}
        size, classified = scanner.walk(holder, folder, (folder.parent.name, folder.name), 1)
        if size - classified > 0:
            scanner.add(holder, folder, "unknown", size - classified)
        items.extend(holder.items)
    progress(1, 1, "")
    return found, items


# ------------------------------------------------------------------ cleaning


def install_root_ok(folder):
    """An install (or found) folder may be cleaned inside, never a drive, Windows, Program Files or a profile root."""
    try:
        folder = Path(os.path.abspath(folder))
    except (OSError, ValueError):
        return False
    banned = {os.path.normcase(os.path.abspath(value)) for value in (
        os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        os.environ.get("ProgramW6432", ""), str(Path.home()), os.environ.get("LOCALAPPDATA", ""),
        os.environ.get("APPDATA", ""), os.environ.get("PROGRAMDATA", "")) if value}
    normal = os.path.normcase(str(folder))
    windows = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows"))
    return (len(folder.parts) >= 3 and normal not in banned and normal != windows
            and not normal.startswith(windows + os.sep))


def allowed(path, places=None, root=None):
    """Only inside a data folder (or the install/found folder the item was seen in), never such a folder
    itself (except the temp folder's contents)."""
    places = default_places() if places is None else list(places)
    try:
        target = Path(os.path.abspath(path))
    except (OSError, ValueError):
        return False
    own = Path(os.path.abspath(product.data_dir()))
    if target == own or target.is_relative_to(own):
        return False
    if root is not None and install_root_ok(root):
        base = Path(os.path.abspath(root))
        if target != base and target.is_relative_to(base):
            return True
    for place in places:
        base = Path(os.path.abspath(place.path))
        if target == base:
            if place.kind == "temp":
                return True
            continue
        if not target.is_relative_to(base):
            continue
        first = target.relative_to(base).parts[0]
        if place.kind == "home" and not first.startswith(".") and first.casefold() != "go":
            continue
        return True
    return False


def unlink(path):
    try:
        os.unlink(path)
    except PermissionError as error:
        if getattr(error, "winerror", 0) == 32:  # in use: changing attributes will not help
            raise
        os.chmod(path, stat.S_IWRITE)
        os.unlink(path)


def prune(root, keep_root=True):
    """Remove empty folders under root, deepest first."""
    for folder, _dirs, _files in os.walk(root, topdown=False):
        if keep_root and os.path.abspath(folder) == os.path.abspath(root):
            continue
        try:
            os.rmdir(folder)
        except OSError:
            pass


def files_under(root, rules, keep_protected=True):
    """Files to delete under root: never through links, never into projects, and into protected folders
    only when keep_protected is off."""
    for folder, dirs, files in os.walk(root):
        kept = []
        for name in dirs:
            full = os.path.join(folder, name)
            if os.path.islink(full) or os.path.isjunction(full):
                continue
            if keep_protected and rules.protect((Path(folder).name, name)):
                continue
            try:
                if rules.is_project(os.listdir(full)):  # projects are never deleted along the way
                    continue
            except OSError:
                continue
            kept.append(name)
        dirs[:] = kept
        for name in files:
            if keep_protected and rules.protect((Path(folder).name, name)):
                continue
            full = os.path.join(folder, name)
            if not os.path.islink(full):
                yield full


def targets(item, rules):
    if item.files:
        return (str(item.path / name) for name in item.files)
    if item.path.is_file():
        return [str(item.path)]
    return files_under(item.path, rules, keep_protected=not item.protected)


@dataclass
class Plan:
    """What a cleanup would do, shown before anything is deleted."""
    items: list
    refused: list         # (item, reason)
    size: int
    by_family: dict


def plan(items, *, allow_protected=False, places=None):
    chosen, refused = [], []
    for item in items:
        if not item.deletable:
            refused.append((item, tr("не удаляется отсюда", "never deleted from here")))
        elif item.protected and not allow_protected:
            refused.append((item, tr("защищено", "protected")))
        elif not all(allowed(path, places, item.root) for path in ([item.path / name for name in item.files]
                                                                   or [item.path])):
            refused.append((item, tr("вне папок данных", "outside data folders")))
        else:
            chosen.append(item)
    by_family = {}
    for item in chosen:
        by_family[item.family] = by_family.get(item.family, 0) + item.size
    return Plan(chosen, refused, sum(item.size for item in chosen), by_family)


@dataclass
class Report:
    freed: int = 0
    removed: int = 0
    locked: list = field(default_factory=list)     # files in use
    denied: list = field(default_factory=list)     # no permission
    refused: list = field(default_factory=list)    # (item, reason)
    cancelled: bool = False
    reclaimed: dict = field(default_factory=dict)


def update_totals(groups, report):
    """Update this scan from successful deletes, including partial and cancelled cleanups."""
    affected = set()
    for group in groups or ():
        for item in group.items:
            freed = report.reclaimed.get(id(item), 0)
            if freed:
                item.size = max(0, item.size - freed)
                group.size = max(0, group.size - freed)
                affected.add(id(group))
    return affected


def clean(items, progress=None, *, allow_protected=False, places=None, rules=None, cancel=None):
    """Delete the chosen items. Files in use or without permission are skipped and reported; a cancel
    stops between files, leaving everything not yet deleted in place."""
    progress = progress or (lambda *_: None)
    rules = rules or load_rules()
    cancel = cancel or threading.Event()
    chosen = plan(items, allow_protected=allow_protected, places=places)
    report = Report(refused=chosen.refused)
    now = time.time()
    for index, item in enumerate(chosen.items):
        progress(index, len(chosen.items), item.owner)
        for target in targets(item, rules):
            if cancel.is_set():
                report.cancelled = True
                return report
            try:
                info = os.stat(target, follow_symlinks=False)
                if item.min_age and now - info.st_mtime < item.min_age:
                    continue
                unlink(target)
                report.freed += info.st_size
                report.reclaimed[id(item)] = report.reclaimed.get(id(item), 0) + info.st_size
                report.removed += 1
            except FileNotFoundError:
                continue
            except PermissionError as error:
                (report.locked if getattr(error, "winerror", 0) == 32 else report.denied).append(target)
            except OSError:
                report.locked.append(target)
        if item.path.is_dir() and not item.files:
            prune(item.path, keep_root=item.kind != "leftover")
    progress(1, 1, "")
    return report


# ------------------------------------------------------------------ running apps


def processes(group):
    """Running processes of an app: by exe name or by an install folder."""
    import psutil
    exes = {key(Path(exe).stem) for app in group.apps for exe in app.exes}
    folders = [Path(os.path.abspath(app.folder)) for app in group.apps if app.folder and install_root_ok(app.folder)]
    if not exes and not folders:
        exes = {key(group.name)}
    found = []
    for process in psutil.process_iter(["name", "exe"]):
        name = key(Path(process.info.get("name") or "").stem)
        exe = process.info.get("exe")
        if name in exes or (exe and any(Path(exe).is_relative_to(folder) for folder in folders)):
            found.append(process)
    return found


# ------------------------------------------------------------------ reset, backup, restore


def slug(text):
    return re.sub(r"[^0-9A-Za-zА-Яа-яЁё._-]+", "-", text).strip("-")[:60] or "app"


def digest(path):
    hasher = hashlib.sha256()
    with open(path, "rb") as source:
        while chunk := source.read(1 << 20):
            hasher.update(chunk)
    return hasher.hexdigest()


def pending_operation():
    """A reset that stopped half-way (crash, power cut): {"archive", "app"} or None."""
    try:
        data = json.loads(OPERATION.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and data.get("archive") else None
    except (OSError, ValueError):
        return None


def forget_operation():
    OPERATION.unlink(missing_ok=True)


def reset(group, progress=None, *, keep_protected=True, places=None, rules=None, check_running=True, cancel=None):
    """Back up the app's data folders into a zip (with a checksum per file), then delete them.

    Rebuilt data (caches, logs) is not backed up. Returns (zip path, files that could not be deleted).
    A cancel before deleting leaves everything as it was. A marker file lets the window offer the backup
    if the computer stops while deleting."""
    progress = progress or (lambda *_: None)
    rules = rules or load_rules()
    cancel = cancel or threading.Event()
    if check_running and processes(group):
        raise ValueError(tr(f"Закройте «{group.name}» и повторите.", f"Close “{group.name}” and try again."))
    folders = [Path(folder) for folder in group.folders if allowed(folder, places)]
    if not group.can_reset or not folders:
        raise ValueError(tr("Эту программу нельзя сбросить отсюда.", "This app cannot be reset from here."))
    work = []
    for index, folder in enumerate(folders):
        for file in files_under(folder, rules, keep_protected):
            relative = Path(file).relative_to(folder)
            kind = rules.classify(relative)
            work.append((index, file, relative, kind is not None and CATEGORIES[kind].regenerated))
    BACKUPS.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime('%Y%m%d-%H%M%S')
    archive, number = BACKUPS / f"{slug(group.name)}-{stamp}.zip", 2
    while archive.exists() or archive.with_name(archive.stem + ".zip.age").exists():   # two resets in one second
        archive, number = BACKUPS / f"{slug(group.name)}-{stamp}-{number}.zip", number + 1
    partial = archive.with_suffix(".part")
    sums = {}
    try:
        with zipfile.ZipFile(partial, "w", zipfile.ZIP_DEFLATED, compresslevel=5) as bundle:
            for step, (index, file, relative, regenerated) in enumerate(work):
                if cancel.is_set():
                    raise Cancelled()
                if step % 50 == 0:
                    progress(step, len(work) * 2, tr("Резервная копия", "Backup"))
                if not regenerated:
                    name = f"files/{index}/{relative.as_posix()}"
                    bundle.write(file, name)
                    sums[name] = digest(file)
            data = {"app": group.name, "created": time.time(), "keep_protected": keep_protected,
                    "exes": sorted({exe for app in group.apps for exe in app.exes}),
                    "folders": [str(folder) for folder in folders], "sha256": sums}
            bundle.writestr("manifest.json", json.dumps(data, ensure_ascii=False, indent=1))
        problems = verify(partial)
        if problems:
            raise OSError(tr("Резервная копия не прошла проверку: ", "The backup failed its check: ") + problems[0])
        partial.replace(archive)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    archive = protect_backup(archive)
    OPERATION.parent.mkdir(parents=True, exist_ok=True)
    OPERATION.write_text(json.dumps({"archive": str(archive), "app": group.name, "started": time.time()}),
                         encoding="utf-8")
    left = []
    for step, (_index, file, _relative, _regenerated) in enumerate(work):
        if step % 50 == 0:
            progress(len(work) + step, len(work) * 2, tr("Удаление", "Deleting"))
        try:
            unlink(file)
        except FileNotFoundError:
            continue
        except OSError:
            left.append(file)
    for folder in folders:
        prune(folder, keep_root=False)
    forget_operation()
    prune_backups(keep=archive)
    progress(1, 1, "")
    return archive, left


def protect_backup(archive):
    """Encrypt a new backup when the user turned that on (backup_crypto). On failure the reset stops before
    anything is deleted, and the plain zip it made is removed."""
    import backup_crypto
    if not backup_crypto.enabled():
        return archive
    try:
        return backup_crypto.protect(archive)
    except BaseException:
        Path(archive).unlink(missing_ok=True)
        raise


def encrypted(path):
    return str(path).lower().endswith(".zip.age")


def bundle_of(path):
    """An open zip of a backup; encrypted ones (".zip.age") are decrypted with the user's backup key."""
    if encrypted(path):
        import backup_crypto
        return backup_crypto.open_zip(path)
    return zipfile.ZipFile(path)


def remove_backup_file(path):
    if encrypted(path):
        import backup_crypto
        backup_crypto.remove(path)
    else:
        Path(path).unlink()


@dataclass
class Backup:
    path: Path
    app: str
    created: float
    size: int
    folders: tuple
    files: int


def manifest(path):
    if encrypted(path):
        import backup_crypto
        return backup_crypto.meta(path)
    with zipfile.ZipFile(path) as bundle:
        data = json.loads(bundle.read("manifest.json").decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("folders"), list):
        raise ValueError(tr("Это не резервная копия Яйцегейта.", "This is not a Yaytsegate backup."))
    return data


def verify(path):
    """Problems found in a backup: unreadable entries or files whose checksum does not match."""
    problems = []
    try:
        sums = manifest(path).get("sha256") or {}
        with bundle_of(path) as bundle:
            for name, expected in sums.items():
                hasher = hashlib.sha256()
                with bundle.open(name) as source:
                    while chunk := source.read(1 << 20):
                        hasher.update(chunk)
                if hasher.hexdigest() != expected:
                    problems.append(name)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        problems.append(str(error))
    return problems


def contents(path):
    """[(original path, size)] of a backup, for showing what it holds."""
    folders = manifest(path)["folders"]
    found = []
    with bundle_of(path) as bundle:
        for info in bundle.infolist():
            parts = PurePosixPath(info.filename).parts
            if len(parts) >= 3 and parts[0] == "files" and parts[1].isdigit() and int(parts[1]) < len(folders):
                found.append((str(Path(folders[int(parts[1])]).joinpath(*parts[2:])), info.file_size))
    return found


def backups():
    found = []
    try:
        files = sorted([*BACKUPS.glob("*.zip"), *BACKUPS.glob("*.zip.age")], key=lambda file: file.stat().st_mtime,
                       reverse=True)
    except OSError:
        return found
    for file in files:
        try:
            data = manifest(file)
            found.append(Backup(file, str(data.get("app", file.stem)), float(data.get("created", 0)),
                                file.stat().st_size, tuple(data["folders"]), len(data.get("sha256") or {})))
        except (OSError, ValueError, KeyError, zipfile.BadZipFile):
            if encrypted(file):   # no key here (another Windows account): still listed, so it can be deleted
                import backup_crypto
                try:
                    app, created = backup_crypto.name_parts(file)
                    found.append(Backup(file, app, created, file.stat().st_size, (), 0))
                except OSError:
                    pass
            continue
    return found


def prune_backups(days=None, per_app=None, now=None, keep=None):
    """Keep backups for `days` and at most `per_app` per app; `keep` is never removed. Returns how many went."""
    days = BACKUP_DAYS if days is None else days
    per_app = BACKUPS_PER_APP if per_app is None else per_app
    now = now or time.time()
    removed, counts = 0, {}
    for backup in backups():   # newest first
        counts[backup.app] = counts.get(backup.app, 0) + 1
        if keep is not None and backup.path == Path(keep):
            continue
        if counts[backup.app] > per_app or now - backup.created > days * DAY:
            try:
                remove_backup_file(backup.path)
                removed += 1
            except OSError:
                pass
    return removed


def restore(path, progress=None, *, places=None, check_running=True):
    """Put a backup's files back where they were, checking each file's checksum. Returns the count."""
    progress = progress or (lambda *_: None)
    data = manifest(path)
    if check_running and data.get("exes"):
        group = Group(str(data.get("app")), apps=[App(str(data.get("app")), exes=tuple(data["exes"]))])
        if processes(group):
            raise ValueError(tr(f"Закройте «{group.name}» и повторите.", f"Close “{group.name}” and try again."))
    folders = [Path(folder) for folder in data["folders"]]
    if not all(allowed(folder, places) for folder in folders):
        raise ValueError(tr("Данные из этой копии лежали в папке, которую Яйцегейт не трогает.",
                            "The data in this copy was in a folder Yaytsegate doesn't touch."))
    sums = data.get("sha256") or {}
    restored = 0
    with bundle_of(path) as bundle:
        members = [info for info in bundle.infolist() if info.filename.startswith("files/") and not info.is_dir()]
        for step, info in enumerate(members):
            parts = PurePosixPath(info.filename).parts
            if len(parts) < 3 or not parts[1].isdigit() or int(parts[1]) >= len(folders) or ".." in parts:
                continue
            folder = folders[int(parts[1])]
            target = folder.joinpath(*parts[2:])
            if not Path(os.path.abspath(target)).is_relative_to(Path(os.path.abspath(folder))):
                continue
            if step % 50 == 0:
                progress(step, len(members), data.get("app", ""))
            target.parent.mkdir(parents=True, exist_ok=True)
            temporary = target.with_name(target.name + ".yg-restore")
            hasher = hashlib.sha256()
            with bundle.open(info) as source, open(temporary, "wb") as sink:
                while chunk := source.read(1 << 20):
                    hasher.update(chunk)
                    sink.write(chunk)
            if info.filename in sums and hasher.hexdigest() != sums[info.filename]:
                temporary.unlink(missing_ok=True)
                raise OSError(tr(f"Файл в копии повреждён: {target}", f"A file in the backup is damaged: {target}"))
            os.replace(temporary, target)
            stamp = time.mktime(info.date_time + (0, 0, -1))
            os.utime(target, (stamp, stamp))
            restored += 1
    forget_operation()
    progress(1, 1, "")
    return restored


def delete_backup(path):
    path = Path(path)
    if path.parent.resolve() != BACKUPS.resolve() or not (path.suffix.casefold() == ".zip" or encrypted(path)):
        raise ValueError(tr("Это не резервная копия.", "This is not a backup."))
    remove_backup_file(path)
