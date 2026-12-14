"""App passport: which concrete facts about this computer an app keeps in its own data.

The values looked for are read from Windows on this computer (user name, computer name, profile folder, Windows
build, video card, time zone, language, machine id, network card addresses). The app's data folders are searched
for them as plain text (UTF-8 and UTF-16), with limits on file size, count and total bytes.

Every fact has one honest state:
- "found"      — the value is written in the app's local data (file names given);
- "not-found"  — searched and not found within the limits;
- "unchecked"  — the search stopped early (limits, cancelled) before reaching every file.
"Transfer confirmed" is never claimed: Yaytsegate does not read the contents of traffic. Network activity seen
while watching the app is reported as such, separately.

Values stay in memory: only masked forms are shown, nothing is written to disk.
"""
from dataclasses import dataclass, field
import locale
import os
from pathlib import Path
import platform
import re
import socket

from i18n import tr

MAX_FILE = 4 * 1024 * 1024
MAX_FILES = 6000
MAX_BYTES = 400 * 1024 * 1024
SKIP_EXT = {".exe", ".dll", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".mp4", ".mp3", ".woff", ".woff2",
            ".ttf", ".otf", ".zip", ".7z", ".pak", ".bin", ".wasm", ".node", ".svg"}

FOUND, NOT_FOUND, UNCHECKED = "found", "not-found", "unchecked"
STATES = {FOUND: ("найдено в данных программы", "found in the app's data"),
          NOT_FOUND: ("не найдено", "not found"),
          UNCHECKED: ("не проверено до конца", "not fully checked")}


@dataclass
class Fact:
    key: str
    label: tuple            # (ru, en)
    values: list            # exact strings to search for (never shown)
    shown: str              # masked, for the screen
    state: str = NOT_FOUND
    files: list = field(default_factory=list)

    @property
    def title(self):
        return tr(*self.label)


def mask(text, keep=2):
    """guest -> gu***; short values are hidden completely."""
    text = str(text)
    if len(text) <= keep + 1:
        return "•" * len(text)
    return text[:keep] + "•" * min(len(text) - keep, 6)


def _registry(root, path, name):
    try:
        import winreg
        with winreg.OpenKey(root, path) as key:
            return str(winreg.QueryValueEx(key, name)[0])
    except (OSError, ImportError):
        return ""


def video_cards():
    try:
        import winreg
    except ImportError:
        return []
    found = []
    base = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
    for index in range(16):
        name = _registry(winreg.HKEY_LOCAL_MACHINE, rf"{base}\{index:04d}", "DriverDesc")
        if name and "basic" not in name.lower() and name not in found:
            found.append(name)
    return found


def locale_name():
    """ru-RU, en-US… as Windows names the user's locale (what apps write in their settings)."""
    try:
        import ctypes
        buffer = ctypes.create_unicode_buffer(85)
        if ctypes.windll.kernel32.GetUserDefaultLocaleName(buffer, 85):
            return buffer.value
    except (OSError, AttributeError):
        pass
    return (locale.getlocale()[0] or "").replace("_", "-")


def mac_addresses():
    try:
        import psutil
    except ImportError:
        return []
    found = []
    for addresses in psutil.net_if_addrs().values():
        for item in addresses:
            text = getattr(item, "address", "")
            if re.fullmatch(r"([0-9A-Fa-f]{2}[-:]){5}[0-9A-Fa-f]{2}", text or "") and not text.startswith("00-00-00"):
                found.append(text.upper())
    return sorted(set(found))


def machine_facts():
    """The facts of this computer, each with every spelling an app might use."""
    facts = []
    user = os.environ.get("USERNAME", "")
    if user:
        facts.append(Fact("user", ("Имя пользователя Windows", "Windows user name"), [user], mask(user)))
    host = os.environ.get("COMPUTERNAME") or socket.gethostname()
    if host:
        facts.append(Fact("host", ("Имя компьютера", "Computer name"), [host], mask(host)))
    profile = os.environ.get("USERPROFILE", "")
    if profile:
        variants = [profile, profile.replace("\\", "\\\\"), profile.replace("\\", "/")]
        facts.append(Fact("profile", ("Путь к папке пользователя", "User folder path"), variants,
                          str(Path(profile).parent / mask(Path(profile).name))))
    build = platform.version()
    if build:
        facts.append(Fact("windows", ("Версия Windows", "Windows version"), [build], build))
    for index, card in enumerate(video_cards()):
        facts.append(Fact(f"gpu{index}", ("Видеокарта", "Video card"), [card], card))
    language = locale_name()
    if language and "-" in language:
        facts.append(Fact("locale", ("Язык и регион", "Language and region"), [language], language))
    if os.name == "nt":
        import winreg
        zone = _registry(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation",
                         "TimeZoneKeyName")
        if zone:
            facts.append(Fact("zone", ("Часовой пояс", "Time zone"), [zone], zone))
        guid = _registry(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", "MachineGuid")
        if guid:
            facts.append(Fact("machine", ("Идентификатор компьютера (MachineGuid)", "Machine id (MachineGuid)"),
                              [guid, guid.upper(), guid.replace("-", "")], mask(guid, 4)))
    macs = mac_addresses()
    if macs:
        spellings = []
        for mac in macs:
            spellings += [mac, mac.replace("-", ":"), mac.replace("-", ""), mac.lower().replace("-", ":")]
        facts.append(Fact("mac", ("Адрес сетевой карты (MAC)", "Network card address (MAC)"), spellings,
                          ", ".join(mac[:8] + "-••-••-••" for mac in macs[:3])))
    return facts


def _needles(facts):
    """(fact index, bytes) pairs: UTF-8 and UTF-16-LE, case-insensitive (lowercased)."""
    pairs = []
    for index, fact in enumerate(facts):
        for value in fact.values:
            if len(value) < 3:
                continue
            low = value.lower()
            pairs.append((index, low.encode("utf-8")))
            pairs.append((index, low.encode("utf-16-le")))
    return pairs


def files_of(folders):
    for folder in folders:
        folder = Path(folder)
        if not folder.is_dir():
            continue
        for root, dirs, names in os.walk(folder):
            dirs[:] = [name for name in dirs if name.lower() not in {"code cache", "gpucache", "shadercache"}]
            for name in names:
                if Path(name).suffix.lower() not in SKIP_EXT:
                    yield Path(root) / name


def scan(folders, facts=None, cancel=None, progress=None):
    """Search the app's folders for the facts. Returns (facts, complete)."""
    facts = machine_facts() if facts is None else facts
    needles = _needles(facts)
    seen_files = total = 0
    complete = True
    for path in files_of(folders):
        if cancel and cancel():
            complete = False
            break
        if seen_files >= MAX_FILES or total >= MAX_BYTES:
            complete = False
            break
        try:
            size = path.stat().st_size
            if size > MAX_FILE or size == 0:
                continue
            data = path.read_bytes().lower()
        except OSError:
            continue
        seen_files += 1
        total += size
        if progress and seen_files % 200 == 0:
            progress(seen_files)
        for index, needle in needles:
            fact = facts[index]
            if needle in data and str(path) not in fact.files:
                fact.state = FOUND
                if len(fact.files) < 50:
                    fact.files.append(str(path))
    if not complete:
        for fact in facts:
            if fact.state != FOUND:
                fact.state = UNCHECKED
    return facts, complete


def summary(facts):
    found = [fact for fact in facts if fact.state == FOUND]
    if not found:
        return tr("Конкретных данных об этом компьютере в файлах программы не найдено.",
                  "No concrete facts about this computer were found in the app's files.")
    names = ", ".join(fact.title[:1].lower() + fact.title[1:] for fact in found)
    return tr(f"В файлах программы записано: {names}.", f"The app's files contain: {names}.")


NOTE = tr("Найденное значит «записано на диске», а не «отправлено». Содержимое трафика Яйцегейт не читает, поэтому "
          "передачу он никогда не утверждает. Значения показаны частично и нигде не сохраняются.",
          "Found means “written on disk”, not “sent”. Yaytsegate does not read traffic contents, so it never claims "
          "a transfer. Values are shown partly and not stored anywhere.")
