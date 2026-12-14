"""Hardware privacy audit (spec items 31–33): what this computer tells programs about itself.

Two separate lists:
- general characteristics (video card, processor, memory, monitors, audio, cameras; Windows, locale, language,
  region, time zone) — shared by many computers of the same model, they narrow a person down but do not name
  one device;
- identifiers, each with its category: a number of one physical part (disk serial, board UUID, network card
  address, monitor serial), a model, one Windows installation, an app, a user profile.

For every identifier the audit says who can read it: an ordinary program, console tools, a site in a browser,
a program with administrator rights. "Checked" means Yaytsegate tried it here as an ordinary user; "known"
means it comes from how Windows works and was not tried. Full values are never kept or shown: only a masked
form, and whether the manufacturer wrote a real number or a placeholder. Nothing is changed — Yaytsegate does
not touch drivers, DirectX, graphics or system APIs and does not promise to hide characteristics from a local
program.
"""
from dataclasses import dataclass, field
import os
import re

from app_passport import locale_name, mac_addresses, mask
import audit_common
from i18n import tr
import privacy_audit
from privacy_audit import HKCU, HKLM

# identifier categories
DEVICE, MODEL, INSTALL, APP, PROFILE, SYSTEM = "device", "model", "install", "app", "profile", "system"
CATEGORIES = {
    DEVICE: ("Номер отдельного устройства", "Number of one physical device",
             "Записан в саму деталь. Одинаковых почти нет, переустановка Windows его не меняет.",
             "Written into the part itself. Almost never repeats; reinstalling Windows does not change it."),
    MODEL: ("Модель", "Model",
            "Общая для всех компьютеров или деталей этой модели. Сужает круг, но не указывает на один компьютер.",
            "Shared by every computer or part of this model. Narrows the circle but does not point to one PC."),
    INSTALL: ("Установка Windows", "Windows installation",
              "Создаётся при установке Windows. Меняется после переустановки.",
              "Created when Windows is installed. Changes after a reinstall."),
    APP: ("Программа", "App", "Выдаётся программам. Обычно его можно сбросить или выключить.",
          "Given to apps. Usually it can be reset or turned off."),
    PROFILE: ("Профиль пользователя", "User profile", "Относится к учётной записи на этом компьютере.",
              "Belongs to the account on this computer."),
    SYSTEM: ("Общая характеристика системы", "General system characteristic",
             "Одинакова у множества людей (версия Windows, язык, пояс). Важна в сочетании с другими.",
             "Shared by many people (Windows version, language, zone). Matters in combination with others."),
}

# who reads it
APP_LEVEL, CONSOLE, BROWSER, ADMIN = "app", "console", "browser", "admin"
LEVELS = {APP_LEVEL: ("Обычная программа (без прав администратора)", "An ordinary program (no admin rights)"),
          CONSOLE: ("Консольные инструменты (PowerShell, WMI)", "Console tools (PowerShell, WMI)"),
          BROWSER: ("Сайт в браузере", "A site in a browser"),
          ADMIN: ("Программа с правами администратора", "A program with administrator rights")}

# readability
YES, NO, KNOWN_YES, KNOWN_NO, UNKNOWN = "yes", "no", "known-yes", "known-no", "unknown"
READABLE = {YES: ("Проверено: читается", "Checked: readable"),
            NO: ("Проверено: не читается", "Checked: not readable"),
            KNOWN_YES: ("Читается (по устройству Windows, здесь не проверялось)",
                        "Readable (how Windows works, not tried here)"),
            KNOWN_NO: ("Не читается (по устройству Windows и браузеров)", "Not readable (how Windows and browsers work)"),
            UNKNOWN: ("Не проверено", "Not checked")}

PLACEHOLDERS = re.compile(r"^(to be filled.*|default string|system serial number|none|n/?a|not specified|"
                          r"not applicable|o\.?e\.?m\.?|0+|f+|[x*\s.-]*|0{8}-0{4}-0{4}-0{4}-0{12}|"
                          r"f{8}-f{4}-f{4}-f{4}-f{12}|03000200-0400-0500-0006-000700080009|123456789)$", re.I)


@dataclass
class Trait:
    group: str          # "hardware" or "system"
    key: str
    label: tuple        # (ru, en)
    values: list

    @property
    def title(self):
        return tr(*self.label)


@dataclass
class Identifier:
    key: str
    label: tuple
    category: str
    shown: list = field(default_factory=list)     # masked forms only
    present: bool | None = None                   # None: could not read; False: placeholder / absent
    readable: dict = field(default_factory=dict)  # level -> READABLE key
    note: str = ""

    @property
    def title(self):
        return tr(*self.label)

    @property
    def category_title(self):
        return tr(*CATEGORIES[self.category][:2])

    @property
    def category_text(self):
        return tr(*CATEGORIES[self.category][2:])


@dataclass
class Report:
    traits: list
    identifiers: list
    elevated: bool
    probe_ok: bool

    @property
    def note(self):
        return NOTE


NOTE_RU = ("Модель — это то, что одинаково у тысяч компьютеров (например, видеокарта). Уникальный номер записан "
           "в одну конкретную деталь. Не каждый аппаратный идентификатор — номер компьютера: часть из них "
           "производители оставляют пустыми или одинаковыми. VPN эти сведения не скрывает: программа на компьютере "
           "читает их напрямую, без сети. Яйцегейт не вмешивается в драйверы и системные функции и не обещает "
           "спрятать их от программы на этом компьютере.")
NOTE_EN = ("A model is what thousands of computers share (a video card, say). A unique number is written into one "
           "particular part. Not every hardware id is a computer number: makers often leave some empty or the same. "
           "A VPN does not hide any of this: a program on the computer reads it directly, with no network. "
           "Yaytsegate does not touch drivers or system functions and does not promise to hide them from a program "
           "on this computer.")
NOTE = tr(NOTE_RU, NOTE_EN)

REMOTE_RU = ("Удалённый рабочий компьютер — отдельный компьютер (в офисе или у поставщика), к которому ты "
             "подключаешься по сети, например через RDP. Рабочие программы видят его видеокарту, диски, номер "
             "Windows и файлы, а не твои. Так рабочие и личные файлы и всё окружение программ оказываются на разных "
             "машинах.\n\n"
             "Чем это отличается от VPN: VPN меняет только сетевой адрес. Программа, запущенная на твоём компьютере, "
             "по-прежнему читает его оборудование напрямую — VPN этого не скрывает.\n\n"
             "Ограничения: удалённый компьютер стоит денег, требует стабильной сети, и ты доверяешь поставщику — он "
             "технически может видеть происходящее на той машине. Твой экран, клавиатура и адрес подключения "
             "остаются твоими, поэтому это разделение, а не гарантия, что тебя нельзя узнать.")
REMOTE_EN = ("A remote work computer is a separate machine (at the office or at a provider) that you connect to over "
             "the network, for example by RDP. Work programs see its video card, disks, Windows number and files, "
             "not yours. Work and personal files and the whole program environment end up on different machines.\n\n"
             "How this differs from a VPN: a VPN only changes the network address. A program running on your "
             "computer still reads its hardware directly — a VPN does not hide that.\n\n"
             "Limits: a remote computer costs money, needs a steady network, and you trust the provider — it can "
             "technically see what happens on that machine. Your screen, keyboard and connection address stay "
             "yours, so this is separation, not a guarantee that you cannot be recognised.")


def remote_computer_text():
    """Item 33: why a remote computer separates work and personal environments, and its limits."""
    return tr(REMOTE_RU, REMOTE_EN)


# app_passport fact keys -> category, so passport findings can say what kind of value was copied
PASSPORT = {"user": PROFILE, "profile": PROFILE, "host": INSTALL, "machine": INSTALL, "windows": SYSTEM,
            "locale": SYSTEM, "zone": SYSTEM, "mac": DEVICE}


def passport_category(fact_key):
    """Category of an app_passport fact (gpu0, gpu1… are models)."""
    if fact_key.startswith("gpu"):
        return MODEL
    return PASSPORT.get(fact_key, SYSTEM)


PROBE = r"""
$d=@{}
$d.disks=@(Get-CimInstance Win32_DiskDrive | ForEach-Object { @{model=$_.Model; serial=$_.SerialNumber} })
$d.uuid=(Get-CimInstance Win32_ComputerSystemProduct).UUID
$cs=Get-CimInstance Win32_ComputerSystem
$d.maker=$cs.Manufacturer; $d.model=$cs.Model; $d.ram=$cs.TotalPhysicalMemory
$d.board=(Get-CimInstance Win32_BaseBoard).SerialNumber
$d.bios=(Get-CimInstance Win32_BIOS).SerialNumber
$d.gpus=@(Get-CimInstance Win32_VideoController | ForEach-Object { @{name=$_.Name; driver=$_.DriverVersion} })
$d.cpu=@(Get-CimInstance Win32_Processor | ForEach-Object { $_.Name })
$d.monitors=@(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID | ForEach-Object {
  @{name=(-join [char[]]($_.UserFriendlyName | Where-Object { $_ -ne 0 }));
    serial=(-join [char[]]($_.SerialNumberID | Where-Object { $_ -ne 0 }))} })
$d.sound=@(Get-CimInstance Win32_SoundDevice | ForEach-Object { $_.Name })
$d.devices=@(Get-CimInstance Win32_PnPEntity -Filter "PNPClass='Camera' OR PNPClass='Image' OR PNPClass='AudioEndpoint'" |
  ForEach-Object { @{cls=$_.PNPClass; name=$_.Name} })
$os=Get-CimInstance Win32_OperatingSystem
$d.os=@{caption=$os.Caption; build=$os.BuildNumber}
$d | ConvertTo-Json -Depth 4 -Compress
"""


def probe():
    """Raw answers of WMI as the current user (dict, possibly empty). Values are masked by the caller."""
    return audit_common.powershell_json(PROBE, timeout=90) or {}


def is_elevated():
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (OSError, AttributeError):
        return False


def real(value):
    """A value the maker actually filled in (not empty, not a placeholder)."""
    text = str(value or "").strip()
    return bool(text) and not PLACEHOLDERS.match(text)


def shown(value):
    return mask(str(value).strip(), 3)


def parse_edid(data):
    """(monitor name, serial text or '') from an EDID block. The serial is the 0xFF descriptor, or the 32-bit
    number in the header when that descriptor is absent."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 128:
        return "", ""
    name = serial = ""
    for start in (54, 72, 90, 108):
        block = data[start:start + 18]
        if block[:3] == b"\0\0\0" and block[3] in (0xFC, 0xFF):
            text = block[5:18].split(b"\n")[0].decode("ascii", errors="ignore").strip(" \0")
            if block[3] == 0xFC:
                name = text
            else:
                serial = text
    if not serial:
        number = int.from_bytes(data[12:16], "little")
        serial = str(number) if number not in (0, 0x01010101) else ""
    return name, serial


DISPLAY = r"SYSTEM\CurrentControlSet\Enum\DISPLAY"


def edid_serials():
    """Monitor serials read straight from the registry by this (ordinary) process: [(name, serial)]."""
    found = []
    for model in privacy_audit.REG.subkeys(HKLM, DISPLAY):
        for instance in privacy_audit.REG.subkeys(HKLM, DISPLAY + "\\" + model):
            value = privacy_audit.REG.read(HKLM, rf"{DISPLAY}\{model}\{instance}\Device Parameters", "EDID")
            if value and isinstance(value[1], (bytes, bytearray)):
                name, serial = parse_edid(value[1])
                if (name or model, serial) not in found:
                    found.append((name or model, serial))
    return found


def registry_text(hive, path, name):
    value = privacy_audit.REG.read(hive, path, name)
    return "" if value is None else str(value[1])


def ui_language():
    for path, name in ((r"Control Panel\Desktop", "PreferredUILanguages"),
                       (r"Control Panel\Desktop\MuiCached", "MachinePreferredUILanguages")):
        value = privacy_audit.REG.read(HKCU, path, name)
        if value:
            items = value[1] if isinstance(value[1], list) else str(value[1]).split("\0")
            if items and items[0]:
                return str(items[0])
    return ""


def general(raw):
    """Item 31: general characteristics, separately for hardware and the system."""
    traits = []

    def add(group, key, label, values):
        values = [str(value).strip() for value in values if str(value or "").strip()]
        if values:
            traits.append(Trait(group, key, label, list(dict.fromkeys(values))))

    gpus = audit_common.as_list(raw.get("gpus"))
    add("hardware", "gpu", ("Видеокарта", "Video card"), [item.get("name") for item in gpus])
    add("hardware", "driver", ("Драйвер видеокарты", "Video driver"), [item.get("driver") for item in gpus])
    add("hardware", "cpu", ("Процессор", "Processor"), audit_common.as_list(raw.get("cpu")))
    ram = raw.get("ram")
    if isinstance(ram, (int, float)) and ram > 0:
        add("hardware", "ram", ("Оперативная память", "Memory"), [f"{round(ram / 2 ** 30)} " + tr("ГБ", "GB")])
    add("hardware", "computer", ("Производитель и модель компьютера", "Computer maker and model"),
        [" ".join(part for part in (str(raw.get("maker") or "").strip(), str(raw.get("model") or "").strip())
                  if real(part))])
    add("hardware", "monitors", ("Мониторы", "Monitors"),
        [item.get("name") for item in audit_common.as_list(raw.get("monitors"))])
    add("hardware", "audio", ("Звуковые устройства", "Sound devices"), audit_common.as_list(raw.get("sound")))
    devices = audit_common.as_list(raw.get("devices"))
    add("hardware", "cameras", ("Камеры", "Cameras"),
        [item.get("name") for item in devices if item.get("cls") in ("Camera", "Image")])
    add("hardware", "endpoints", ("Динамики и микрофоны", "Speakers and microphones"),
        [item.get("name") for item in devices if item.get("cls") == "AudioEndpoint"])
    system = raw.get("os") or {}
    add("system", "os", ("Windows", "Windows"),
        [" ".join(str(part) for part in (system.get("caption") or "", system.get("build") or "") if part)])
    add("system", "locale", ("Язык и формат (локаль)", "Language and format (locale)"), [locale_name()])
    add("system", "ui_language", ("Язык интерфейса", "Display language"), [ui_language()])
    add("system", "region", ("Регион", "Region"), [registry_text(HKCU, r"Control Panel\International\Geo", "Name")])
    add("system", "zone", ("Часовой пояс", "Time zone"),
        [registry_text(HKLM, r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation", "TimeZoneKeyName")])
    return traits


def readable_map(app, console, browser, admin=KNOWN_YES):
    return {APP_LEVEL: app, CONSOLE: console, BROWSER: browser, ADMIN: admin}


def wmi_identifier(key, label, values, elevated, probe_ok, note=""):
    filled = [value for value in values if real(value)]
    if not probe_ok:
        present, state = None, UNKNOWN
    elif elevated:      # read with admin rights: says nothing about an ordinary user
        present, state = bool(filled), UNKNOWN
    else:
        present = bool(filled)
        state = YES if values else NO
    if probe_ok and values and not filled:
        note = (note + " " if note else "") + tr("Производитель оставил заглушку вместо номера — уникальным он не "
                                                 "является.", "The maker left a placeholder instead of a number — it "
                                                              "is not unique.")
    # a native program uses the same WMI / storage queries as the console tools
    return Identifier(key, label, DEVICE, [shown(value) for value in filled], present,
                      readable_map(state, state, KNOWN_NO), note.strip())


def identifiers(raw, elevated, probe_ok):
    """Item 32: identifiers by category, with who can read them."""
    items = []
    disks = audit_common.as_list(raw.get("disks"))
    items.append(wmi_identifier("disk", ("Серийный номер диска", "Disk serial number"),
                                [item.get("serial") for item in disks if item.get("serial") is not None] if probe_ok
                                else [], elevated, probe_ok))
    items.append(wmi_identifier("uuid", ("UUID материнской платы (SMBIOS)", "Motherboard UUID (SMBIOS)"),
                                [raw.get("uuid")] if raw.get("uuid") else [], elevated, probe_ok))
    items.append(wmi_identifier("board", ("Серийный номер материнской платы", "Motherboard serial number"),
                                [raw.get("board")] if raw.get("board") is not None else [], elevated, probe_ok))
    items.append(wmi_identifier("bios", ("Серийный номер компьютера (BIOS)", "Computer serial number (BIOS)"),
                                [raw.get("bios")] if raw.get("bios") is not None else [], elevated, probe_ok))

    macs = mac_addresses()
    state = UNKNOWN if elevated else (YES if macs else NO)
    items.append(Identifier("mac", ("Адрес сетевой карты (MAC)", "Network card address (MAC)"), DEVICE,
                            [mac[:8] + "-••-••-••" for mac in macs[:4]], bool(macs),
                            readable_map(state, state, KNOWN_NO),
                            tr("В локальной сети его видят соседние устройства и роутер, сайтам он не передаётся. "
                               "Для Wi-Fi Windows умеет выдавать случайный адрес.",
                               "Devices and the router on the local network see it; sites do not get it. "
                               "For Wi-Fi Windows can use a random address.")))

    monitors = edid_serials()
    wmi_monitors = [item.get("serial") for item in audit_common.as_list(raw.get("monitors"))]
    edid_state = UNKNOWN if elevated else (YES if any(real(serial) for _name, serial in monitors) else
                                           (NO if not monitors else YES))
    wmi_state = UNKNOWN if elevated or not probe_ok else (YES if any(real(value) for value in wmi_monitors) else NO)
    items.append(Identifier("monitor", ("Серийный номер монитора (EDID)", "Monitor serial number (EDID)"), DEVICE,
                            [f"{name}: {shown(serial)}" for name, serial in monitors if real(serial)],
                            any(real(serial) for _name, serial in monitors) or
                            any(real(value) for value in wmi_monitors),
                            readable_map(edid_state, wmi_state, KNOWN_NO),
                            tr("Монитор сообщает свой номер компьютеру по кабелю.",
                               "The monitor reports its number to the computer over the cable.")))

    gpus = [item.get("name") for item in audit_common.as_list(raw.get("gpus")) if item.get("name")]
    model_state = UNKNOWN if not probe_ok or elevated else (YES if gpus else NO)
    items.append(Identifier("gpu", ("Модель видеокарты", "Video card model"), MODEL, gpus, bool(gpus) if probe_ok
                            else None, readable_map(model_state, model_state, KNOWN_YES),
                            tr("Сайт узнаёт модель через WebGL, если браузер её не скрывает.",
                               "A site learns the model through WebGL unless the browser hides it.")))
    computer = " ".join(str(raw.get(name) or "").strip() for name in ("maker", "model")).strip()
    items.append(Identifier("computer_model", ("Модель компьютера", "Computer model"), MODEL,
                            [computer] if real(computer) else [], real(computer) if probe_ok else None,
                            readable_map(model_state, model_state, KNOWN_NO)))

    guid = registry_text(HKLM, r"SOFTWARE\Microsoft\Cryptography", "MachineGuid")
    state = UNKNOWN if elevated else (YES if guid else NO)
    items.append(Identifier("machine_guid", ("Номер установки Windows (MachineGuid)", "Windows install id (MachineGuid)"),
                            INSTALL, [mask(guid, 4)] if guid else [], bool(guid), readable_map(state, state, KNOWN_NO),
                            tr("Многие программы используют его как «номер компьютера», хотя он относится к установке "
                               "Windows, а не к оборудованию.",
                               "Many programs use it as a “computer number”, though it belongs to the Windows install, "
                               "not the hardware.")))
    installed = privacy_audit.REG.read(HKLM, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "InstallDate")
    product_id = registry_text(HKLM, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductId")
    state = UNKNOWN if elevated else (YES if installed or product_id else NO)
    items.append(Identifier("install", ("Дата и код установки Windows", "Windows install date and product id"),
                            INSTALL, [mask(product_id, 5)] if product_id else [], bool(installed or product_id),
                            readable_map(state, state, KNOWN_NO)))

    advertising = privacy_audit.REG.read(HKCU, r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled")
    on = advertising is not None and advertising[1] == 1
    items.append(Identifier("advertising", ("Рекламный идентификатор Windows", "Windows advertising id"), APP, [],
                            on, readable_map(KNOWN_YES if on else KNOWN_NO, KNOWN_NO, KNOWN_NO, KNOWN_YES if on
                                             else KNOWN_NO),
                            tr("Включён: приложения из Microsoft Store получают один номер для рекламы."
                               if on else "Выключен: приложения его не получают.",
                               "On: Microsoft Store apps get one number for ads." if on else
                               "Off: apps do not get it.")))

    user = os.environ.get("USERNAME", "")
    items.append(Identifier("user", ("Имя пользователя и папка профиля", "User name and profile folder"), PROFILE,
                            [mask(user)] if user else [], bool(user),
                            readable_map(KNOWN_YES, KNOWN_YES, KNOWN_NO),
                            tr("Любая программа знает имя учётной записи; оно часто попадает в пути файлов.",
                               "Any program knows the account name; it often ends up in file paths.")))
    return items


def run():
    """Report with general traits (item 31) and identifiers with their readability (item 32)."""
    elevated = is_elevated()
    try:
        raw = probe()
    except OSError:
        raw = {}
    probe_ok = bool(raw)
    report = Report(general(raw), identifiers(raw, elevated, probe_ok), elevated, probe_ok)
    raw.clear()                       # full serials do not outlive the audit
    return report
