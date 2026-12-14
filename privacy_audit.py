"""Privacy audit of Windows, the apps on it and Yaytsegate itself.

Every finding says what is wrong, what it can lead to and what can be done. Areas end in one of the
STATES below — never a made-up percentage. All checks are local. A change made from here is written to
the change log first (the old value), so it can be undone. HKEY_LOCAL_MACHINE values, services and
scheduled tasks need administrator rights: they are changed through firewall.elevated (one UAC prompt)
and recorded the same way, or the finding says where to change them.
"""
from dataclasses import dataclass, field
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import threading
import time
import uuid

import admin_ops
import automatic
from i18n import tr
import product

CHANGES = product.data_dir() / "privacy-changes.json"
BASELINE = product.data_dir() / "privacy-baseline.json"
SETTINGS = product.data_dir() / "privacy-center.json"
LAST = product.data_dir() / "privacy-last-audit.json"
LEAKS = product.data_dir() / "last-leak-check.json"
HKCU, HKLM = "HKCU", "HKLM"
DWORD, SZ, BINARY = 4, 1, 3
WEEK = 7 * 86400
LEVELS = ("high", "medium", "low", "ok")

CHECKED, PROBLEM, ATTENTION, UNAVAILABLE, NOT_RUN = "checked", "problem", "attention", "unavailable", "not_run"
ERROR, PARTIAL, STALE = "error", "partial", "stale"
STATES = {CHECKED: ("Проверено, проблем нет", "Checked, no problems"),
          PROBLEM: ("Обнаружена проблема", "Problem found"),
          ATTENTION: ("Требуется внимание", "Needs attention"),
          PARTIAL: ("Проверено частично", "Partly checked"),
          UNAVAILABLE: ("Проверка недоступна", "Check unavailable"),
          ERROR: ("Проверка завершилась ошибкой", "Check failed"),
          STALE: ("Результат устарел", "Result is out of date"),
          NOT_RUN: ("Проверка ещё не проводилась", "Not checked yet")}
STALE_AFTER = 7 * 86400
LOCK = product.data_dir() / "privacy-audit.lock"
WATCH = product.data_dir() / "privacy-watch.json"


class Busy(Exception):
    """Another audit (the window or the background component) is running right now."""


# ------------------------------------------------------------------ registry access (replaceable in tests)


class WinRegistry:
    def _hive(self, name):
        import winreg
        return {HKCU: winreg.HKEY_CURRENT_USER, HKLM: winreg.HKEY_LOCAL_MACHINE}[name]

    def read(self, hive, path, name):
        """(kind, value) or None."""
        import winreg
        try:
            with winreg.OpenKey(self._hive(hive), path) as key:
                value, kind = winreg.QueryValueEx(key, name)
                return kind, value
        except OSError:
            return None

    def values(self, hive, path):
        import winreg
        found = {}
        try:
            with winreg.OpenKey(self._hive(hive), path) as key:
                for index in range(winreg.QueryInfoKey(key)[1]):
                    name, value, kind = winreg.EnumValue(key, index)
                    found[name] = (kind, value)
        except OSError:
            pass
        return found

    def subkeys(self, hive, path):
        import winreg
        try:
            with winreg.OpenKey(self._hive(hive), path) as key:
                return [winreg.EnumKey(key, index) for index in range(winreg.QueryInfoKey(key)[0])]
        except OSError:
            return []

    def write(self, hive, path, name, kind, value):
        import winreg
        if hive != HKCU and (hive, path, name) not in USER_WRITABLE:
            raise PermissionError(tr("Нужны права администратора.", "Administrator rights are needed."))
        if hive != HKCU:   # an HKLM value Windows itself opens to ordinary users; the key must already exist
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, name, 0, kind, value)
            return
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, name, 0, kind, value)

    def delete(self, hive, path, name):
        import winreg
        if hive != HKCU:
            raise PermissionError(tr("Нужны права администратора.", "Administrator rights are needed."))
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, name)
        except FileNotFoundError:
            pass


# The only machine-wide values written without the helper: Windows grants ordinary users write access to them.
USER_WRITABLE = {(HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Control Panel\DeviceRegion", "DeviceRegion")}
REG = WinRegistry()


def elevated(code, stage):
    """Run PowerShell as administrator (one UAC prompt) — the same path the firewall helper uses."""
    import firewall
    firewall.elevated(code, stage)


def admin(request, stage):
    """One fixed administrator change through the helper task: no UAC prompt once the helper is set up."""
    admin_ops.run([request], stage)


# ------------------------------------------------------------------ reversible changes


def _pack(value):
    return {"b64": base64.b64encode(value).decode("ascii")} if isinstance(value, bytes) else value


def _unpack(value):
    return base64.b64decode(value["b64"]) if isinstance(value, dict) and "b64" in value else value


def changes():
    try:
        data = automatic.read_json(CHANGES)
    except (OSError, ValueError):
        return []
    return data if isinstance(data, list) else []


def _save_changes(items):
    automatic.write_json(CHANGES, items[-500:])


def record(title, kind, data):
    """Remember a change before making it, so it can be undone (also after a crash or restart)."""
    entry = {"id": uuid.uuid4().hex[:12], "at": time.time(), "title": title, "type": kind, "data": data}
    items = changes()
    items.append(entry)
    _save_changes(items)
    return entry["id"]


def set_value(path, name, kind, value, title, hive=HKCU):
    """Write one registry value, remembering the old one first. Returns the change id."""
    before = REG.read(hive, path, name)
    change = record(title, "registry", {"hive": hive, "path": path, "name": name,
                                        "before": None if before is None else [before[0], _pack(before[1])],
                                        "after": [kind, _pack(value)]})
    REG.write(hive, path, name, kind, value)
    return change


def undo(change_id):
    items = changes()
    entry = next((item for item in items if item.get("id") == change_id), None)
    if entry is None or entry.get("undone"):
        raise ValueError(tr("Это изменение уже отменено.", "This change was already undone."))
    data = entry.get("data") or {}
    if entry["type"] == "registry":
        if data["before"] is None:
            REG.delete(data["hive"], data["path"], data["name"])
        else:
            REG.write(data["hive"], data["path"], data["name"], data["before"][0], _unpack(data["before"][1]))
    elif entry["type"] == "secrets":
        import clients
        clients.save_preferences(secrets=data)
    elif entry["type"] == "firewall":
        import firewall
        firewall.set_blocked(data["exe"], not data["on"])
        firewall.sync()
    elif entry["type"] == "task":
        admin(admin_ops.task(data["path"], data["name"], data["enabled"]), tr("Задание планировщика", "Scheduled task"))
    elif entry["type"] == "write_lock":
        import write_lock
        if Path(data["folder"]).is_dir():
            write_lock.unlock(data["folder"], data["sid"])
    elif entry["type"] == "service":
        admin(admin_ops.service(data["name"], data["before"]), tr("Служба Windows", "Windows service"))
    elif entry["type"] == "rules":
        # a deleted record of «Сайты и приложения»: put back the ones that are gone, keep everything made since
        import routing_rules
        current = routing_rules.load()
        have = {rule.id for rule in current}
        back = [routing_rules.Rule(**item) for item in data.get("removed", []) if item.get("id") not in have]
        routing_rules.save(current + back)
    entry["undone"] = time.time()
    _save_changes(items)
    return entry


# ------------------------------------------------------------------ findings


@dataclass
class Entry:
    """One row inside a finding: an app with a permission, a startup item, a service."""
    name: str
    detail: str = ""
    on: bool | None = None
    toggle: object = None        # callable(bool) -> change id; None when it cannot be changed here
    note: str = ""               # why it cannot be changed, or what changing it does


@dataclass
class Finding:
    id: str
    area: str
    level: str                   # high, medium, low, ok
    title: str
    details: str                 # what is going on
    impact: str = ""             # what it can lead to
    advice: str = ""             # what can be done
    fix: object = None           # callable() -> change id(s); always reversible or harmless
    fix_label: str = ""
    open_uri: str = ""
    entries: list = field(default_factory=list)


AREAS = {
    "network": ("Сетевая защита и конфигурация", "Network protection and configuration"),
    "telemetry": ("Телеметрия и диагностика", "Telemetry and diagnostics"),
    "permissions": ("Разрешения приложений", "App permissions"),
    "background": ("Фоновая активность и автозагрузка", "Background activity and startup"),
    "apps": ("Локальные данные программ", "Apps' local data"),
    "secrets": ("Хранение секретов", "Stored secrets"),
    "self": ("Защита самого Яйцегейта", "Yaytsegate's own safety"),
    "backups": ("Резервные копии и откат", "Backups and undo"),
    "security": ("Базовая безопасность Windows", "Windows basic security"),
    "folders": ("Защита личных папок", "Personal folder protection"),
    "cloud": ("Облачная синхронизация", "Cloud sync"),
    "screen": ("История экрана и буфера", "Screen and clipboard history"),
    "accounts": ("Безопасность учётной записи", "Account security"),
    "retention": ("Хранение данных", "Data retention"),
    "autostart": ("Подписи программ автозагрузки", "Signatures of startup programs"),
    "files": ("Опасные файлы в «Загрузках»", "Dangerous files in Downloads"),
}


def failed(item):
    return item.id.startswith(("error.", "unavailable."))


def area_state(findings, area, ran=True, outcomes=None):
    """One of STATES for an area. A check that could not run never counts as "no problem": when every check
    of the area failed the state says so, and when only some did the area is "partly checked"."""
    if outcomes is None:
        outcomes = (["error" if any(item.area == area and item.id.startswith("error.") for item in findings) else
                     "unavailable" if any(item.area == area and item.id.startswith("unavailable.") for item in
                                          findings) else "ok"] if ran else [])
    if not outcomes:
        return NOT_RUN
    bad = [outcome for outcome in outcomes if outcome != "ok"]
    own = [item for item in findings if item.area == area and not failed(item)]
    if bad and len(bad) == len(outcomes):
        return ERROR if "error" in bad else UNAVAILABLE
    if any(item.level == "high" for item in own):
        return PROBLEM
    if any(item.level in ("medium", "low") for item in own):
        return ATTENTION
    if bad:
        return PARTIAL
    return CHECKED


# ------------------------------------------------------------------ Windows telemetry


def telemetry_rows():
    """(id, title, why, impact, [(path, name, kind, good)], missing is fine). Shares privacy_guard.WINDOWS."""
    import privacy_guard
    guard = {(path, name): (kind, value) for path, name, kind, value in privacy_guard.WINDOWS}
    advertising = r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo"
    language = r"Control Panel\International\User Profile"
    content = r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
    return [
        ("advertising", tr("Рекламный идентификатор включён", "Advertising ID is on"),
         tr("Windows выдаёт программам общий номер этого компьютера.", "Windows gives apps one shared number for this PC."),
         tr("Рекламные сети связывают твои действия в разных программах.", "Ad networks link what you do across apps."),
         [(advertising, "Enabled", *guard[(advertising, "Enabled")])], False),
        ("language", tr("Сайты видят список твоих языков", "Sites see your language list"),
         tr("Браузеры на движке Windows передают сайтам все языки из настроек.",
            "Browsers using Windows' engine send sites every language from your settings."),
         tr("Редкое сочетание языков помогает узнавать тебя среди посетителей.",
            "A rare mix of languages helps tell you apart from other visitors."),
         [(language, "HttpAcceptLanguageOptOut", *guard[(language, "HttpAcceptLanguageOptOut")])], False),
        ("tailored", tr("Советы и реклама по диагностическим данным", "Tips and ads from diagnostic data"),
         tr("Microsoft подбирает советы и рекламу по тому, как ты пользуешься Windows.",
            "Microsoft picks tips and ads based on how you use Windows."),
         tr("Данные об использовании компьютера работают на рекламу.", "Usage data is used for advertising."),
         [(r"Software\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled",
           DWORD, 0)], False),
        ("track_programs", tr("Windows запоминает запуски программ", "Windows tracks app launches"),
         tr("Список запускаемых программ хранится для подсказок «Пуска».", "Launched apps are recorded for Start suggestions."),
         tr("Любой, кто сядет за компьютер, увидит, чем ты пользуешься.", "Anyone at the PC can see what you use."),
         [(r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Start_TrackProgs", DWORD, 0)], False),
        ("typing", tr("Сбор набранного текста и рукописного ввода", "Typing and inking data collection"),
         tr("Windows изучает, что и как ты печатаешь, и собирает контакты для словаря.",
            "Windows learns what and how you type and collects contacts for its dictionary."),
         tr("Фрагменты текста и имена контактов попадают в облачный словарь.",
            "Text fragments and contact names end up in the cloud dictionary."),
         [(r"Software\Microsoft\InputPersonalization", "RestrictImplicitTextCollection", DWORD, 1),
          (r"Software\Microsoft\InputPersonalization", "RestrictImplicitInkCollection", DWORD, 1),
          (r"Software\Microsoft\InputPersonalization\TrainedDataStore", "HarvestContacts", DWORD, 0)], False),
        ("speech", tr("Голос отправляется в облако", "Voice is sent to the cloud"),
         tr("Онлайн-распознавание речи отправляет записи голоса в Microsoft.",
            "Online speech recognition sends voice recordings to Microsoft."),
         tr("Записи голоса хранятся у Microsoft.", "Voice recordings are kept by Microsoft."),
         [(r"Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy", "HasAccepted", DWORD, 0)], True),
        ("feedback", tr("Windows просит отзывы", "Windows asks for feedback"),
         tr("Запросы отзывов отправляют сведения об использовании.", "Feedback requests send usage details."),
         tr("Мелкая утечка сведений о работе с Windows.", "A small leak of how you use Windows."),
         [(r"Software\Microsoft\Siuf\Rules", "NumberOfSIUFInPeriod", DWORD, 0)], False),
        ("suggestions", tr("Реклама и «рекомендации» в Windows", "Ads and “suggestions” in Windows"),
         tr("Windows показывает рекламу и тихо ставит рекомендуемые приложения.",
            "Windows shows ads and quietly installs suggested apps."),
         tr("Появляются программы, которые ты не ставил; реклама учитывает твоё поведение.",
            "Apps you did not install appear; ads follow your behaviour."),
         [(content, "SubscribedContent-338388Enabled", DWORD, 0), (content, "SubscribedContent-338389Enabled", DWORD, 0),
          (content, "SubscribedContent-353694Enabled", DWORD, 0), (content, "SubscribedContent-353696Enabled", DWORD, 0),
          (content, "SystemPaneSuggestionsEnabled", DWORD, 0), (content, "SilentInstalledAppsEnabled", DWORD, 0)],
         False),
    ]


def telemetry_wrong(values, missing_ok):
    wrong = []
    for path, name, kind, good in values:
        current = REG.read(HKCU, path, name)
        if (current is None and not missing_ok) or (current is not None and current[1] != good):
            wrong.append((path, name, kind, good))
    return wrong


def apply_row(ident):
    """Turn one telemetry row off (used by the fix button and by automatic restore)."""
    for row_id, title, _why, _impact, values, missing_ok in telemetry_rows():
        if row_id == ident:
            return [set_value(path, name, kind, good, title) for path, name, kind, good in
                    telemetry_wrong(values, missing_ok)]
    return []


def check_telemetry():
    found = []
    for ident, title, why, impact, values, missing_ok in telemetry_rows():
        if not telemetry_wrong(values, missing_ok):
            continue
        level = "low" if ident in ("feedback", "track_programs") else "medium"
        found.append(Finding("telemetry." + ident, "telemetry", level, title, why, impact,
                             tr("Это официальная настройка Windows. Выключить можно здесь — старое значение "
                                "сохранится и возвращается во вкладке «Изменения».",
                                "This is an official Windows setting. Turn it off here: the old value is kept and "
                                "can be restored from the Changes tab."),
                             lambda ident=ident: apply_row(ident), tr("Выключить", "Turn off")))
    level = None
    for path in (r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
                 r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection"):
        value = REG.read(HKLM, path, "AllowTelemetry")
        if value is not None:
            level = value[1] if level is None else min(level, value[1])
    if level is None or level > 1:
        found.append(Finding("telemetry.diagnostics", "telemetry", "medium",
                             tr("Windows отправляет необязательные диагностические данные",
                                "Windows sends optional diagnostic data"),
                             tr("Кроме обязательных сведений, Microsoft получает данные о сайтах, программах и работе "
                                "компьютера.", "Besides required data, Microsoft receives details about sites, apps "
                                               "and how the PC is used."),
                             tr("Подробные сведения об использовании компьютера уходят в Microsoft.",
                                "Detailed usage data goes to Microsoft."),
                             tr("Это общесистемная настройка с правами администратора: открой «Диагностика и отзывы» "
                                "и выключи «Отправлять необязательные диагностические данные».",
                                "A system-wide, admin-level setting: open Diagnostics & feedback and turn off "
                                "“Send optional diagnostic data”."), open_uri="ms-settings:privacy-feedback"))
    return found


def check_region():
    import region_audit
    return region_audit.check_region()


# ------------------------------------------------------------------ permissions

CONSENT = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
CAPABILITIES = {
    "webcam": ("Камера", "Camera", "ms-settings:privacy-webcam"),
    "microphone": ("Микрофон", "Microphone", "ms-settings:privacy-microphone"),
    "location": ("Местоположение", "Location", "ms-settings:privacy-location"),
    "contacts": ("Контакты", "Contacts", "ms-settings:privacy-contacts"),
    "appointments": ("Календарь", "Calendar", "ms-settings:privacy-calendar"),
    "phoneCallHistory": ("Журнал звонков", "Call history", "ms-settings:privacy-callhistory"),
    "email": ("Почта", "Email", "ms-settings:privacy-email"),
    "chat": ("Сообщения", "Messages", "ms-settings:privacy-messaging"),
    "userAccountInformation": ("Сведения об учётной записи", "Account info", "ms-settings:privacy-accountinfo"),
    "userNotificationListener": ("Доступ к уведомлениям", "Notification access", "ms-settings:privacy-notifications"),
    "documentsLibrary": ("Документы", "Documents", "ms-settings:privacy-documents"),
    "picturesLibrary": ("Изображения", "Pictures", "ms-settings:privacy-pictures"),
    "videosLibrary": ("Видео", "Videos", "ms-settings:privacy-videos"),
    "broadFileSystemAccess": ("Все файлы", "All files", "ms-settings:privacy-broadfilesystemaccess"),
    "graphicsCaptureProgrammatic": ("Снимки экрана", "Screen capture", "ms-settings:privacy-graphicscaptureprogrammatic"),
    "radios": ("Радиомодули", "Radios", "ms-settings:privacy-radios"),
}
SENSITIVE = {"webcam", "microphone", "location", "graphicsCaptureProgrammatic", "broadFileSystemAccess"}


def filetime(value):
    if not isinstance(value, int) or value <= 0:
        return 0.0
    return value / 10_000_000 - 11_644_473_600


def app_label(key):
    if "#" in key:
        return Path(key.replace("#", "\\")).name
    import app_cleanup
    return app_cleanup.pretty_package(key)


def last_use(values):
    used = filetime(values.get("LastUsedTimeStart", (0, 0))[1])
    stop = values.get("LastUsedTimeStop")
    if used and stop is not None and filetime(stop[1]) == 0:
        return used, tr("использует прямо сейчас", "using it right now")
    if used:
        return used, tr("последний раз: ", "last used: ") + time.strftime("%d.%m.%Y %H:%M", time.localtime(used))
    return 0.0, tr("не пользовалась", "never used")


def check_permissions(now=None):
    """Store apps get one switch each (Windows honours it). Classic desktop apps share one switch:
    Windows records their use but does not let them be denied one by one, so they are listed without switches."""
    now = now or time.time()
    found = []
    for capability, (ru, en, uri) in CAPABILITIES.items():
        base = CONSENT + "\\" + capability
        title = tr(ru, en)
        policy = REG.read(HKLM, base, "Value")
        if policy is not None and policy[1] == "Deny":
            continue      # closed for the whole computer by an administrator
        overall = REG.read(HKCU, base, "Value")
        if overall is not None and overall[1] == "Deny":
            continue
        entries, recent = [], []
        for sub in REG.subkeys(HKCU, base):
            if sub.casefold() == "nonpackaged":
                continue
            values = REG.values(HKCU, base + "\\" + sub)
            allowed = values.get("Value", (SZ, "Allow"))[1] != "Deny"
            used, detail = last_use(values)
            if allowed and used and now - used < WEEK:
                recent.append(app_label(sub))

            def toggle(on, path=base + "\\" + sub, label=app_label(sub), title=title):
                return set_value(path, "Value", SZ, "Allow" if on else "Deny",
                                 tr(f"{title}: {'разрешено' if on else 'запрещено'} для {label}",
                                    f"{title}: {'allowed' if on else 'denied'} for {label}"))
            entries.append(Entry(app_label(sub), detail, allowed, toggle,
                                 tr("Приложение из Microsoft Store: Windows соблюдает запрет.",
                                    "Store app: Windows enforces the switch.")))
        desktop_base = base + "\\NonPackaged"
        desktop = REG.subkeys(HKCU, desktop_base)
        if desktop:
            shared = REG.read(HKCU, desktop_base, "Value")
            on = shared is None or shared[1] != "Deny"

            def toggle_desktop(value, path=desktop_base, title=title):
                return set_value(path, "Value", SZ, "Allow" if value else "Deny",
                                 tr(f"{title}: классическим программам {'разрешено' if value else 'запрещено'}",
                                    f"{title}: desktop apps {'allowed' if value else 'denied'}"))
            entries.append(Entry(tr("Все классические программы", "All desktop apps"),
                                 tr("Одна общая настройка Windows для программ не из Store.",
                                    "One shared Windows switch for non-Store apps."), on, toggle_desktop,
                                 tr("Запрет закроет доступ сразу всем таким программам.",
                                    "Denying closes access for all of them at once.")))
            for sub in desktop:
                values = REG.values(HKCU, desktop_base + "\\" + sub)
                used, detail = last_use(values)
                if on and used and now - used < WEEK:
                    recent.append(app_label(sub))
                entries.append(Entry(app_label(sub), detail + " · " + sub.replace("#", "\\"), None, None,
                                     tr("Windows не позволяет запретить доступ одной классической программе — "
                                        "только всем сразу (строка выше).",
                                        "Windows cannot deny a single desktop app — only all of them (row above).")))
        allowed = [entry for entry in entries if entry.on]
        if not allowed:
            continue
        level = "medium" if capability in SENSITIVE and recent else "low"
        text = tr(f"Доступ открыт: {len(allowed)}.", f"Access open: {len(allowed)}.")
        if recent:
            text += tr(" За неделю пользовались: ", " Used this week by: ") + ", ".join(recent[:6]) + "."
        found.append(Finding("permissions." + capability, "permissions", level, f"{title}", text,
                             tr("Программа с доступом может включить это без отдельного вопроса.",
                                "An app with access can use it without asking again."),
                             tr("Сними разрешение у программ, которым оно не нужно; вернуть можно в любой момент.",
                                "Take it from apps that do not need it; you can give it back any time."),
                             open_uri=uri, entries=entries))
    found.extend(check_background_apps())
    found.extend(check_notifications())
    return found


BACKGROUND = r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications"
NOTIFICATIONS = r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings"


def check_background_apps():
    if (REG.read(HKCU, BACKGROUND, "GlobalUserDisabled") or (0, 0))[1] == 1:
        return []
    entries = []
    for sub in REG.subkeys(HKCU, BACKGROUND):
        values = REG.values(HKCU, BACKGROUND + "\\" + sub)
        on = values.get("Disabled", (DWORD, 0))[1] != 1 and values.get("DisabledByUser", (DWORD, 0))[1] != 1

        def toggle(value, path=BACKGROUND + "\\" + sub, label=app_label(sub)):
            title = tr(f"Работа в фоне {'разрешена' if value else 'запрещена'}: {label}",
                       f"Background {'allowed' if value else 'denied'}: {label}")
            ids = [set_value(path, "Disabled", DWORD, 0 if value else 1, title)]
            ids.append(set_value(path, "DisabledByUser", DWORD, 0 if value else 1, title))
            return ids
        entries.append(Entry(app_label(sub), "", on, toggle, tr("Работает для приложений из Store.",
                                                                "Applies to Store apps.")))
    allowed = [entry for entry in entries if entry.on]
    if not allowed:
        return []
    return [Finding("permissions.background", "permissions", "low",
                    tr("Работа приложений в фоне", "Apps running in the background"),
                    tr(f"Работать и выходить в сеть закрытыми могут: {len(allowed)}.",
                       f"Allowed to run and use the network while closed: {len(allowed)}."),
                    tr("Расход батареи и трафика, обновления данных без твоего ведома.",
                       "Battery and traffic use; data refreshed without you knowing."),
                    tr("Запрети фон тем, чьи уведомления не нужны. Классические программы этой настройкой не "
                       "управляются — смотри «Фоновая активность».",
                       "Deny background for apps whose notifications you do not need. Desktop apps are not covered "
                       "by this switch — see Background activity."), open_uri="ms-settings:privacy-backgroundapps",
                    entries=entries)]


def check_notifications():
    entries = []
    for sub in REG.subkeys(HKCU, NOTIFICATIONS):
        values = REG.values(HKCU, NOTIFICATIONS + "\\" + sub)
        on = values.get("Enabled", (DWORD, 1))[1] != 0

        def toggle(value, path=NOTIFICATIONS + "\\" + sub, label=app_label(sub.split("!")[0])):
            return set_value(path, "Enabled", DWORD, 1 if value else 0,
                             tr(f"Уведомления {'включены' if value else 'выключены'}: {label}",
                                f"Notifications {'on' if value else 'off'}: {label}"))
        entries.append(Entry(app_label(sub.split("!")[0]) if "_" in sub or "#" in sub else sub, "", on, toggle,
                             tr("Работает и для классических программ, и для Store.", "Works for desktop and Store apps.")))
    allowed = [entry for entry in entries if entry.on]
    if not allowed:
        return []
    return [Finding("permissions.notifications", "permissions", "low",
                    tr("Уведомления программ", "App notifications"),
                    tr(f"Показывать уведомления могут: {len(allowed)}.", f"Allowed to show notifications: {len(allowed)}."),
                    tr("Текст сообщений виден на заблокированном экране и в центре уведомлений.",
                       "Message text shows on the lock screen and in the notification centre."),
                    tr("Выключи уведомления программам, от которых они не нужны.",
                       "Turn notifications off for apps you do not need them from."),
                    open_uri="ms-settings:notifications", entries=entries)]


# ------------------------------------------------------------------ background parts

RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
APPROVED = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"
CRITICAL = re.compile(r"defender|antivirus|antimalware|kaspersky|\beset\b|avast|\bavg\b|bitdefender|norton|mcafee|"
                      r"malwarebytes|sophos|drweb|dr\.web|firewall|security|wireguard|openvpn|v2ray|xray|sing-?box|"
                      r"clash|yaytsegate|яйцегейт|nvidia|amd|intel|realtek|audio|bluetooth|driver", re.I)


def startup_folder():
    return Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"


def suspicious(path):
    text = os.path.normcase(str(path or ""))
    temp = os.path.normcase(os.environ.get("TEMP", "\0"))
    downloads = os.path.normcase(str(Path.home() / "Downloads"))
    return bool(text) and (text.startswith(temp) or text.startswith(downloads))


def switched_off(hive, approved, name):
    state = REG.read(hive, approved, name)
    return bool(state and isinstance(state[1], bytes) and state[1] and state[1][0] % 2 == 1)


def approval(approved, name, on):
    """Task Manager's own Enable/Disable: the Run value stays, a flag byte says whether it starts."""
    return set_value(approved, name, BINARY, bytes([2 if on else 3]) + bytes(11),
                     tr(f"Автозагрузка «{name}»: {'включена' if on else 'выключена'}",
                        f"Startup “{name}”: {'on' if on else 'off'}"))


def startup_entries():
    """[(hive, name, exe, enabled, toggle)] from Run keys and the Startup folder."""
    from browser_setup import exe_from_command
    rows = []
    for hive, path, approved in ((HKCU, RUN, APPROVED + r"\Run"), (HKLM, RUN, APPROVED + r"\Run"),
                                 (HKLM, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                                  APPROVED + r"\Run32")):
        for name, (_kind, command) in REG.values(hive, path).items():
            exe = exe_from_command(str(command)) if isinstance(command, str) else None
            exe = exe if exe and str(exe) != "." else None
            toggle = (lambda on, approved=approved, name=name: approval(approved, name, on)) if hive == HKCU else None
            rows.append((hive, name, exe, not switched_off(hive, approved, name), toggle))
    folder = startup_folder()
    try:
        links = sorted(folder.iterdir()) if folder.is_dir() else []
    except OSError:
        links = []
    for link in links:
        if link.name.casefold() != "desktop.ini":
            rows.append((HKCU, link.stem, str(link), not switched_off(HKCU, APPROVED + r"\StartupFolder", link.name),
                         lambda on, name=link.name: approval(APPROVED + r"\StartupFolder", name, on)))
    return rows


def services():
    """Automatic services that are not part of Windows: [(name, display name, binary, status, start type)]."""
    import psutil
    windows = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows"))
    found = []
    try:
        for service in psutil.win_service_iter():
            try:
                info = service.as_dict()
            except (psutil.Error, OSError):
                continue
            binary = (info.get("binpath") or "").strip()
            path = binary[1:].split('"')[0] if binary.startswith('"') else re.split(r"\s+[-/]", binary)[0]
            if info.get("start_type") == "automatic" and not os.path.normcase(path).startswith(windows):
                found.append((info.get("name"), info.get("display_name") or info.get("name"), path,
                              info.get("status"), info.get("start_type")))
    except (OSError, AttributeError):
        pass
    return sorted(found, key=lambda row: str(row[1]).casefold())


def scheduled_tasks():
    """Enabled scheduled tasks outside \\Microsoft\\: [(path, name, program, last run)]."""
    import integration
    try:
        output = integration.ps(
            "Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\\Microsoft\\*' } | "
            "ForEach-Object { [pscustomobject]@{p=$_.TaskPath; n=$_.TaskName; "
            "e=(($_.Actions | Select-Object -First 1).Execute)} } | ConvertTo-Json -Compress",
            tr("Чтение планировщика заданий", "Reading scheduled tasks"))
        data = json.loads(output.strip() or "[]")
    except (OSError, ValueError):
        return []
    data = [data] if isinstance(data, dict) else data
    return [(item.get("p") or "\\", item.get("n") or "", os.path.expandvars(item.get("e") or ""))
            for item in data if isinstance(item, dict)]


def disable_task(path, name, enabled):
    change = record(tr(f"Задание «{name}»: {'включено' if enabled else 'выключено'}",
                       f"Task “{name}”: {'enabled' if enabled else 'disabled'}"), "task",
                    {"path": path, "name": name, "enabled": not enabled})
    admin(admin_ops.task(path, name, enabled), tr("Задание планировщика", "Scheduled task"))
    return change


def service_manual(name, display, manual):
    change = record(tr(f"Служба «{display}»: {'вручную' if manual else 'автоматически'}",
                       f"Service “{display}”: {'manual' if manual else 'automatic'}"), "service",
                    {"name": name, "before": "Automatic" if manual else "Manual"})
    admin(admin_ops.service(name, "Manual" if manual else "Automatic"), tr("Служба Windows", "Windows service"))
    return change


def owner_of(path, matcher):
    """Which installed app a program file belongs to, by its folders and name."""
    if not path or matcher is None:
        return ""
    for part in reversed(Path(path).parts[:-1]):
        label = matcher.match(part)
        if label:
            return label
    return matcher.match(Path(path).stem) or ""


def processes_by_app(matcher):
    """{app: [(name, pid, cpu %, memory bytes, exe)]} for third-party processes running now."""
    import psutil
    windows = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows"))
    found = {}
    for process in psutil.process_iter(["name", "exe", "memory_info", "cpu_times"]):
        exe = process.info.get("exe") or ""
        if not exe or os.path.normcase(exe).startswith(windows):
            continue
        label = owner_of(exe, matcher)
        if label:
            memory = getattr(process.info.get("memory_info"), "rss", 0)
            times = process.info.get("cpu_times")
            found.setdefault(label, []).append((process.info.get("name"), process.pid,
                                                (times.user + times.system) if times else 0.0, memory, exe))
    return found


def check_background(matcher=None, tasks=None, service_list=None):
    found, entries, broken, risky = [], [], [], []
    for hive, name, exe, enabled, toggle in startup_entries():
        detail = str(exe or "")
        owner = owner_of(exe, matcher)
        if owner:
            detail = f"{owner} · {detail}"
        if exe and not Path(exe).exists():
            broken.append(name)
            detail = tr("файл не найден: ", "file missing: ") + detail
        if suspicious(exe):
            risky.append(name)
        note = ""
        if toggle is None:
            note = tr("Запись для всех пользователей: меняется в Диспетчере задач → Автозагрузка (нужны права "
                      "администратора).", "An all-users entry: change it in Task Manager → Startup apps (admin).")
        if CRITICAL.search(f"{name} {exe}"):
            toggle, note = None, tr("Защитная, системная или VPN-программа: отключение защищено.",
                                    "A security, system or VPN app: turning it off is protected.")
        entries.append(Entry(name, detail, enabled, toggle, note))
    if entries:
        on = sum(1 for entry in entries if entry.on)
        level = "high" if risky else "medium" if broken else "low"
        text = tr(f"Вместе с Windows запускаются: {on}.", f"Starting with Windows: {on}.")
        if risky:
            text += tr(" Запуск из «Загрузок» или временной папки: ", " Started from Downloads or Temp: ") + \
                ", ".join(risky) + "."
        if broken:
            text += tr(" Записи удалённых программ: ", " Entries of removed apps: ") + ", ".join(broken) + "."
        found.append(Finding("background.startup", "background", level, tr("Автозагрузка", "Startup apps"), text,
                             tr("Такие программы работают с момента входа и могут выходить в сеть, пока ты их не "
                                "видишь. Запуск из «Загрузок» или Temp — частый признак вредоносной программы.",
                                "They run from sign-in and can use the network unseen. Starting from Downloads or Temp "
                                "is a common malware sign."),
                             tr("Выключение здесь — штатный способ Windows (как в Диспетчере задач): запись остаётся, "
                                "вернуть можно переключателем.",
                                "Turning off here is Windows' own way (as in Task Manager): the entry stays, switch it "
                                "back any time."), entries=entries, open_uri="ms-settings:startupapps"))
    tasks = scheduled_tasks() if tasks is None else tasks
    if tasks:
        rows = []
        for path, name, program in tasks:
            critical = bool(CRITICAL.search(f"{path}{name} {program}"))
            owner = owner_of(program, matcher)
            rows.append(Entry(name, (f"{owner} · " if owner else "") + f"{path} · {program}", True,
                              None if critical else (lambda on, path=path, name=name: disable_task(path, name, on)),
                              tr("Защищено: системное, защитное или VPN-задание.", "Protected: system, security or VPN.")
                              if critical else tr("Выключение попросит права администратора один раз.",
                                                  "Turning off asks for administrator rights once.")))
        found.append(Finding("background.tasks", "background", "low",
                             tr(f"Задания планировщика: {len(tasks)}", f"Scheduled tasks: {len(tasks)}"),
                             tr("Запускаются по расписанию или событиям, даже если программы нет в автозагрузке. "
                                "Часто это проверка обновлений и отправка телеметрии.",
                                "They run on a schedule or on events even without a startup entry. Often update "
                                "checks and telemetry."),
                             tr("Работают незаметно, в том числе когда программа закрыта.",
                                "They run unseen, including when the app is closed."),
                             tr("Выключенное задание можно включить обратно во вкладке «Изменения».",
                                "A disabled task can be enabled again from the Changes tab."), entries=rows))
    service_list = services() if service_list is None else service_list
    if service_list:
        rows = []
        for name, display, path, status, _start in service_list:
            critical = bool(CRITICAL.search(f"{name} {display} {path}"))
            owner = owner_of(path, matcher)
            rows.append(Entry(display, (f"{owner} · " if owner else "") + f"{path} · {status}", True,
                              None if critical else (lambda on, name=name, display=display:
                                                     service_manual(name, display, not on)),
                              tr("Защищено: системная, защитная или VPN-служба.", "Protected: system, security or VPN.")
                              if critical else tr("Выключение переводит службу на запуск вручную (права администратора). "
                                                  "Программа может перестать обновляться или работать.",
                                                  "Off sets the service to Manual (admin rights). The app may stop "
                                                  "updating or working.")))
        found.append(Finding("background.services", "background", "low",
                             tr(f"Сторонние службы с автозапуском: {len(service_list)}",
                                f"Third-party services starting automatically: {len(service_list)}"),
                             tr("Службы работают всё время, пока включён компьютер, часто с повышенными правами.",
                                "Services run the whole time the PC is on, often with high privileges."),
                             tr("Постоянная фоновая активность и выход в сеть.", "Constant background activity and "
                                                                                 "network use."),
                             tr("Ненужную службу можно перевести на запуск вручную; вернуть — во вкладке «Изменения».",
                                "Set an unneeded service to Manual; undo from the Changes tab."), entries=rows))
    if matcher is not None:
        running = processes_by_app(matcher)
        if running:
            rows = []
            for app, items in sorted(running.items(), key=lambda pair: -sum(row[3] for row in pair[1])):
                memory = sum(row[3] for row in items)
                rows.append(Entry(app, tr(f"процессов: {len(items)} · память {memory >> 20} МБ · ",
                                          f"{len(items)} processes · {memory >> 20} MB · ") +
                                  ", ".join(sorted({row[0] for row in items}))[:200]))
            found.append(Finding("background.processes", "background", "ok",
                                 tr(f"Сейчас работают программ: {len(running)}", f"Apps running now: {len(running)}"),
                                 tr("Процессы установленных программ, включая помощники и программы обновления.",
                                    "Processes of installed apps, including helpers and updaters."), entries=rows))
    return found


# ------------------------------------------------------------------ network and system configuration

INTERFACES = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
FIREWALL = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
INTERNET = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
ROOTS = r"Software\Microsoft\SystemCertificates\Root\Certificates"
PARTS = {
    "dns": (("DNS-серверы", "DNS servers"), ("Запросы имён сайтов уходят на другой сервер — он видит, куда ты ходишь.",
                                             "Site name lookups go to another server that sees where you go.")),
    "hosts": (("Файл hosts", "The hosts file"), ("Сайты могут открываться с подменённого адреса.",
                                                  "Sites may open from a substituted address.")),
    "proxy": (("Системный прокси", "System proxy"), ("Трафик программ идёт через другой узел.",
                                                    "App traffic goes through another host.")),
    "roots": (("Корневые сертификаты", "Root certificates"), ("Новый корневой сертификат позволяет читать "
                                                               "зашифрованный трафик.",
                                                               "A new root certificate can read encrypted traffic.")),
    "firewall": (("Брандмауэр Windows", "Windows Firewall"), ("Без брандмауэра программы и сеть ничем не ограничены.",
                                                              "Without the firewall nothing limits apps or the network.")),
    "firewall_rules": (("Правила брандмауэра", "Firewall rules"), ("Программа могла открыть себе доступ в сеть.",
                                                                   "An app may have opened network access for itself.")),
    "adapters": (("Сетевые адаптеры", "Network adapters"), ("Новый адаптер может направлять трафик мимо VPN.",
                                                            "A new adapter can route traffic around the VPN.")),
    "routes": (("Маршруты по умолчанию", "Default routes"), ("Трафик может идти мимо VPN.",
                                                             "Traffic may bypass the VPN.")),
    "protection": (("VPN, усиленная защита и «Без VPN — без сети»", "VPN, enhanced protection and kill switch"),
                   ("Защита от утечек могла выключиться.", "Leak protection may have turned off.")),
    "privacy": (("Настройки приватности Windows", "Windows privacy settings"),
                ("Обновление Windows могло вернуть сбор данных.", "A Windows update may have turned data collection back on.")),
}


def hosts_file():
    return Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"


def hosts_entries(path=None):
    found = []
    try:
        text = Path(path or hosts_file()).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return found
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            parts = line.split()
            found.extend(f"{parts[0]} {name}" for name in parts[1:])
    return sorted(found)


def default_routes():
    """IPv4 default routes as 'gateway via interface' (route print uses numbers, not words, in every language)."""
    try:
        output = subprocess.run(["route", "print", "-4", "0.0.0.0"], capture_output=True, text=True, timeout=10,
                                creationflags=subprocess.CREATE_NO_WINDOW).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    ip = r"\d+\.\d+\.\d+\.\d+"
    return sorted({f"{match[0]} via {match[1]}" for match in
                   re.findall(rf"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+({ip}|\S+)\s+({ip})\s+\d+", output, re.M)})


def adapters():
    import psutil
    try:
        return sorted(name for name, stats in psutil.net_if_stats().items() if stats.isup)
    except (OSError, psutil.Error):
        return []


def protection():
    import strict_gate
    data = strict_gate.settings()
    return {"strict": bool(data.get("enabled")), "kill_all": bool(data.get("kill_all"))}


def privacy_values():
    return {ident: not telemetry_wrong(values, missing_ok)
            for ident, _title, _why, _impact, values, missing_ok in telemetry_rows()}


def configuration(hosts=None, system=True):
    dns = set()
    for interface in REG.subkeys(HKLM, INTERFACES):
        for name in ("NameServer", "DhcpNameServer"):
            value = REG.read(HKLM, INTERFACES + "\\" + interface, name)
            if value and isinstance(value[1], str):
                dns.update(item for item in re.split(r"[ ,]+", value[1]) if item)
    proxy = REG.values(HKCU, INTERNET)
    firewall = {}
    for profile in ("DomainProfile", "StandardProfile", "PublicProfile"):
        value = REG.read(HKLM, FIREWALL + "\\" + profile, "EnableFirewall")
        firewall[profile] = None if value is None else int(value[1])
    rules = REG.values(HKLM, FIREWALL + r"\FirewallRules")
    return {"dns": sorted(dns), "hosts": hosts_entries(hosts),
            "proxy": {name: str(proxy.get(name, (0, ""))[1]) for name in ("ProxyEnable", "ProxyServer", "AutoConfigURL")},
            "roots": sorted(REG.subkeys(HKCU, ROOTS)), "firewall": firewall,
            "firewall_rules": len(rules), "adapters": adapters() if system else [],
            "routes": default_routes() if system else [], "protection": protection() if system else {},
            "privacy": privacy_values()}


def baseline():
    try:
        data = automatic.read_json(BASELINE)
        return data if isinstance(data, dict) and "state" in data else None
    except (OSError, ValueError):
        return None


def accept(state):
    """Save the current configuration as the reference."""
    automatic.write_json(BASELINE, {"saved": time.time(), "state": state, "detected": {}})


def deviations(state):
    """[(part, before, now, first detected)] against the reference; first-detection times are kept."""
    data = baseline()
    if data is None:
        return []
    detected = dict(data.get("detected") or {})
    found = []
    for part in PARTS:
        before, now = data["state"].get(part), state.get(part)
        if before is None or before == now:
            detected.pop(part, None)
            continue
        detected.setdefault(part, time.time())
        found.append((part, before, now, detected[part]))
    data["detected"] = detected
    automatic.write_json(BASELINE, data)
    return found


def describe_change(part, before, now):
    if isinstance(before, list) and isinstance(now, list):
        added, removed = sorted(set(now) - set(before)), sorted(set(before) - set(now))
        text = []
        if added:
            text.append(tr("добавлено: ", "added: ") + "; ".join(map(str, added[:5])))
        if removed:
            text.append(tr("убрано: ", "removed: ") + "; ".join(map(str, removed[:5])))
        return ", ".join(text)
    if isinstance(before, dict) and isinstance(now, dict):
        return "; ".join(f"{name}: {before.get(name)} → {now.get(name)}" for name in sorted(set(before) | set(now))
                         if before.get(name) != now.get(name))
    return f"{before} → {now}"


def check_configuration(hosts=None, system=True):
    state = configuration(hosts, system)
    found = []
    off = [name for name, value in state["firewall"].items() if value == 0]
    if off:
        found.append(Finding("network.firewall", "network", "high", tr("Брандмауэр Windows выключен",
                                                                       "Windows Firewall is off"),
                             tr("Профили без защиты: ", "Unprotected profiles: ") + ", ".join(off) + ".",
                             tr(*PARTS["firewall"][1]), tr("Включи брандмауэр в «Безопасности Windows». "
                                                           "«Без сети» для программ без него не работает.",
                                                           "Turn it on in Windows Security. Per-app “No network” "
                                                           "does not work without it."),
                             open_uri="windowsdefender://network"))
    proxy = state["proxy"]
    if proxy.get("ProxyEnable") == "1" or proxy.get("AutoConfigURL"):
        server = proxy.get("ProxyServer") or proxy.get("AutoConfigURL")
        local = bool(re.match(r"(https?://)?(127\.|localhost|\[?::1)", server or ""))
        if not local:
            found.append(Finding("network.proxy", "network", "medium", tr("Включён внешний системный прокси",
                                                                          "An outside system proxy is on"),
                                 tr(f"Трафик программ идёт через {server}.", f"App traffic goes through {server}."),
                                 tr(*PARTS["proxy"][1]),
                                 tr("Если адрес незнаком — выключи прокси в «Параметрах».",
                                    "If you do not know the address, turn the proxy off in Settings."),
                                 open_uri="ms-settings:network-proxy"))
    if baseline() is None:
        accept(state)
        return found
    for part, before, now, detected in deviations(state):
        name, impact = PARTS[part]
        level = "high" if part in ("roots", "firewall") else "medium"
        found.append(Finding("network.change." + part, "network", level,
                             tr("Изменилось: ", "Changed: ") + tr(*name),
                             describe_change(part, before, now) + tr(" · замечено ", " · noticed ") +
                             time.strftime("%d.%m.%Y %H:%M", time.localtime(detected)),
                             tr(*impact),
                             tr("Если это сделал ты или знакомая программа — нажми «Принять как эталон».",
                                "If you or a known app did this, press Accept as reference."),
                             lambda: accept(configuration(hosts, system)), tr("Принять как эталон", "Accept as reference")))
    return found


# ------------------------------------------------------------------ secrets and Yaytsegate itself


def check_secrets(home=None):
    import clients
    import vault
    found = []
    stored = clients.preferences().get("secrets", {})
    plain = {name: value for name, value in stored.items() if value and not vault.is_sealed(value)}
    if plain:
        def fix(plain=plain):
            record(tr("Ключи Clash API зашифрованы", "Clash API keys sealed"), "secrets", dict(plain))
            clients.save_preferences(secrets={name: vault.seal(value) for name, value in plain.items()})
        found.append(Finding("self.clash", "self", "medium",
                             tr("Ключ Clash API хранится открытым текстом", "The Clash API key is stored as plain text"),
                             tr("Ключ лежит в файле настроек Яйцегейта.", "The key sits in Yaytsegate's settings file."),
                             tr("Любая программа может прочитать его и управлять VPN-клиентом.",
                                "Any app can read it and control the VPN client."),
                             tr("Зашифровать средствами Windows (DPAPI): прочитать сможет только твоя учётная запись.",
                                "Seal it with Windows (DPAPI): only your account can read it."), fix,
                             tr("Зашифровать", "Seal")))
    home = Path(home or Path.home())
    checks = [(".git-credentials", None, tr("пароли Git", "Git passwords")),
              (".aws/credentials", None, tr("ключи AWS", "AWS keys")),
              (".npmrc", re.compile(r"_authToken\s*=|_auth\s*="), tr("токен npm", "npm token")),
              (".docker/config.json", re.compile(r'"auth"\s*:\s*"[^"]+'), tr("пароль Docker", "Docker password")),
              (".pypirc", re.compile(r"password\s*[=:]"), tr("пароль PyPI", "PyPI password"))]
    exposed = []
    for relative, pattern, label in checks:
        file = home / relative
        try:
            if not file.is_file() or file.stat().st_size > 1 << 20:
                continue
            if pattern is None or pattern.search(file.read_text(encoding="utf-8", errors="replace")):
                exposed.append(Entry(label, str(file)))
        except OSError:
            continue
    if exposed:
        found.append(Finding("secrets.files", "secrets", "medium",
                             tr("Пароли и токены лежат в открытых файлах", "Passwords and tokens sit in plain files"),
                             ", ".join(entry.name for entry in exposed) + ".",
                             tr("Любая запущенная программа может их прочитать и отправить.",
                                "Any running app can read and send them."),
                             tr("Перенеси их в «Диспетчер учётных данных» Windows (git credential.helper manager, docker "
                                "credsStore wincred) и удали из файлов. Яйцегейт эти файлы не меняет.",
                                "Move them to Windows Credential Manager (git credential.helper manager, docker "
                                "credsStore wincred) and remove them from the files. Yaytsegate leaves them alone."),
                             entries=exposed))
    return found


def check_self():
    """Yaytsegate's own storage: where it keeps data, whether reports and backups are safe."""
    import app_cleanup
    found = []
    data = product.data_dir()
    profile = Path(os.environ.get("USERPROFILE", str(Path.home())))
    if not Path(os.path.abspath(data)).is_relative_to(Path(os.path.abspath(profile))):
        found.append(Finding("self.location", "self", "medium", tr("Данные Яйцегейта вне профиля",
                                                                    "Yaytsegate's data is outside the profile"),
                             str(data), tr("Их могут читать другие пользователи компьютера.",
                                           "Other users of the PC may read them."),
                             tr("Верни LOCALAPPDATA к папке профиля.", "Point LOCALAPPDATA back to the profile.")))
    sensitive = []
    for backup in app_cleanup.backups():
        try:
            if app_cleanup.manifest(backup.path).get("keep_protected") is False:
                sensitive.append(backup)
        except (OSError, ValueError):
            continue
    if sensitive:
        found.append(Finding("self.backups", "self", "low",
                             tr(f"Резервные копии с данными входа: {len(sensitive)}",
                                f"Backups holding sign-in data: {len(sensitive)}"),
                             tr("При сбросе без сохранения входа в копию попали cookies и токены.",
                                "A reset without keeping sign-in put cookies and tokens into the backup."),
                             tr("Копии лежат в твоём профиле (доступ только у твоей учётной записи), но с ними можно "
                                "войти в твои аккаунты.",
                                "They sit in your profile (only your account can open them), but they can sign in "
                                "as you."),
                             tr("Удали ненужные копии во вкладке «Изменения». Срок хранения — "
                                f"{app_cleanup.BACKUP_DAYS} дней.",
                                f"Delete unneeded ones in the Changes tab. They are kept {app_cleanup.BACKUP_DAYS} days.")))
    return found


def check_backups():
    import app_cleanup
    found = []
    pending = app_cleanup.pending_operation()
    if pending:
        found.append(Finding("backups.pending", "backups", "high",
                             tr(f"Сброс «{pending.get('app')}» прервался", f"Resetting “{pending.get('app')}” stopped"),
                             tr("Программа закрылась или компьютер выключился во время удаления.",
                                "The program closed or the PC turned off while deleting."),
                             tr("Часть данных программы удалена, часть — нет.", "Some of the app's data is gone, some not."),
                             tr("Восстанови копию — она проверена и цела.", "Restore the backup — it is checked and whole."),
                             lambda path=pending["archive"]: app_cleanup.restore(Path(path)),
                             tr("Восстановить", "Restore")))
    broken = [backup for backup in app_cleanup.backups() if app_cleanup.verify(backup.path)]
    if broken:
        found.append(Finding("backups.broken", "backups", "high",
                             tr(f"Повреждённые резервные копии: {len(broken)}", f"Damaged backups: {len(broken)}"),
                             ", ".join(backup.app for backup in broken),
                             tr("Восстановить из них все файлы не получится.", "Not every file can be restored from them."),
                             tr("Проверь диск; повреждённые файлы при восстановлении пропускаются с ошибкой.",
                                "Check the disk; damaged files stop the restore with an error.")))
    return found


# ------------------------------------------------------------------ apps' local data


def check_apps(groups):
    import app_cleanup
    found = []
    tracking = [(group, [item for item in group.items if item.kind in ("telemetry", "crash")]) for group in groups]
    tracking = [(group, items) for group, items in tracking if items and sum(item.size for item in items) > 0]
    if tracking:
        items = [item for _group, rows in tracking for item in rows]
        total = sum(item.size for item in items)
        entries = [Entry(group.name, app_cleanup.size_text(sum(item.size for item in rows))) for group, rows in
                   sorted(tracking, key=lambda pair: -sum(item.size for item in pair[1]))]
        found.append(Finding("apps.telemetry", "apps", "medium" if total > 50 << 20 else "low",
                             tr(f"Телеметрия и отчёты о сбоях в программах: {app_cleanup.size_text(total)}",
                                f"Telemetry and crash reports in apps: {app_cleanup.size_text(total)}"),
                             tr("Файлы ждут отправки разработчикам.", "These files wait to be sent to developers."),
                             tr("В отчётах о сбоях бывают куски памяти программы: открытые документы, адреса, имена.",
                                "Crash reports can contain parts of the app's memory: open documents, addresses, names."),
                             tr("Удалить безопасно: программы создают их заново. Подробно — во вкладке «Приложения».",
                                "Safe to delete: apps recreate them. Details are in the Apps tab."),
                             lambda items=items: app_cleanup.clean(items), tr("Удалить", "Delete"), entries=entries))
    identity = [group.name for group in groups if any(item.kind == "identity" for item in group.items)]
    if identity:
        found.append(Finding("apps.identity", "apps", "low",
                             tr(f"Программы с постоянным идентификатором устройства: {len(identity)}",
                                f"Apps keeping a permanent device id: {len(identity)}"),
                             ", ".join(identity[:10]) + ".",
                             tr("Разработчик узнаёт этот компьютер между запусками и переустановками.",
                                "The developer recognises this PC across runs and reinstalls."),
                             tr("Номер защищён от случайного удаления: без него программа может потребовать вход или "
                                "активацию. Убрать — только сбросом программы с копией.",
                                "It is protected from accidental deletion: without it the app may ask to sign in or "
                                "activate. Only an app reset with a backup removes it.")))
    safe = sum(item.size for group in groups for item in group.items if item.safe and item.checked)
    if safe > 512 << 20:
        found.append(Finding("apps.cache", "apps", "low",
                             tr(f"Кэш и временные файлы: {app_cleanup.size_text(safe)}",
                                f"Cache and temporary files: {app_cleanup.size_text(safe)}"),
                             tr("Программы пересоздают эти данные сами.", "Apps rebuild this data themselves."),
                             tr("Место на диске; в кэше остаются копии просмотренного.",
                                "Disk space; the cache keeps copies of what you viewed."),
                             tr("Безопасная очистка — во вкладке «Приложения».", "Use Safe cleanup in the Apps tab.")))
    return found


def check_blocked():
    import firewall
    items = firewall.blocked()
    if not items:
        return []
    return [Finding("network.blocked", "network", "ok",
                    tr(f"Без доступа в сеть: {len(items)} программ", f"Cut off from the network: {len(items)} apps"),
                    tr("Брандмауэр Windows не выпускает эти программы в интернет (то же правило, что у строгого "
                       "режима: разрешён только этот компьютер, поэтому работа через Яйцегейт не ломается).",
                       "Windows Firewall keeps these apps off the internet (the same rule strict mode uses: only this "
                       "computer is allowed, so going through Yaytsegate still works)."),
                    entries=[Entry(Path(exe).stem, exe, False, lambda on, exe=exe: block(exe, not on)) for exe in items])]


def block(exe, on):
    """Take the network from a program (or give it back) through the firewall group strict mode already uses."""
    import firewall
    change = record(tr(f"Сеть {'закрыта' if on else 'открыта'} для {Path(exe).stem}",
                       f"Network {'blocked' if on else 'allowed'} for {Path(exe).stem}"),
                    "firewall", {"exe": str(exe), "on": bool(on)})
    firewall.set_blocked(exe, on)
    firewall.sync()
    return change


def remember_leaks(items):
    """Keep the outcome of the Overview leak check: states and titles only, never addresses or details."""
    import diagnostics
    automatic.write_json(LEAKS, {"at": time.time(), "items": [
        {"state": item[0], "title": diagnostics.mask(item[1])} for item in items if len(item) >= 2]})


def check_leaks():
    """The last leak check (run from the Overview page) — not repeated here, it needs the VPN."""
    try:
        data = automatic.read_json(LEAKS)
    except (OSError, ValueError):
        data = None
    if not isinstance(data, dict):
        return [Finding("unavailable.leaks", "network", "low", tr("Утечки ещё не проверялись", "Leaks not checked yet"),
                        tr("Что видят сайты (страна, часовой пояс, WebRTC, DNS), проверяется с включённым VPN.",
                           "What sites see (country, time zone, WebRTC, DNS) is checked with the VPN on."),
                        advice=tr("Открой «Защита» → «Что видят сайты» → «Проверить утечки».",
                                  "Open Protection → What sites see → Check for leaks."))]
    if stale({"at": data.get("at", 0)}):
        return [Finding("unavailable.leaks", "network", "low", tr("Проверка утечек устарела", "The leak check is out of date"),
                        tr("Последняя проверка: ", "Last check: ") +
                        time.strftime("%d.%m.%Y", time.localtime(data.get("at", 0))),
                        tr("С тех пор могли смениться сервер, браузер или настройки.",
                           "The server, browser or settings may have changed since."),
                        tr("Проверь заново в «Защита» → «Что видят сайты».",
                           "Check again in Protection → What sites see."))]
    bad = [item for item in data.get("items", []) if item.get("state") == "bad"]
    warn = [item for item in data.get("items", []) if item.get("state") == "warn"]
    when = time.strftime("%d.%m.%Y %H:%M", time.localtime(data.get("at", 0)))
    if not bad and not warn:
        return [Finding("network.leaks", "network", "ok", tr("Утечек не найдено", "No leaks found"),
                        tr("Последняя проверка утечек: ", "Last leak check: ") + when)]
    return [Finding("network.leaks", "network", "high" if bad else "medium",
                    tr("Проверка утечек нашла проблемы", "The leak check found problems"),
                    "; ".join(item.get("title", "") for item in bad + warn) + tr(" · проверено ", " · checked ") + when,
                    tr("Сайты могут видеть твой настоящий адрес, страну или часовой пояс.",
                       "Sites may see your real address, country or time zone."),
                    tr("Открой «Обзор» → «Проверить утечки» — там способы исправить.",
                       "Open Overview → Check for leaks for the fixes."))]


# ------------------------------------------------------------------ the whole audit


def settings():
    try:
        data = automatic.read_json(SETTINGS)
    except (OSError, ValueError):
        data = {}
    data = data if isinstance(data, dict) else {}
    return {"interval_hours": int(data.get("interval_hours", 0)), "notify": list(data.get("notify", ["high"])),
            "auto_restore": list(data.get("auto_restore", [])), "deep": bool(data.get("deep", False))}


def save_settings(**changes):
    data = settings()
    data.update(changes)
    automatic.write_json(SETTINGS, data)
    return data


def run(progress=None, groups=None, matcher=None, cancel=None, system=True, lock=True):
    """All checks, the worst first. A check Windows refuses becomes an "unavailable" finding and any other
    failure an "error" finding, never a crash and never a silent "no problem". Raises Busy when another
    audit is running."""
    progress = progress or (lambda *_: None)
    cancel = cancel or threading.Event()
    steps = [("network", lambda: check_configuration(system=system)), ("network", check_blocked),
             ("network", check_leaks), ("telemetry", check_telemetry), ("telemetry", check_region),
             ("permissions", check_permissions),
             ("background", lambda: check_background(matcher)), ("secrets", check_secrets), ("self", check_self),
             ("backups", check_backups)]
    if groups is not None:
        steps.append(("apps", lambda: check_apps(groups)))
    if system:   # Windows security, signatures and Downloads (spec 67-76): read-only, part of one "Check"
        import app_signatures
        import file_risks
        import security_audit
        steps += security_audit.steps() + [("autostart", app_signatures.check_autostart),
                                            ("files", file_risks.check_folder)]
    if lock:
        acquire()
    try:
        found, outcomes, started = [], {}, time.time()
        for index, (area, check) in enumerate(steps):
            if cancel.is_set():
                break
            progress(index, len(steps), tr(*AREAS[area]))
            try:
                items = check()
                found.extend(items)
                outcomes.setdefault(area, []).append("unavailable" if any(failed(item) for item in items) else "ok")
            except (PermissionError, FileNotFoundError, OSError) as error:  # Windows refused or has no data
                outcomes.setdefault(area, []).append("unavailable")
                found.append(Finding("unavailable." + area, area, "low", tr("Часть проверки недоступна",
                                                                            "Part of the check is unavailable"),
                                     f"{type(error).__name__}: {error}",
                                     tr("Это направление проверено не полностью — отсутствие замечаний здесь не "
                                        "означает, что проблем нет.",
                                        "This area is not fully checked — no findings here does not mean no "
                                        "problems.")))
            except Exception as error:  # one broken check must not hide the others
                outcomes.setdefault(area, []).append("error")
                found.append(Finding("error." + area, area, "medium", tr("Проверка завершилась ошибкой",
                                                                         "The check failed"),
                                     f"{type(error).__name__}: {error}",
                                     tr("Результат этого направления неизвестен.", "The result of this area is "
                                                                                   "unknown.")))
        progress(len(steps), len(steps), "")
        found.sort(key=lambda item: (LEVELS.index(item.level), list(AREAS).index(item.area), item.title))
        states = {area: area_state(found, area, outcomes=outcomes.get(area, [])) for area in AREAS}
        summary = {"at": time.time(), "duration": round(time.time() - started, 1), "states": states,
                   "cancelled": cancel.is_set(),
                   "counts": {level: sum(item.level == level and not failed(item) for item in found)
                              for level in LEVELS}}
        if not cancel.is_set():   # a stopped audit never replaces the last complete one
            automatic.write_json(LAST, summary)
        return found, summary
    finally:
        if lock:
            release()


def acquire(now=None):
    """Take the audit lock, so the window and the background component never audit at the same time.
    A lock left by a process that is gone, or older than half an hour, is taken over."""
    import psutil
    now = now or time.time()
    for _attempt in range(2):
        try:
            handle = os.open(LOCK, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            try:
                data = json.loads(LOCK.read_text(encoding="utf-8"))
                alive = psutil.pid_exists(int(data.get("pid", 0))) and now - float(data.get("at", 0)) < 1800
            except (OSError, ValueError, TypeError):
                alive = False
            if alive:
                raise Busy(tr("Проверка уже идёт (в окне или в фоне).", "A check is already running (in the window "
                                                                       "or in the background)."))
            LOCK.unlink(missing_ok=True)
            continue
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump({"pid": os.getpid(), "at": now}, stream)
        return True
    raise Busy(tr("Проверка уже идёт.", "A check is already running."))


def release():
    try:
        if json.loads(LOCK.read_text(encoding="utf-8")).get("pid") == os.getpid():
            LOCK.unlink(missing_ok=True)
    except (OSError, ValueError):
        pass


def stale(summary, now=None):
    """True when the last audit is too old to describe the computer now."""
    return bool(summary) and (now or time.time()) - summary.get("at", 0) > STALE_AFTER


def watch_status():
    """What the background component did: {"seen": last call, "ran": last audit, "result", "error"}."""
    try:
        data = automatic.read_json(WATCH)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def note_watch(**changes):
    data = watch_status()
    data.update(changes)
    automatic.write_json(WATCH, data)


def background_active(now=None):
    """The background component confirmed it is running (it calls in at least every half hour)."""
    return (now or time.time()) - watch_status().get("seen", 0) < 2 * 3600


def last_summary():
    try:
        data = automatic.read_json(LAST)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def watch_tick(notify=None):
    """One background round (window timer or the core's scheduled task): light checks only, safe
    automatic restore of the settings the user chose, and a notice for what matters. Never deletes."""
    options = settings()
    for ident in options["auto_restore"]:
        try:
            if apply_row(ident):
                notify and notify(tr("Настройка приватности возвращена", "Privacy setting restored"),
                                  next(title for row_id, title, *_ in telemetry_rows() if row_id == ident))
        except (OSError, StopIteration):
            continue
    found, summary = run(system=True)
    wanted = set(options["notify"])
    important = [item for item in found if item.level in wanted and not failed(item)]
    if important and notify:
        notify(tr("Приватность: требуется внимание", "Privacy: needs attention"),
               "; ".join(item.title for item in important[:3]))
    return found, summary


def export(path, findings, summary):
    """A plain-text report; user names in paths are masked, secrets never included."""
    import diagnostics
    lines = [f"{product.NAME} — " + tr("отчёт о конфиденциальности", "privacy report"),
             time.strftime("%Y-%m-%d %H:%M", time.localtime(summary.get("at", time.time()))), ""]
    for area, state in summary.get("states", {}).items():
        lines.append(f"{tr(*AREAS[area])}: {tr(*STATES[state])}")
    for item in findings:
        lines += ["", f"[{item.level}] {item.title}", item.details]
        if item.impact:
            lines.append(tr("Последствия: ", "Impact: ") + item.impact)
        if item.advice:
            lines.append(tr("Что сделать: ", "What to do: ") + item.advice)
        lines += [f"  - {entry.name}: {entry.detail}" for entry in item.entries[:50]]
    Path(path).write_text(diagnostics.mask("\n".join(lines)), encoding="utf-8")
