"""Windows security and extra privacy audit (spec items 67, 72–76). Read-only.

Areas:
- security   (67) built-in antivirus, firewall, UAC, updates, BitLocker, Secure Boot, TPM, screen lock,
                  everyday administrator account;
- folders    (72) Controlled Folder Access, shared folders, who else may read the profile folder;
- cloud      (73) OneDrive and other synced folders, personal folders moved into them, cloud clipboard, temp files;
- screen     (74) Windows Recall, clipboard history; `exclude_from_capture` for Yaytsegate's own sensitive windows;
- accounts   (75) Microsoft or local account, sign-in method, password-less sign-in, plus a compact advice list;
- retention  (76) what Yaytsegate keeps on disk, and Windows history settings that can be read.

Nothing is switched on or off from here: each finding says where Windows changes it (open_uri). The built-in
protection is never turned off for privacy. Results use privacy_audit.STATES, never a score.
"""
from datetime import datetime
import json
import os
from pathlib import Path
import re
import threading
import time

import audit_common
from audit_common import Finding
from i18n import tr
import privacy_audit
from privacy_audit import Entry, HKCU, HKLM
import product

AREAS = {
    "security": ("Базовая безопасность Windows", "Windows basic security"),
    "folders": ("Защита личных папок", "Personal folder protection"),
    "cloud": ("Облачная синхронизация", "Cloud sync"),
    "screen": ("История экрана и буфера", "Screen and clipboard history"),
    "accounts": ("Безопасность учётной записи", "Account security"),
    "retention": ("Хранение данных", "Data retention"),
}
DAY = 86400
UPDATES_STALE = 45 * DAY
SIGNATURES_STALE = 7 * DAY
LOCK_SLOW = 15 * 60          # seconds before the screen locks that we still call reasonable

PROBE = r"""
$d=@{}
function iso($t) { if ($t -and $t.Year -gt 1601) { $t.ToUniversalTime().ToString('o') } }
$mp=Get-MpComputerStatus
if ($mp) { $d.defender=@{service=$mp.AMServiceEnabled; realtime=$mp.RealTimeProtectionEnabled;
  antivirus=$mp.AntivirusEnabled; tamper=$mp.IsTamperProtected; mode=[string]$mp.AMRunningMode;
  signatures=(iso $mp.AntivirusSignatureLastUpdated)} }
$pref=Get-MpPreference
if ($pref -and $pref.EnableControlledFolderAccess -ne $null) { $d.cfa=[int]$pref.EnableControlledFolderAccess }
$d.av=@(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct |
  ForEach-Object { @{name=$_.displayName; state=[int]$_.productState} })
try { $d.bitlocker=(New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive + '\').Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch {}
try { $r=(New-Object -ComObject Microsoft.Update.AutoUpdate).Results; $d.update=(iso $r.LastInstallationSuccessDate) } catch {}
$h=Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($h) { $d.hotfix=(iso $h.InstalledOn) }
$d.tpm=@(Get-PnpDevice -Class SecurityDevices -PresentOnly | ForEach-Object { $_.FriendlyName })
try { $u=Get-LocalUser -Name $env:USERNAME -ErrorAction Stop; $d.account=[string]$u.PrincipalSource;
  $d.password_set=(iso $u.PasswordLastSet) } catch {}
$d.admin_member=[bool]((whoami /groups) -match 'S-1-5-32-544')
$d.shares=@(Get-CimInstance Win32_Share | Where-Object { $_.Type -eq 0 } | ForEach-Object { @{name=$_.Name; path=$_.Path} })
try { $d.profile_acl=@((Get-Acl $env:USERPROFILE).Access | ForEach-Object { @{
  sid=$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value;
  rights=[string]$_.FileSystemRights; type=[string]$_.AccessControlType} }) } catch {}
$d.recall_app=[bool](Get-AppxPackage -Name 'MicrosoftWindows.Client.AIX')
$d | ConvertTo-Json -Depth 4 -Compress
"""

_FACTS = {"data": None}
_LOCK = threading.Lock()


def probe():
    """One PowerShell pass for everything that is not in the registry. {} when PowerShell gave nothing."""
    return audit_common.powershell_json(PROBE, timeout=120) or {}


def facts():
    with _LOCK:
        if _FACTS["data"] is None:
            _FACTS["data"] = probe()
        return _FACTS["data"]


def reset():
    with _LOCK:
        _FACTS["data"] = None


def reg(hive, path, name, default=None):
    value = privacy_audit.REG.read(hive, path, name)
    return default if value is None else value[1]


def parse_time(text):
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return None


def days(seconds):
    return int(seconds // DAY)


def date(stamp):
    return time.strftime("%d.%m.%Y", time.localtime(stamp))


def need_facts(data, area):
    if not data:
        raise OSError(tr("PowerShell не вернул данные о системе.", "PowerShell returned no system data."))


# ------------------------------------------------------------------ 67. basic security


UAC = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
FIREWALL = privacy_audit.FIREWALL
SECURE_BOOT = r"SYSTEM\CurrentControlSet\Control\SecureBoot\State"
# System.Volume.BitLockerProtection
BITLOCKER = {1: "on", 2: "off", 3: "encrypting", 4: "decrypting", 5: "suspended", 6: "on", 7: "off", 8: "waiting"}


def other_antivirus(data):
    """Names of active non-Microsoft antivirus products registered in Security Center."""
    active = []
    for item in audit_common.as_list(data.get("av")):
        name = str(item.get("name") or "")
        state = int(item.get("state") or 0)
        if name and "defender" not in name.casefold() and (state >> 8) & 0xFF in (0x10, 0x11):
            active.append(name)
    return active


def check_antivirus(data, now=None):
    need_facts(data, "security")
    now = now or time.time()
    found = []
    others = other_antivirus(data)
    defender = data.get("defender") or {}
    if others:
        found.append(Finding("security.av.other", "security", "ok", tr("Антивирус работает", "Antivirus is running"),
                             tr("Защиту обеспечивает: ", "Protection by: ") + ", ".join(others) + "."))
        return found
    if not defender:
        found.append(audit_common.unavailable("security", "defender", tr(
            "Не удалось узнать состояние встроенного антивируса.", "Could not read the built-in antivirus state.")))
        return found
    if not defender.get("realtime") or not defender.get("antivirus"):
        found.append(Finding("security.defender.off", "security", "high",
                             tr("Постоянная защита антивируса выключена", "Real-time antivirus protection is off"),
                             tr("Защитник Windows не проверяет файлы при открытии, а другого антивируса нет.",
                                "Microsoft Defender does not check files as they open, and there is no other "
                                "antivirus."),
                             tr("Вредоносная программа может запуститься незамеченной.",
                                "Malware can start unnoticed."),
                             tr("Включи «Защиту в реальном времени» в «Безопасности Windows».",
                                "Turn on Real-time protection in Windows Security."),
                             open_uri="windowsdefender://threat"))
    signatures = parse_time(defender.get("signatures"))
    if signatures and now - signatures > SIGNATURES_STALE:
        found.append(Finding("security.defender.signatures", "security", "medium",
                             tr("Базы антивируса давно не обновлялись", "Antivirus definitions are old"),
                             tr(f"Последнее обновление: {date(signatures)} ({days(now - signatures)} дн. назад).",
                                f"Last update: {date(signatures)} ({days(now - signatures)} days ago)."),
                             tr("Новые угрозы антивирус не узнает.", "The antivirus will not recognise new threats."),
                             tr("Запусти «Проверить наличие обновлений» в «Безопасности Windows».",
                                "Run Check for updates in Windows Security."), open_uri="windowsdefender://threat"))
    if defender.get("tamper") is False:
        found.append(Finding("security.defender.tamper", "security", "low",
                             tr("Защита от подделки выключена", "Tamper protection is off"),
                             tr("Программы могут менять настройки Защитника.",
                                "Programs can change Defender's settings."),
                             tr("Вредоносная программа может тихо выключить антивирус.",
                                "Malware can quietly turn the antivirus off."),
                             tr("Включи «Защиту от подделки» в параметрах защиты от вирусов.",
                                "Turn on Tamper protection in virus protection settings."),
                             open_uri="windowsdefender://threatsettings"))
    return found


def check_firewall():
    off = []
    for profile, label in (("DomainProfile", tr("доменная сеть", "domain")),
                           ("StandardProfile", tr("частная сеть", "private")),
                           ("PublicProfile", tr("общественная сеть", "public"))):
        value = reg(HKLM, FIREWALL + "\\" + profile, "EnableFirewall")
        if value == 0:
            off.append(label)
    if not off:
        return []
    return [Finding("security.firewall", "security", "high", tr("Брандмауэр выключен", "The firewall is off"),
                    tr("Без защиты: ", "Unprotected: ") + ", ".join(off) + ".",
                    tr("Любая программа и любое устройство в сети получают доступ без ограничений.",
                       "Any program and any device on the network get unrestricted access."),
                    tr("Включи брандмауэр в «Безопасности Windows».", "Turn it on in Windows Security."),
                    open_uri="windowsdefender://network")]


def check_uac():
    lua = reg(HKLM, UAC, "EnableLUA")
    prompt = reg(HKLM, UAC, "ConsentPromptBehaviorAdmin")
    secure = reg(HKLM, UAC, "PromptOnSecureDesktop")
    if lua is None and prompt is None:
        return [audit_common.unavailable("security", "uac", tr("Настройки контроля учётных записей не читаются.",
                                                               "UAC settings cannot be read."))]
    found = []
    advice = tr("Верни уровень по умолчанию в «Изменение параметров контроля учётных записей».",
                "Restore the default level in Change User Account Control settings.")
    if lua == 0 or prompt == 0:
        found.append(Finding("security.uac.off", "security", "high",
                             tr("Контроль учётных записей не спрашивает разрешения", "UAC does not ask"),
                             tr("Программы получают права администратора без запроса.",
                                "Programs get administrator rights without asking."),
                             tr("Вредоносная программа сможет менять систему незаметно.",
                                "Malware can change the system unnoticed."), advice,
                             open_uri="ms-settings:signinoptions"))
    elif secure == 0:
        found.append(Finding("security.uac.desktop", "security", "low",
                             tr("Запрос UAC показывается не на защищённом рабочем столе",
                                "UAC prompts are not on the secure desktop"),
                             tr("Окно запроса прав выводится поверх обычных окон.",
                                "The rights prompt is shown over ordinary windows."),
                             tr("Другая программа теоретически может нажать «Да» за тебя.",
                                "Another program could in theory press Yes for you."), advice))
    return found


def check_updates(data, now=None):
    need_facts(data, "security")
    now = now or time.time()
    stamps = [stamp for stamp in (parse_time(data.get("update")), parse_time(data.get("hotfix"))) if stamp]
    if not stamps:
        return [audit_common.unavailable("security", "updates", tr("Дата последнего обновления не читается.",
                                                                   "The last update date cannot be read."))]
    last = max(stamps)
    if now - last <= UPDATES_STALE:
        return []
    return [Finding("security.updates", "security", "medium",
                    tr("Обновления Windows давно не устанавливались", "Windows updates are overdue"),
                    tr(f"Последняя установка: {date(last)} ({days(now - last)} дн. назад).",
                       f"Last install: {date(last)} ({days(now - last)} days ago)."),
                    tr("Известные уязвимости остаются открытыми.", "Known vulnerabilities stay open."),
                    tr("Открой Центр обновления Windows и установи обновления.",
                       "Open Windows Update and install updates."), open_uri="ms-settings:windowsupdate")]


def check_platform(data):
    """BitLocker, Secure Boot and TPM. A missing piece on old hardware is said plainly, without alarm."""
    need_facts(data, "security")
    found = []
    state = BITLOCKER.get(data.get("bitlocker"))
    if state in ("off", "suspended"):
        found.append(Finding("security.bitlocker", "security", "medium",
                             tr("Системный диск не зашифрован", "The system disk is not encrypted")
                             if state == "off" else tr("Шифрование диска приостановлено", "Disk encryption is suspended"),
                             tr("Шифрование устройства (BitLocker) для системного диска не работает.",
                                "Device encryption (BitLocker) is not active for the system disk."),
                             tr("Если ноутбук или диск украдут, файлы можно прочитать, подключив диск к другому "
                                "компьютеру.", "If the laptop or disk is stolen, files can be read by connecting the "
                                               "disk to another computer."),
                             tr("Включи шифрование устройства или BitLocker и сохрани ключ восстановления.",
                                "Turn on device encryption or BitLocker and keep the recovery key."),
                             fix=bitlocker_wizard, fix_label=tr("Включить шифрование", "Turn on encryption")))
    secure_boot = reg(HKLM, SECURE_BOOT, "UEFISecureBootEnabled")
    if secure_boot == 0:
        found.append(Finding("security.secureboot", "security", "low",
                             tr("Безопасная загрузка выключена", "Secure Boot is off"),
                             tr("Компьютер загружается без проверки подписи загрузчика.",
                                "The computer starts without checking the boot loader's signature."),
                             tr("Вредоносный загрузчик может запускаться раньше Windows.",
                                "A malicious boot loader can start before Windows."),
                             tr("Её включают в настройках UEFI (BIOS). Если не уверен — оставь как есть.",
                                "It is turned on in UEFI (BIOS) settings. If unsure, leave it.")))
    tpm = [name for name in audit_common.as_list(data.get("tpm")) if re.search(r"tpm|trusted platform", str(name), re.I)]
    if not tpm:
        found.append(Finding("security.tpm", "security", "low",
                             tr("Модуль TPM не найден", "No TPM found"),
                             tr("Windows не видит модуль доверенной платформы — он отсутствует или выключен в UEFI.",
                                "Windows sees no Trusted Platform Module — it is absent or off in UEFI."),
                             tr("Без него слабее защищены BitLocker и Windows Hello.",
                                "Without it BitLocker and Windows Hello are weaker.")))
    return found


def powercfg_index(subgroup, setting):
    """(AC, DC) value of a power setting, None when hidden. The 0x numbers are the same in every language: the
    current AC and DC values are the last two."""
    text = audit_common.command(["powercfg", "/q", "SCHEME_CURRENT", subgroup, setting])
    numbers = re.findall(r":\s*0x([0-9a-f]+)\s*$", text, re.I | re.M)
    if len(numbers) < 2:
        return None
    return int(numbers[-2], 16), int(numbers[-1], 16)


SUB_NONE, CONSOLELOCK = "fea3413e-7e05-4911-9a71-700331f1c294", "0e796bdb-100d-47d6-a2d5-f7d2daa51f51"


def lock_delay():
    """Seconds of inactivity until the screen locks, or None when nothing locks it. Sources: secure screen saver,
    the machine inactivity limit, sleep with a password on wake."""
    delays = []
    desktop = r"Control Panel\Desktop"
    if str(reg(HKCU, desktop, "ScreenSaverIsSecure", "0")) == "1" and str(reg(HKCU, desktop, "ScreenSaveActive", "0")) == "1":
        try:
            delays.append(int(reg(HKCU, desktop, "ScreenSaveTimeOut", "0")))
        except ValueError:
            pass
    limit = reg(HKLM, UAC, "InactivityTimeoutSecs")
    if isinstance(limit, int) and limit > 0:
        delays.append(limit)
    lock_on_wake = powercfg_index(SUB_NONE, CONSOLELOCK)
    sleep = powercfg_index("SUB_SLEEP", "STANDBYIDLE")
    if sleep and sleep[0] > 0 and (lock_on_wake is None or lock_on_wake[0] != 0):
        delays.append(sleep[0])
    delays = [delay for delay in delays if delay > 0]
    return min(delays) if delays else None


def check_screen_lock():
    delay = lock_delay()
    goodbye = reg(HKCU, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "EnableGoodbye") == 1
    advice = tr("Задай блокировку: «Параметры» → «Учётные записи» → «Варианты входа» (вход после сна) и "
                "отключение экрана или сон через несколько минут.",
                "Set a lock: Settings → Accounts → Sign-in options (sign in after sleep) and screen off or sleep "
                "after a few minutes.")
    if delay is None and not goodbye:
        return [Finding("security.lock.none", "security", "medium",
                        tr("Компьютер не блокируется сам", "The computer does not lock by itself"),
                        tr("Не найдено ни заставки с паролем, ни сна с входом по паролю, ни лимита бездействия.",
                           "No password screen saver, no sleep with sign-in, no inactivity limit found."),
                        tr("Кто угодно может воспользоваться оставленным компьютером.",
                           "Anyone can use a computer left unattended."), advice, open_uri="ms-settings:signinoptions")]
    if delay and delay > LOCK_SLOW and not goodbye:
        return [Finding("security.lock.slow", "security", "low",
                        tr("Блокировка экрана наступает поздно", "The screen locks late"),
                        tr(f"Компьютер блокируется через {delay // 60} мин бездействия.",
                           f"The computer locks after {delay // 60} min of inactivity."),
                        tr("Оставленный компьютер долго остаётся открытым.", "A computer left alone stays open for long."),
                        advice + tr(" Нажимай Win+L, когда отходишь.", " Press Win+L when you step away."),
                        open_uri="ms-settings:powersleep")]
    return []


def check_admin(data):
    need_facts(data, "security")
    if not data.get("admin_member"):
        return []
    return [Finding("security.admin", "security", "low",
                    tr("Ты работаешь под учётной записью администратора", "You work under an administrator account"),
                    tr("Твоя обычная учётная запись входит в группу администраторов.",
                       "Your everyday account is in the Administrators group."),
                    tr("Одно неосторожное «Да» в запросе UAC даёт программе полный доступ к системе.",
                       "One careless Yes in a UAC prompt gives a program full access to the system."),
                    tr("Для повседневной работы можно завести обычную учётную запись, а администратора использовать "
                       "только для установки программ.",
                       "For everyday work you can create a standard account and use the administrator only to "
                       "install programs."), open_uri="ms-settings:otherusers")]


# ------------------------------------------------------------------ 72. personal folders


CFA = {0: "off", 1: "on", 2: "audit", 3: "on", 4: "audit"}
WIDE_SIDS = {"S-1-1-0": ("Все", "Everyone"), "S-1-5-32-545": ("Пользователи", "Users"),
             "S-1-5-11": ("Прошедшие проверку", "Authenticated Users"), "S-1-5-7": ("Анонимный вход", "Anonymous")}


def check_folder_access(data):
    need_facts(data, "folders")
    defender = data.get("defender") or {}
    state = CFA.get(data.get("cfa"))
    note = tr("Контролируемый доступ к папкам мешает неизвестным программам изменять и шифровать документы, но не "
              "запрещает их читать.",
              "Controlled folder access stops unknown programs from changing or encrypting documents, but does not "
              "stop them from reading.")
    if other_antivirus(data) or not defender.get("realtime"):
        return [Finding("folders.cfa.na", "folders", "ok",
                        tr("Контролируемый доступ к папкам недоступен", "Controlled folder access is unavailable"),
                        tr("Он работает только при включённом Защитнике Windows.",
                           "It works only while Microsoft Defender is active.") + " " + note)]
    if state is None:
        return [audit_common.unavailable("folders", "cfa", tr("Состояние контролируемого доступа не читается.",
                                                              "Controlled folder access state cannot be read."))]
    if state == "on":
        return [Finding("folders.cfa.on", "folders", "ok",
                        tr("Контролируемый доступ к папкам включён", "Controlled folder access is on"), note)]
    return [Finding("folders.cfa." + state, "folders", "low",
                    tr("Контролируемый доступ к папкам выключен", "Controlled folder access is off") if state == "off"
                    else tr("Контролируемый доступ к папкам только записывает события",
                            "Controlled folder access only logs events"),
                    note,
                    tr("Программа-вымогатель может зашифровать документы и фотографии.",
                       "Ransomware can encrypt documents and photos."),
                    tr("Его можно включить в «Защите от программ-шантажистов». Некоторые программы после этого "
                       "придётся разрешить вручную.",
                       "It can be turned on under Ransomware protection. Some programs will then need to be "
                       "allowed by hand."), open_uri="windowsdefender://ransomwareprotection")]


def check_shares(data):
    need_facts(data, "folders")
    found = []
    shares = [item for item in audit_common.as_list(data.get("shares")) if item.get("name")]
    if shares:
        found.append(Finding("folders.shares", "folders", "medium",
                             tr("Есть открытые в сеть папки", "Folders are shared on the network"),
                             tr(f"Общих папок: {len(shares)}.", f"Shared folders: {len(shares)}."),
                             tr("Другие устройства сети могут видеть или читать эти папки.",
                                "Other devices on the network may see or read these folders."),
                             tr("Если общий доступ не нужен — отключи его в свойствах папки (вкладка «Доступ»).",
                                "If sharing is not needed, turn it off in the folder's properties (Sharing tab)."),
                             entries=[Entry(str(item["name"]), str(item.get("path") or "")) for item in shares]))
    wide = []
    for rule in audit_common.as_list(data.get("profile_acl")):
        if rule.get("sid") in WIDE_SIDS and str(rule.get("type")) == "Allow" and \
                re.search(r"Read|FullControl|Modify", str(rule.get("rights"))):
            wide.append(tr(*WIDE_SIDS[rule["sid"]]))
    if wide:
        found.append(Finding("folders.profile_acl", "folders", "medium",
                             tr("Твою папку пользователя могут читать другие учётные записи",
                                "Other accounts can read your user folder"),
                             tr("Доступ на чтение есть у: ", "Read access is granted to: ") +
                             ", ".join(dict.fromkeys(wide)) + ".",
                             tr("Другие пользователи этого компьютера видят твои файлы.",
                                "Other users of this computer see your files."),
                             tr("Обычно так бывает после ручной смены прав. Массово права не меняй — сначала "
                                "выясни, какой программе это было нужно.",
                                "This usually follows a manual permission change. Do not change permissions in bulk "
                                "— first find out which program needed it.")))
    return found


# ------------------------------------------------------------------ 73. cloud sync


SHELL_FOLDERS = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
PERSONAL = {"Desktop": ("Рабочий стол", "Desktop"), "Personal": ("Документы", "Documents"),
            "My Pictures": ("Изображения", "Pictures"), "My Video": ("Видео", "Videos"),
            "My Music": ("Музыка", "Music"), "{374DE290-123F-4565-9164-39C4925E467B}": ("Загрузки", "Downloads")}
ONEDRIVE = r"Software\Microsoft\OneDrive\Accounts"
CLIPBOARD = r"Software\Microsoft\Clipboard"


def clipboard_off(name, title):
    """A one-button fix: one value of the current user's clipboard settings, undoable in History."""
    import winreg
    return lambda: privacy_audit.set_value(CLIPBOARD, name, winreg.REG_DWORD, 0, title)


def bitlocker_wizard():
    """The "Turn on BitLocker" wizard for drive C: itself, not the Settings home page (Windows Pro has no "Device
    encryption" page, so ms-settings:deviceencryption opens the start page there). The wizard asks where to keep
    the recovery key; nothing is encrypted without the person's answers."""
    system = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    wizard = system / "BitLockerWizardElev.exe"
    drive = (os.environ.get("SystemDrive") or "C:").rstrip("\\") + "\\"
    if wizard.is_file():
        os.startfile(str(wizard), arguments=f"{drive} T")   # it asks for administrator rights itself (UAC)
    else:
        os.startfile("ms-settings:deviceencryption")
    return None


def cloud_folders():
    """[(service, folder)] of sync clients found for this user."""
    found = []
    for account in privacy_audit.REG.subkeys(HKCU, ONEDRIVE):
        folder = reg(HKCU, ONEDRIVE + "\\" + account, "UserFolder")
        if folder:
            found.append(("OneDrive" + ("" if account == "Personal" else f" ({account})"), str(folder)))
    home = Path(os.environ.get("USERPROFILE", str(Path.home())))
    local = Path(os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local")))
    try:
        info = json.loads((local / "Dropbox" / "info.json").read_text(encoding="utf-8"))
        for kind, item in info.items():
            if isinstance(item, dict) and item.get("path"):
                found.append((f"Dropbox ({kind})", str(item["path"])))
    except (OSError, ValueError):
        pass
    for service, name in (("iCloud Drive", "iCloudDrive"), ("Яндекс Диск", "YandexDisk"), ("MEGA", "MEGA"),
                          ("pCloud", "pCloud Drive"), ("Google Drive", "Google Drive")):
        if (home / name).is_dir():
            found.append((service, str(home / name)))
    if privacy_audit.REG.subkeys(HKCU, r"Software\Google\DriveFS") and not any(s == "Google Drive" for s, _ in found):
        found.append(("Google Drive", tr("отдельный диск Google Drive", "a separate Google Drive disk")))
    return found


def inside(path, folder):
    path, folder = os.path.normcase(os.path.normpath(path)), os.path.normcase(os.path.normpath(folder))
    return path == folder or path.startswith(folder.rstrip("\\/") + os.sep)


def check_cloud():
    found = []
    clouds = cloud_folders()
    synced_personal = []
    for value, label in PERSONAL.items():
        path = audit_common.expand(reg(HKCU, SHELL_FOLDERS, value, ""))
        for service, folder in clouds:
            if path and os.path.isabs(folder) and inside(path, folder):
                synced_personal.append(Entry(tr(*label), f"{service}: {path}"))
    if synced_personal:
        found.append(Finding("cloud.personal", "cloud", "medium",
                             tr("Личные папки копируются в облако", "Personal folders are copied to the cloud"),
                             tr("Эти папки находятся внутри синхронизируемой папки: всё, что в них лежит, "
                                "отправляется на серверы облака.",
                                "These folders sit inside a synced folder: everything in them goes to the cloud "
                                "service's servers."),
                             tr("Копии документов и фото хранятся у поставщика облака и доступны с любого устройства "
                                "с твоей учётной записью.",
                                "Copies of documents and photos are kept by the cloud provider and reachable from "
                                "any device signed in to your account."),
                             tr("Если так задумано — всё в порядке. Иначе выбери папки в настройках резервного "
                                "копирования OneDrive. Ничего не удаляй, пока не убедишься, что копия есть.",
                                "If that is intended, fine. Otherwise pick folders in OneDrive backup settings. Do not "
                                "delete anything until you are sure a copy exists."),
                             open_uri="ms-settings:backup", entries=synced_personal))
    if clouds:
        found.append(Finding("cloud.clients", "cloud", "low",
                             tr("Найдены синхронизируемые папки", "Synced folders found"),
                             tr("Файлы из этих папок уходят на серверы сервиса.",
                                "Files in these folders go to the service's servers."),
                             tr("Не клади туда то, что не должно покидать компьютер.",
                                "Do not keep there what must not leave the computer."),
                             entries=[Entry(service, folder) for service, folder in clouds]))
    temp = os.environ.get("TEMP", "")
    for service, folder in clouds:
        if temp and os.path.isabs(folder) and inside(temp, folder):
            found.append(Finding("cloud.temp", "cloud", "high",
                                 tr("Временные файлы попадают в облако", "Temporary files go to the cloud"),
                                 tr(f"Папка временных файлов находится внутри {service}: {temp}",
                                    f"The temp folder is inside {service}: {temp}"),
                                 tr("Черновики, распакованные архивы и кеш программ отправляются на сервер.",
                                    "Drafts, unpacked archives and program caches are uploaded."),
                                 tr("Верни переменную TEMP на локальный диск.", "Move the TEMP variable back to a local "
                                                                                "disk.")))
            break
    if reg(HKCU, CLIPBOARD, "EnableCloudClipboard") == 1:
        found.append(Finding("cloud.clipboard", "cloud", "medium",
                             tr("Буфер обмена синхронизируется между устройствами", "The clipboard syncs across devices"),
                             tr("Скопированное отправляется в облако Microsoft.",
                                "What you copy is sent to Microsoft's cloud."),
                             tr("Скопированные пароли и коды попадают на другие устройства.",
                                "Copied passwords and codes reach other devices."),
                             tr("Выключи «Синхронизацию между устройствами» в параметрах буфера обмена.",
                                "Turn off Sync across devices in clipboard settings."), open_uri="ms-settings:clipboard",
                             fix=clipboard_off("EnableCloudClipboard", tr("Синхронизация буфера обмена выключена",
                                                                          "Clipboard sync turned off")),
                             fix_label=tr("Выключить синхронизацию", "Turn off sync")))
    return found


# ------------------------------------------------------------------ 74. screen history


WINDOWS_AI = r"Software\Policies\Microsoft\Windows\WindowsAI"


def recall_storage():
    local = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
    return local / "CoreAIPlatform.00" / "UKP"


def check_recall(data):
    need_facts(data, "screen")
    removed = reg(HKLM, WINDOWS_AI, "AllowRecallEnablement") == 0
    disabled = reg(HKCU, WINDOWS_AI, "DisableAIDataAnalysis") == 1 or reg(HKLM, WINDOWS_AI, "DisableAIDataAnalysis") == 1
    storage = recall_storage().is_dir()
    present = bool(data.get("recall_app")) or storage
    if not present or removed:
        return [Finding("screen.recall.none", "screen", "ok", tr("Recall на этом компьютере нет",
                                                                 "Recall is not on this computer"),
                        tr("Функция «Воспоминания» (Recall) не установлена или удалена политикой.",
                           "The Recall feature is not installed or is removed by policy."))]
    if disabled and not storage:
        return [Finding("screen.recall.off", "screen", "ok", tr("Recall выключен", "Recall is off"),
                        tr("Снимки экрана не сохраняются.", "Screen snapshots are not saved."))]
    return [Finding("screen.recall.on", "screen", "medium" if not disabled else "low",
                    tr("Recall сохраняет снимки экрана", "Recall saves screen snapshots") if not disabled else
                    tr("Recall выключен, но старые снимки остались", "Recall is off but old snapshots remain"),
                    tr("Windows регулярно делает снимки экрана и распознаёт на них текст, чтобы по ним можно было "
                       "искать. Данные хранятся на этом компьютере в зашифрованном виде.",
                       "Windows regularly takes screen snapshots and reads their text so you can search them. The data "
                       "is kept on this computer, encrypted."),
                    tr("В истории могут оказаться переписка, документы и данные с сайтов. Доступ к ним защищён "
                       "Windows Hello, но они хранятся, пока ты их не удалишь.",
                       "The history can hold chats, documents and site data. Access is guarded by Windows Hello, but "
                       "it stays until you delete it."),
                    tr("В настройках Recall можно исключить приложения и сайты, ограничить срок хранения, удалить "
                       "снимки или выключить сохранение.",
                       "Recall settings let you exclude apps and sites, limit how long snapshots are kept, delete "
                       "them or stop saving."), open_uri="ms-settings:privacy")]


def check_clipboard_history():
    if reg(HKCU, CLIPBOARD, "EnableClipboardHistory") != 1:
        return []
    return [Finding("screen.clipboard", "screen", "low", tr("Включён журнал буфера обмена", "Clipboard history is on"),
                    tr("Windows хранит последние скопированные фрагменты (Win+V).",
                       "Windows keeps recently copied items (Win+V)."),
                    tr("Скопированные пароли остаются в журнале, пока компьютер не перезагрузят.",
                       "Copied passwords stay in the history until the computer restarts."),
                    tr("Очисти журнал или выключи его в параметрах буфера обмена; менеджеры паролей обычно сами "
                       "исключают свои записи.",
                       "Clear or turn off the history in clipboard settings; password managers usually exclude their "
                       "own entries."), open_uri="ms-settings:clipboard",
                    fix=clipboard_off("EnableClipboardHistory", tr("Журнал буфера обмена выключен",
                                                                   "Clipboard history turned off")),
                    fix_label=tr("Выключить журнал", "Turn off history"))]


WDA_NONE, WDA_MONITOR, WDA_EXCLUDEFROMCAPTURE = 0, 1, 0x11


def exclude_from_capture(hwnd, on=True):
    """Ask Windows to leave a window of Yaytsegate out of screenshots, recordings and Recall
    (SetWindowDisplayAffinity). Returns True when Windows accepted. It is not absolute protection: a phone camera,
    drivers and some tools still capture the screen."""
    try:
        import ctypes
        user32 = ctypes.windll.user32
    except (OSError, AttributeError, ImportError):
        return False
    if not on:
        return bool(user32.SetWindowDisplayAffinity(int(hwnd), WDA_NONE))
    if user32.SetWindowDisplayAffinity(int(hwnd), WDA_EXCLUDEFROMCAPTURE):
        return True
    return bool(user32.SetWindowDisplayAffinity(int(hwnd), WDA_MONITOR))  # before Windows 10 2004: black box


# ------------------------------------------------------------------ 75. accounts


LOGON_UI = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI"
PROVIDERS = {"{d6886603-9d2f-4eb2-b667-1971041fa96b}": ("ПИН-код Windows Hello", "Windows Hello PIN", True),
             "{bec09223-b018-416d-a0ac-523971b639f5}": ("Распознавание лица или отпечатка (Windows Hello)",
                                                        "Face or fingerprint (Windows Hello)", True),
             "{f8a1793b-7873-4046-b2a7-1f318747f427}": ("Ключ безопасности (FIDO)", "Security key (FIDO)", True),
             "{8af662bf-65a0-4d0a-a540-a338a999d36f}": ("Ключ безопасности (FIDO)", "Security key (FIDO)", True),
             "{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}": ("Пароль", "Password", False),
             "{cb82ea12-9f71-446d-89e1-8d0924e1256e}": ("Графический пароль", "Picture password", False)}
PASSWORDLESS = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\PasswordLess\Device"


def sign_in_method():
    """(title, strong) of the last sign-in method, or None."""
    value = str(reg(HKLM, LOGON_UI, "LastLoggedOnProvider", "") or "").casefold()
    item = PROVIDERS.get(value)
    return (tr(item[0], item[1]), item[2]) if item else None


def check_account(data):
    need_facts(data, "accounts")
    found = []
    kind = str(data.get("account") or "")
    if kind == "MicrosoftAccount":
        found.append(Finding("accounts.type.microsoft", "accounts", "ok",
                             tr("Вход через учётную запись Microsoft", "Signed in with a Microsoft account"),
                             tr("Пароль от Windows — это пароль учётной записи Microsoft. Защити её двухэтапной "
                                "проверкой: тогда украденного пароля недостаточно.",
                                "Your Windows password is your Microsoft account password. Protect it with two-step "
                                "verification so a stolen password is not enough."),
                             open_uri="https://account.microsoft.com/security"))
    elif kind == "Local":
        found.append(Finding("accounts.type.local", "accounts", "ok",
                             tr("Локальная учётная запись", "Local account"),
                             tr("Вход не связан с облаком. Восстановить забытый пароль можно только через "
                                "контрольные вопросы или диск сброса — подготовь их заранее.",
                                "Sign-in is not tied to the cloud. A forgotten password can only be recovered with "
                                "security questions or a reset disk — prepare them in advance.")))
        if not data.get("password_set"):
            found.append(Finding("accounts.no_password", "accounts", "high",
                                 tr("Похоже, у учётной записи нет пароля", "The account seems to have no password"),
                                 tr("Windows не сообщает дату установки пароля для этой учётной записи.",
                                    "Windows reports no password set date for this account."),
                                 tr("Любой, у кого есть доступ к компьютеру, входит без препятствий.",
                                    "Anyone with access to the computer signs in freely."),
                                 tr("Задай пароль или ПИН-код в «Вариантах входа».",
                                    "Set a password or PIN in Sign-in options."), open_uri="ms-settings:signinoptions"))
    elif kind:
        found.append(Finding("accounts.type.work", "accounts", "ok",
                             tr("Рабочая или учебная учётная запись", "Work or school account"),
                             tr("Учётной записью управляет организация: часть настроек задаёт она.",
                                "An organisation manages the account and sets some settings.")))
    method = sign_in_method()
    passwordless = reg(HKLM, PASSWORDLESS, "DevicePasswordLessBuildVersion") == 2
    if method and not method[1]:
        found.append(Finding("accounts.signin.password", "accounts", "low",
                             tr("Вход по паролю", "Signing in with a password"),
                             tr(f"Последний вход: {method[0]}.", f"Last sign-in: {method[0]}."),
                             tr("Пароль можно подсмотреть или перехватить; если он совпадает с паролем от почты или "
                                "сайтов, утечка одного раскрывает остальное.",
                                "A password can be overseen or captured; if it matches your mail or site passwords, "
                                "one leak exposes the rest."),
                             tr("Windows Hello (ПИН-код, лицо, отпечаток) работает только на этом устройстве и "
                                "не уходит в сеть.", "Windows Hello (PIN, face, fingerprint) works only on this device "
                                                     "and never leaves it."), open_uri="ms-settings:signinoptions"))
    elif method:
        found.append(Finding("accounts.signin.hello", "accounts", "ok",
                             tr("Вход без пароля", "Password-less sign-in"),
                             tr(f"Последний вход: {method[0]}.", f"Last sign-in: {method[0]}.") +
                             (tr(" Вход только через Windows Hello включён.", " Windows Hello-only sign-in is on.")
                              if passwordless else "")))
    return found


TIPS = [
    (("Уникальные пароли", "Unique passwords"),
     ("Свой пароль для каждого сайта. Утечка одного сайта тогда не открывает остальные.",
      "A separate password for each site. A leak at one site then does not open the others.")),
    (("Менеджер паролей", "Password manager"),
     ("Хранит и придумывает пароли. Выбирай известный менеджер с открытой проверкой безопасности; встроенный в браузер "
      "лучше, чем один пароль на всё.",
      "Keeps and generates passwords. Pick a well-known manager with public security audits; the browser's built-in "
      "one beats a single password for everything.")),
    (("Двухэтапная проверка", "Two-step verification"),
     ("Включи её для почты, банка, облака и мессенджеров. Приложение-генератор кодов надёжнее SMS.",
      "Turn it on for mail, bank, cloud and messengers. An authenticator app is safer than SMS.")),
    (("Ключи доступа (passkeys)", "Passkeys"),
     ("Вход без пароля, который нельзя выманить на поддельном сайте. Включай, где предлагают.",
      "Password-less sign-in that a fake site cannot trick out of you. Turn it on where offered.")),
    (("Аппаратные ключи", "Hardware keys"),
     ("USB- или NFC-ключ (FIDO2) — самая сильная защита важных учётных записей. Держи запасной ключ.",
      "A USB or NFC key (FIDO2) is the strongest protection for key accounts. Keep a spare.")),
    (("Активные сеансы", "Active sessions"),
     ("Раз в несколько месяцев смотри список устройств в настройках почты и мессенджеров и завершай чужие.",
      "Every few months check the device list in mail and messenger settings and end unknown ones.")),
    (("Восстановление", "Recovery"),
     ("Проверь резервную почту и телефон, сохрани коды восстановления офлайн.",
      "Check the backup email and phone, keep recovery codes offline.")),
    (("Если пароль или токен утёк", "If a password or token leaked"),
     ("Смени пароль там и везде, где он повторялся, заверши все сеансы, отзови токены и пароли приложений, проверь "
      "правила пересылки в почте.",
      "Change it there and wherever it was reused, end all sessions, revoke tokens and app passwords, check mail "
      "forwarding rules.")),
    (("Фишинг", "Phishing"),
     ("Не вводи пароль по ссылке из письма или сообщения — открой сайт сам. Проверить ссылку можно в Яйцегейте.",
      "Do not enter a password via a link from a message — open the site yourself. Yaytsegate can check a link.")),
]
TIPS_NOTE = (("Локальные настройки не меняют историю учётной записи: уже утёкшие пароли и сеансы нужно менять на "
              "самих сайтах. Яйцегейт не хранит и не собирает пароли.",
              "Local settings do not change an account's history: leaked passwords and sessions must be changed on "
              "the sites themselves. Yaytsegate does not keep or collect passwords."))


def account_tips():
    """[(title, text)] for the compact account-security helper (item 75)."""
    return [(tr(*title), tr(*text)) for title, text in TIPS]


# ------------------------------------------------------------------ 76. data retention


OWN = {
    "logs": ("Журнал работы (адреса, почта и ключи в нём замаскированы)", "Work log (addresses, mail and keys masked)"),
    "snapshots": ("Снимки состояния программ для «Паспорта приложения»", "App state snapshots for app passports"),
    "app-backups": ("Резервные копии перед очисткой данных программ (для отмены)",
                    "Backups made before cleaning app data (for undo)"),
    "lists": ("Списки блокировки и правил", "Block and rule lists"),
    "profiles": ("Отдельные профили браузера для сайтов (cookies, кеш, история этих сайтов)",
                 "Separate browser profiles for sites (their cookies, cache, history)"),
    "updates": ("Скачанные обновления программы и ядра", "Downloaded program and core updates"),
    "site-icons": ("Значки сайтов", "Site icons"),
    "privacy-changes.json": ("Журнал изменений настроек Windows (для отмены)", "Log of Windows setting changes (for undo)"),
    "privacy-baseline.json": ("Эталон сетевой конфигурации", "Network configuration reference"),
    "privacy-last-audit.json": ("Итог последнего аудита (без подробностей)", "Last audit summary (no details)"),
    "last-leak-check.json": ("Результат последней проверки утечек", "Last leak check result"),
    "exit-info.json": ("Страна и пояс выхода VPN", "VPN exit country and zone"),
    "known-destinations.json": ("Известные адреса программ", "Known app destinations"),
}
REMOVABLE = ("logs", "snapshots")          # safe to age out; backups and change logs are kept for undo


def walk(folder, limit=5000):
    count = 0
    for root, _dirs, names in os.walk(folder):
        for name in names:
            count += 1
            if count > limit:
                return
            yield Path(root) / name


def size_text(size):
    if size >= 2 ** 20:
        return f"{size / 2 ** 20:.1f} " + tr("МБ", "MB")
    return f"{max(size // 1024, 1)} " + tr("КБ", "KB")


def own_data(folder=None):
    """[(name, what it is, files, bytes, newest mtime)] for Yaytsegate's own data folder, biggest first."""
    folder = Path(folder or product.data_dir())
    groups = {}
    for path in walk(folder):
        try:
            stat = path.stat()
        except OSError:
            continue
        top = path.relative_to(folder).parts[0]
        if top in OWN or path.parent != folder:
            key = top
        else:
            key = path.name[:-4] if path.name.endswith(".bak") and path.name[:-4] in OWN else "settings"
        files, size, newest = groups.get(key, (0, 0, 0))
        groups[key] = (files + 1, size + stat.st_size, max(newest, stat.st_mtime))
    rows = []
    for key, (files, size, newest) in groups.items():
        what = OWN.get(key, ("Настройки Яйцегейта", "Yaytsegate settings") if key == "settings" else
                       ("Другие данные Яйцегейта", "Other Yaytsegate data"))
        rows.append((key, tr(*what), files, size, newest))
    return sorted(rows, key=lambda row: -row[3])


def retention_plan(max_age_days, folder=None, now=None):
    """Read-only: files in the removable groups (logs, snapshots) older than max_age_days. Nothing is deleted
    here; the caller shows the list and asks before removing."""
    folder = Path(folder or product.data_dir())
    now = now or time.time()
    old = []
    for group in REMOVABLE:
        for path in walk(folder / group):
            try:
                if now - path.stat().st_mtime > max_age_days * DAY:
                    old.append(path)
            except OSError:
                continue
    return sorted(old)


ACTIVITY = r"SOFTWARE\Policies\Microsoft\Windows\System"
PRIVACY = r"Software\Microsoft\Windows\CurrentVersion\Privacy"


def check_retention(folder=None):
    found = []
    rows = own_data(folder)
    total = sum(row[3] for row in rows)
    found.append(Finding("retention.own", "retention", "ok",
                         tr("Что хранит Яйцегейт", "What Yaytsegate keeps"),
                         tr(f"Всего {size_text(total)} на этом компьютере. Содержимое трафика и пароли не "
                            "сохраняются; история сайтов есть только в их отдельных профилях браузера.",
                            f"{size_text(total)} in total on this computer. Traffic contents and passwords are "
                            "not kept; site history exists only in their separate browser profiles."),
                         entries=[Entry(name, f"{what} · {files} " + tr("файл.", "files") +
                                        " · " + size_text(size)) for name, what, files, size, _ in
                                  rows]))
    activity = reg(HKCU, PRIVACY, "TailoredExperiencesWithDiagnosticDataEnabled")
    publish = reg(HKLM, ACTIVITY, "PublishUserActivities")
    if publish != 0 and reg(HKCU, r"Software\Microsoft\Windows\CurrentVersion\ActivityDataModel", "ActivityAccessDisabled") != 1:
        found.append(Finding("retention.activity", "retention", "low",
                             tr("Windows ведёт журнал действий", "Windows keeps an activity history"),
                             tr("Журнал действий хранит, какие файлы, сайты и программы ты открывал.",
                                "Activity history records which files, sites and apps you opened."),
                             tr("Кто получит доступ к учётной записи, увидит, чем ты занимался.",
                                "Whoever gets into the account sees what you did."),
                             tr("Выключи «Хранить мой журнал действий на этом устройстве» и очисти журнал.",
                                "Turn off Store my activity history on this device and clear it."),
                             open_uri="ms-settings:privacy-activityhistory"))
    if activity == 1:
        found.append(Finding("retention.tailored", "retention", "low",
                             tr("Диагностические данные используются для персональных советов",
                                "Diagnostic data is used for tailored experiences"),
                             tr("Microsoft подбирает советы и рекламу по диагностическим данным этого компьютера.",
                                "Microsoft tailors tips and ads from this computer's diagnostic data."),
                             tr("Сведения об использовании хранятся у Microsoft.", "Usage details are kept by Microsoft."),
                             tr("Выключи «Персонализированные возможности» и при желании удали диагностические данные.",
                                "Turn off Tailored experiences and delete diagnostic data if you like."),
                             open_uri="ms-settings:privacy-feedback"))
    keep = reg(HKCU, WINDOWS_AI, "MaximumStorageDurationForRecallSnapshots") or \
        reg(HKLM, WINDOWS_AI, "MaximumStorageDurationForRecallSnapshots")
    if keep:
        found.append(Finding("retention.recall", "retention", "ok", tr("Срок хранения снимков Recall", "Recall retention"),
                             tr(f"Снимки хранятся не дольше {keep} дн.", f"Snapshots are kept at most {keep} days.")))
    return found


# ------------------------------------------------------------------ run


def run(progress=None, cancel=None, data=None, folder=None):
    """All six areas. Returns (findings worst first, {area: privacy_audit state}). `data` replaces the
    PowerShell probe (tests); otherwise it runs once per call."""
    return audit_common.run_checks(steps(data, folder), AREAS, progress, cancel)


def steps(data=None, folder=None):
    """[(area, check)] of all six areas, for this audit or as part of the Windows check."""
    if data is None:
        reset()
        get = facts
    else:
        def get():
            return data
    steps = [("security", lambda: check_antivirus(get())), ("security", check_firewall), ("security", check_uac),
             ("security", lambda: check_updates(get())), ("security", lambda: check_platform(get())),
             ("security", check_screen_lock), ("security", lambda: check_admin(get())),
             ("folders", lambda: check_folder_access(get())), ("folders", lambda: check_shares(get())),
             ("cloud", check_cloud),
             ("screen", lambda: check_recall(get())), ("screen", check_clipboard_history),
             ("accounts", lambda: check_account(get())),
             ("retention", lambda: check_retention(folder))]
    return steps

