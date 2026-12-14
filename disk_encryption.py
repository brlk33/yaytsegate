"""Drive encryption audit (BitLocker / Windows device encryption). Read-only: it never turns anything on or off.

Sources, all standard Windows tools, tried in order:
1. WMI class Win32_EncryptableVolume (root\\cimv2\\security\\microsoftvolumeencryption) through PowerShell —
   full state and whether a recovery password exists; needs administrator rights;
2. the Explorer property System.Volume.BitLockerProtection through Shell.Application — works for any user,
   gives on / off / in progress / waiting for activation;
`manage-bde -status` is not parsed: its text is translated into the Windows language.

    report() -> [Drive(letter, kind, state, ...)] ; each Drive has .title and .advice in plain words.
"""
from dataclasses import dataclass
import json
import os
import string
import subprocess
import winreg

from i18n import tr

WMI_SCRIPT = (
    "$ErrorActionPreference='Stop';"
    "$v=Get-CimInstance -Namespace root/cimv2/security/microsoftvolumeencryption -ClassName Win32_EncryptableVolume;"
    "$v|ForEach-Object{$vol=$_;$k=@();try{$k=(Invoke-CimMethod -InputObject $vol -MethodName GetKeyProtectors "
    "-Arguments @{KeyProtectorType=[uint32]0}).VolumeKeyProtectorID|ForEach-Object{(Invoke-CimMethod -InputObject "
    "$vol -MethodName GetKeyProtectorType -Arguments @{VolumeKeyProtectorID=$_}).KeyProtectorType}}catch{};"
    "[pscustomobject]@{DriveLetter=$vol.DriveLetter;ProtectionStatus=$vol.ProtectionStatus;"
    "ConversionStatus=$vol.ConversionStatus;VolumeType=$vol.VolumeType;EncryptionMethod=$vol.EncryptionMethod;"
    "Protectors=@($k)}}|ConvertTo-Json -Compress -Depth 3"
)
SHELL_SCRIPT = (
    "$s=New-Object -ComObject Shell.Application;"
    "@(foreach($d in @({letters})){{$p=$null;try{{$p=$s.NameSpace($d+':').Self.ExtendedProperty("
    "'System.Volume.BitLockerProtection')}}catch{{}};[pscustomobject]@{{DriveLetter=$d+':';Value=$p}}}})"
    "|ConvertTo-Json -Compress"
)

# System.Volume.BitLockerProtection values
SHELL_STATES = {0: "unsupported", 1: "on", 2: "off", 3: "encrypting", 4: "decrypting", 5: "suspended",
                6: "locked", 7: "unknown", 8: "waiting"}
# Win32_EncryptableVolume.ConversionStatus
CONVERSION = {0: "off", 1: "encrypted", 2: "encrypting", 3: "decrypting", 4: "encrypting", 5: "decrypting"}
RECOVERY_PASSWORD = 3   # key protector type "numerical password"
VOLUME_KINDS = {0: "system", 1: "fixed", 2: "removable"}

TITLES = {
    "on": ("Зашифрован BitLocker", "Encrypted with BitLocker"),
    "off": ("Не зашифрован", "Not encrypted"),
    "encrypting": ("Идёт шифрование", "Encryption in progress"),
    "decrypting": ("Идёт расшифровка", "Decryption in progress"),
    "suspended": ("Шифрование приостановлено — данные сейчас не защищены",
                  "Encryption is suspended — data is not protected right now"),
    "locked": ("Зашифрован и заблокирован", "Encrypted and locked"),
    "waiting": ("Шифрование устройства ждёт включения", "Device encryption is waiting to be turned on"),
    "unsupported": ("Шифрование для этого диска недоступно", "Encryption is not available for this drive"),
    "unknown": ("Состояние неизвестно", "State unknown"),
}


@dataclass
class Drive:
    letter: str
    kind: str = "fixed"             # system, fixed, removable
    state: str = "unknown"          # a key of TITLES
    recovery_password: object = None  # True / False / None (not known without administrator rights)
    source: str = ""                # "wmi" or "shell"

    @property
    def protected(self):
        return self.state in {"on", "locked"}

    @property
    def title(self):
        return tr(*TITLES.get(self.state, TITLES["unknown"]))

    @property
    def advice(self):
        if self.state == "on":
            if self.recovery_password is False:
                return tr("Ключа восстановления (48 цифр) нет. Без него при сбое или замене платы данные не вернуть.",
                          "There is no recovery password (48 digits). Without it data is lost if the board fails.")
            return tr("Если ноутбук или диск украдут, данные без пароля Windows или ключа восстановления не прочитать. "
                      "Убедись, что ключ восстановления сохранён вне этого компьютера (например, в учётной записи "
                      "Microsoft или на бумаге).",
                      "If the laptop or drive is stolen, the data cannot be read without your Windows password or the "
                      "recovery key. Make sure the recovery key is saved off this computer (Microsoft account or paper).")
        if self.state == "suspended":
            return tr("Ключ сейчас лежит на диске открыто. Обычно это временно на время обновления; если нет — "
                      "возобнови защиту в «Управление BitLocker».",
                      "The key is stored in the clear right now. Usually this is temporary during an update; otherwise "
                      "resume protection in “Manage BitLocker”.")
        if self.state == "waiting":
            return tr("Шифрование устройства включится после входа с учётной записью Microsoft — туда же сохранится "
                      "ключ восстановления. Включить можно в Параметры → Конфиденциальность и защита → Шифрование "
                      "устройства.",
                      "Device encryption turns on after signing in with a Microsoft account, which also keeps the "
                      "recovery key. Settings → Privacy & security → Device encryption.")
        if self.state == "off":
            return tr("Если компьютер или диск украдут, файлы можно прочитать, просто подключив диск к другому "
                      "компьютеру. Яйцегейт шифрование не включает: перед включением сохрани ключ восстановления, "
                      "иначе можно потерять все данные.",
                      "If the computer or drive is stolen, files can be read by plugging the drive into another "
                      "computer. Yaytsegate does not turn encryption on: save the recovery key first, or you may lose "
                      "all data.")
        if self.state in {"encrypting", "decrypting"}:
            return tr("Не выключай компьютер из розетки, пока процесс не закончится.",
                      "Keep the computer powered until it finishes.")
        return ""


def _run(script, timeout=30):
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    result = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
                            creationflags=flags)
    if result.returncode != 0:
        raise OSError(result.stderr.strip()[:300] or "powershell failed")
    return result.stdout


def _rows(text):
    data = json.loads(text) if text and text.strip() else []
    return data if isinstance(data, list) else [data]


def parse_wmi(text):
    drives = []
    for row in _rows(text):
        letter = (row.get("DriveLetter") or "").upper()
        if not letter:
            continue
        conversion = CONVERSION.get(row.get("ConversionStatus"), "unknown")
        protection = row.get("ProtectionStatus")
        if conversion == "encrypted":
            state = "on" if protection == 1 else "suspended" if protection == 0 else "locked"
        else:
            state = conversion
        protectors = row.get("Protectors") or []
        drives.append(Drive(letter, VOLUME_KINDS.get(row.get("VolumeType"), "fixed"), state,
                            RECOVERY_PASSWORD in protectors if state != "off" else None, "wmi"))
    return drives


def parse_shell(text):
    drives = []
    for row in _rows(text):
        letter = (row.get("DriveLetter") or "").upper()
        value = row.get("Value")
        if letter:
            drives.append(Drive(letter, state=SHELL_STATES.get(value, "unknown") if value is not None else "unknown",
                                source="shell"))
    return drives


def local_drives():
    """Letters of fixed and removable drives ("C:", "D:"), without network and optical ones."""
    import ctypes
    kernel = ctypes.windll.kernel32
    mask, found = kernel.GetLogicalDrives(), []
    for index, letter in enumerate(string.ascii_uppercase):
        if mask & (1 << index):
            kind = kernel.GetDriveTypeW(f"{letter}:\\")
            if kind in (2, 3):   # DRIVE_REMOVABLE, DRIVE_FIXED
                found.append((f"{letter}:", "removable" if kind == 2 else "fixed"))
    return found


def edition():
    """Windows edition id, e.g. "Core" (Home), "Professional"."""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
            return str(winreg.QueryValueEx(key, "EditionID")[0])
    except OSError:
        return ""


def bitlocker_available(edition_id=None):
    """Full BitLocker is in Pro/Enterprise/Education; Home has only device encryption (if the hardware allows)."""
    edition_id = (edition() if edition_id is None else edition_id).lower()
    return not edition_id.startswith("core")


def report(run=None, drives=None):
    """State of every local drive. `run(script, *args)` is injectable for tests; nothing is ever changed."""
    run = run or _run
    drives = drives if drives is not None else local_drives()
    system = os.environ.get("SystemDrive", "C:").upper()
    found = {}
    try:
        found = {drive.letter: drive for drive in parse_wmi(run(WMI_SCRIPT))}
    except (OSError, ValueError, subprocess.SubprocessError):
        found = {}
    missing = [letter for letter, _kind in drives if letter not in found]
    if missing:
        try:
            letters = ",".join(f"'{letter[0]}'" for letter in missing if letter[0] in string.ascii_uppercase)
            for drive in parse_shell(run(SHELL_SCRIPT.format(letters=letters))):
                found.setdefault(drive.letter, drive)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    result = []
    for letter, kind in drives:
        drive = found.get(letter, Drive(letter))
        drive.kind = "system" if letter == system else drive.kind if drive.source == "wmi" else kind
        result.append(drive)
    return result


def summary_text(drives, edition_id=None):
    system = next((drive for drive in drives if drive.kind == "system"), None)
    head = ""
    if system is None or system.state == "unknown":
        head = tr("Не удалось узнать, зашифрован ли системный диск.", "Could not tell whether the system drive is "
                  "encrypted.")
    elif system.protected:
        head = tr("Системный диск зашифрован.", "The system drive is encrypted.")
    else:
        head = tr("Системный диск не защищён шифрованием.", "The system drive is not protected by encryption.")
    if not bitlocker_available(edition_id):
        head += " " + tr("В Windows Домашняя нет полного BitLocker, есть только «Шифрование устройства», если "
                         "компьютер его поддерживает.",
                         "Windows Home has no full BitLocker, only “Device encryption” where the hardware supports it.")
    return head
