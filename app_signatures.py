"""Digital signatures of programs that start by themselves or are running now (spec item 68). Read-only.

Windows checks the Authenticode signature (PowerShell Get-AuthenticodeSignature, which also knows catalog-signed
system files). A missing signature does not prove a program is harmful, and a valid one does not prove it is safe:
the finding says who signed it and lets the person decide. Checking versions against vulnerability databases
(NVD, CISA KEV, OSV) is not done here yet.
"""
import base64
from dataclasses import dataclass
import json
import os
from pathlib import Path

import audit_common
from audit_common import Finding
from i18n import tr
import privacy_audit
from privacy_audit import Entry

AREAS = {"autostart": ("Подписи программ автозагрузки", "Signatures of startup programs"),
         "running": ("Подписи запущенных программ", "Signatures of running programs")}
VALID, NOT_SIGNED, HASH_MISMATCH, NOT_TRUSTED, UNKNOWN = "Valid", "NotSigned", "HashMismatch", "NotTrusted", "Unknown"
STATUS = {VALID: ("Подпись действительна", "Valid signature"),
          NOT_SIGNED: ("Без цифровой подписи", "Not signed"),
          HASH_MISMATCH: ("Файл изменён после подписи", "File changed after signing"),
          NOT_TRUSTED: ("Подпись не вызывает доверия у Windows", "Windows does not trust the signature"),
          UNKNOWN: ("Подпись не удалось проверить", "The signature could not be checked")}
CHUNK = 60
LIMIT = 400
NOTE = tr("Отсутствие подписи не доказывает, что программа вредоносная: многие бесплатные и самодельные программы не "
          "подписаны. Наличие подписи тоже не гарантирует безопасность — она лишь говорит, кто выпустил файл и что "
          "его не меняли. Проверка известных уязвимостей по версиям программ пока не выполняется.",
          "A missing signature does not prove a program is harmful: many free and home-made programs are unsigned. A "
          "signature does not guarantee safety either — it only says who published the file and that it was not "
          "changed. Known vulnerabilities by program version are not checked yet.")


@dataclass
class Signature:
    path: str
    status: str          # one of STATUS
    signer: str = ""
    system: bool = False  # a Windows component

    @property
    def title(self):
        return tr(*STATUS[self.status])


SCRIPT = r"""
$p = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{paths}')) | ConvertFrom-Json
@($p | ForEach-Object {
  $s = Get-AuthenticodeSignature -LiteralPath $_
  $n = ''
  if ($s.SignerCertificate) { $n = $s.SignerCertificate.GetNameInfo('SimpleName', $false) }
  @{path=$_; status=[string]$s.Status; signer=$n; os=[bool]$s.IsOSBinary}
}) | ConvertTo-Json -Compress
"""


def normal_status(text):
    text = str(text or "")
    if text in (VALID, NOT_SIGNED, HASH_MISMATCH, NOT_TRUSTED):
        return text
    return UNKNOWN


def signatures(paths):
    """{path: Signature} for existing files (at most LIMIT). Raises OSError when PowerShell cannot run."""
    paths = list(dict.fromkeys(str(path) for path in paths if path and Path(path).is_file()))[:LIMIT]
    result = {}
    for start in range(0, len(paths), CHUNK):
        chunk = paths[start:start + CHUNK]
        encoded = base64.b64encode(json.dumps(chunk).encode("utf-8")).decode("ascii")
        answer = audit_common.powershell_json(SCRIPT.replace("{paths}", encoded), timeout=180)
        for item in audit_common.as_list(answer):
            if isinstance(item, dict) and item.get("path"):
                result[item["path"]] = Signature(item["path"], normal_status(item.get("status")),
                                                 str(item.get("signer") or ""), bool(item.get("os")))
    return result


def check_file(path):
    """Signature of one chosen file, or None when it could not be checked."""
    return signatures([path]).get(str(path))


def startup_programs():
    """[(name, exe path)] from Run keys, the Startup folder and automatic non-Windows services."""
    rows = []
    for _hive, name, exe, enabled, _toggle in privacy_audit.startup_entries():
        if exe and enabled:
            rows.append((name, str(exe)))
    for _name, display, binary, _status, _start in privacy_audit.services():
        if binary:
            rows.append((display, audit_common.expand(binary)))
    return rows


def shortcut_target(path):
    """Startup folder entries are .lnk files; their target is what runs."""
    if not str(path).lower().endswith(".lnk"):
        return str(path)
    try:
        import windows_shortcuts
        return str(windows_shortcuts.read(Path(path))[0] or path)
    except Exception:  # an unreadable shortcut is checked as the file itself
        return str(path)


def packaged(path):
    """Microsoft Store (MSIX) apps are signed as a package, not file by file; Windows checks that at install."""
    return "\\windowsapps\\" in str(path).replace("/", "\\").casefold()


def entry(name, signature):
    detail = signature.path + (" · " + signature.signer if signature.signer else "")
    return Entry(name, detail, note=signature.title)


def findings_for(area, rows, checked, place):
    """rows: [(name, path)]; checked: {path: Signature}."""
    found = []
    changed = [(name, checked[path]) for name, path in rows if checked.get(path) and
               checked[path].status == HASH_MISMATCH]
    unsigned = [(name, checked[path]) for name, path in rows if checked.get(path) and
                checked[path].status == NOT_SIGNED]
    untrusted = [(name, checked[path]) for name, path in rows if checked.get(path) and
                 checked[path].status in (NOT_TRUSTED, UNKNOWN)]
    risky = [(name, signature) for name, signature in unsigned if privacy_audit.suspicious(signature.path)]
    unsigned = [item for item in unsigned if item not in risky]
    if changed:
        found.append(Finding(f"{area}.changed", area, "high",
                             tr("Файл программы изменён после подписи", "A program file was changed after signing"),
                             tr(f"{place}: подпись не совпадает с содержимым файла.",
                                f"{place}: the signature does not match the file's contents."),
                             tr("Так бывает при повреждении файла или его подмене вредоносной программой.",
                                "This happens when a file is damaged or replaced by malware."),
                             tr("Переустанови программу с официального сайта и проверь компьютер антивирусом.",
                                "Reinstall the program from its official site and scan the computer."),
                             entries=[entry(name, signature) for name, signature in changed]))
    if risky:
        found.append(Finding(f"{area}.unsigned_temp", area, "high",
                             tr("Неподписанная программа запускается из «Загрузок» или временной папки",
                                "An unsigned program runs from Downloads or the temp folder"),
                             tr(f"{place}: файлы без подписи лежат там, откуда обычно запускаются вредоносные "
                                "программы.", f"{place}: unsigned files sit where malware usually starts from."),
                             tr("Установленные программы так не размещаются; это мог оставить установщик или "
                                "вредоносный файл.", "Installed programs do not live there; an installer or a "
                                                     "malicious file may have left it."),
                             tr("Если не знаешь программу — выключи её автозапуск и проверь файл антивирусом.",
                                "If you do not know it, turn off its startup and scan the file."),
                             entries=[entry(name, signature) for name, signature in risky]))
    if untrusted:
        found.append(Finding(f"{area}.untrusted", area, "medium",
                             tr("Подпись программы не подтверждается", "A program's signature does not check out"),
                             tr(f"{place}: Windows не доверяет подписи или не может её проверить.",
                                f"{place}: Windows does not trust the signature or cannot check it."),
                             tr("Подпись может быть просроченной, самодельной или отозванной.",
                                "The signature may be expired, self-made or revoked."), NOTE,
                             entries=[entry(name, signature) for name, signature in untrusted]))
    if unsigned:
        found.append(Finding(f"{area}.unsigned", area, "low",
                             tr("Программы без цифровой подписи", "Programs without a digital signature"),
                             tr(f"{place}: {len(unsigned)} без подписи.", f"{place}: {len(unsigned)} unsigned."),
                             tr("Нельзя проверить, кто их выпустил и не менялись ли они.",
                                "There is no way to check who made them or whether they were changed."), NOTE,
                             entries=[entry(name, signature) for name, signature in unsigned]))
    return found


def check_autostart():
    rows = [(name, shortcut_target(path)) for name, path in startup_programs()]
    missing = [(name, path) for name, path in rows if path and not Path(path).exists()]
    rows = [(name, path) for name, path in rows if path and Path(path).is_file() and not packaged(path)]
    found = findings_for("autostart", rows, signatures(path for _name, path in rows),
                         tr("Автозагрузка", "Startup"))
    if missing:
        found.append(Finding("autostart.missing", "autostart", "low",
                             tr("Автозагрузка указывает на несуществующий файл", "Startup points to a missing file"),
                             tr("Программа удалена, а запись о её запуске осталась.",
                                "The program was removed but its startup entry remains."),
                             tr("Если файл позже появится по этому пути, он запустится сам.",
                                "If a file later appears at that path, it will start by itself."),
                             tr("Убери запись в «Диспетчере задач» → «Автозагрузка».",
                                "Remove the entry in Task Manager → Startup apps."),
                             entries=[Entry(name, path) for name, path in missing]))
    return found


def running_programs(include_windows=False):
    """[(name, exe)] of running processes, one row per file. Windows' own folder is skipped unless asked."""
    import psutil
    windows = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows"))
    seen = {}
    for process in psutil.process_iter(["name", "exe"]):
        exe = process.info.get("exe")
        if not exe or exe in seen:
            continue
        if packaged(exe) or (not include_windows and os.path.normcase(exe).startswith(windows)):
            continue
        seen[exe] = process.info.get("name") or Path(exe).name
    return [(name, exe) for exe, name in seen.items()]


def check_running(include_windows=False):
    rows = running_programs(include_windows)
    return findings_for("running", rows, signatures(path for _name, path in rows),
                        tr("Запущенные программы", "Running programs"))


def run(progress=None, cancel=None, include_windows=False):
    """Both lists. Returns (findings worst first, {area: state})."""
    steps = [("autostart", check_autostart), ("running", lambda: check_running(include_windows))]
    return audit_common.run_checks(steps, AREAS, progress, cancel)
