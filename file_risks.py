"""Dangerous files in Downloads, or in a folder or file the person chose (spec item 69). Read-only.

Only names and the small "Mark of the Web" stream (Zone.Identifier, which Windows attaches to downloaded files)
are read. Nothing is opened, run or unpacked, and nothing is sent anywhere. A chosen file can be checked by the
built-in antivirus (`defender_scan`) with its own remediation turned off, so even a detection changes nothing.
The address a file came from is shown as a host name only: the rest of the link may hold private parameters.
"""
from dataclasses import dataclass, field
import glob
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit

import audit_common
from audit_common import Finding
from i18n import tr
import privacy_audit
from privacy_audit import Entry, HKCU

AREAS = {"files": ("Опасные файлы", "Dangerous files")}
EXECUTABLE = {".exe", ".msi", ".msix", ".appx", ".scr", ".com", ".pif", ".cpl", ".bat", ".cmd", ".ps1", ".psm1",
              ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".msc", ".reg", ".jar", ".lnk", ".url", ".scf",
              ".chm", ".xll", ".application", ".appref-ms", ".gadget", ".inf", ".sct", ".library-ms"}
MACRO = {".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm", ".ppsm", ".sldm"}
CONTAINER = {".iso", ".img", ".vhd", ".vhdx"}
DECOY = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".jpg", ".jpeg", ".png", ".gif",
         ".mp3", ".mp4", ".avi", ".mov", ".zip", ".rar", ".7z", ".odt", ".csv", ".html", ".htm"}
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069\u200e\u200f]")
ZONES = {0: ("этот компьютер", "this computer"), 1: ("локальная сеть", "local network"),
         2: ("доверенный сайт", "trusted site"), 3: ("интернет", "internet"), 4: ("опасный сайт", "restricted site")}
MAX_FILES = 5000
DEPTH = 2

DISGUISED, EXECUTABLE_KIND, MACRO_KIND, CONTAINER_KIND = "disguised", "executable", "macro", "container"


@dataclass
class FileRisk:
    path: str
    kinds: list = field(default_factory=list)
    reasons: list = field(default_factory=list)   # plain-language lines
    zone: int | None = None                        # Mark of the Web zone, None when absent
    host: str = ""                                 # where it was downloaded from (host only)

    @property
    def from_internet(self):
        return self.zone is not None and self.zone >= 3


def downloads_folder():
    value = privacy_audit.REG.read(HKCU, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
                                   "{374DE290-123F-4565-9164-39C4925E467B}")
    if value and value[1]:
        return Path(audit_common.expand(value[1]))
    return Path.home() / "Downloads"


def mark_of_the_web(path):
    """(zone, host) from the file's Zone.Identifier stream; (None, '') when there is none."""
    try:
        with open(str(path) + ":Zone.Identifier", "r", encoding="utf-8", errors="replace") as stream:
            text = stream.read(4096)
    except OSError:
        return None, ""
    zone = re.search(r"^ZoneId\s*=\s*(\d+)", text, re.M)
    url = re.search(r"^(?:HostUrl|ReferrerUrl)\s*=\s*(\S+)", text, re.M)
    host = ""
    if url:
        try:
            host = urlsplit(url.group(1)).hostname or ""
        except ValueError:
            host = ""
    return (int(zone.group(1)) if zone else None), host


def inspect(path):
    """FileRisk for one file (reasons empty when nothing stands out). Reads the name and the stream only."""
    path = Path(path)
    name = path.name
    risk = FileRisk(str(path))
    clean = BIDI.sub("", name)
    suffixes = [suffix.strip().lower() for suffix in Path(clean.rstrip(" .")).suffixes]
    last = suffixes[-1] if suffixes else ""
    if BIDI.search(name):
        risk.kinds.append(DISGUISED)
        risk.reasons.append(tr("В имени есть невидимый символ, переворачивающий текст: настоящее расширение скрыто.",
                               "The name has an invisible character that flips text: the real extension is hidden."))
    if len(suffixes) >= 2 and suffixes[-2] in DECOY and last in EXECUTABLE | MACRO:
        risk.kinds.append(DISGUISED)
        risk.reasons.append(tr(f"Двойное расширение: выглядит как {suffixes[-2]}, а на самом деле {last}.",
                               f"Double extension: looks like {suffixes[-2]} but is really {last}."))
    if re.search(r"\s{4,}\.[^.]+$", clean) or name != name.rstrip(" ."):
        risk.kinds.append(DISGUISED)
        risk.reasons.append(tr("Много пробелов перед расширением — его прячут за краем окна.",
                               "Many spaces before the extension hide it past the window edge."))
    if last in EXECUTABLE:
        risk.kinds.append(EXECUTABLE_KIND)
        risk.reasons.append(tr(f"Запускаемый файл ({last}).", f"A file that runs ({last})."))
    elif last in MACRO:
        risk.kinds.append(MACRO_KIND)
        risk.reasons.append(tr(f"Документ с макросами ({last}).", f"A document with macros ({last})."))
    elif last in CONTAINER:
        risk.kinds.append(CONTAINER_KIND)
        risk.reasons.append(tr(f"Образ диска ({last}): файлы внутри могут открыться без предупреждений Windows.",
                               f"A disk image ({last}): files inside may open without Windows warnings."))
    if risk.kinds:
        risk.zone, risk.host = mark_of_the_web(path)
        risk.kinds = list(dict.fromkeys(risk.kinds))
    return risk


def scan(folder=None, depth=DEPTH, limit=MAX_FILES):
    """(risky files, files looked at, complete) under the folder, `depth` levels deep."""
    folder = Path(folder or downloads_folder())
    if not folder.is_dir():
        raise FileNotFoundError(str(folder))
    found, seen, complete = [], 0, True
    base = len(folder.parts)
    for root, dirs, names in os.walk(folder):
        if len(Path(root).parts) - base >= depth:
            dirs[:] = []
        for name in names:
            seen += 1
            if seen > limit:
                return found, limit, False
            risk = inspect(Path(root) / name)
            if risk.kinds:
                found.append(risk)
    return found, seen, complete


def source(risk):
    if risk.zone is None:
        return tr("без отметки о скачивании", "no download mark")
    where = tr(*ZONES.get(risk.zone, ("неизвестно", "unknown")))
    return where + (f" · {risk.host}" if risk.host else "")


def entry(risk, folder):
    try:
        name = str(Path(risk.path).relative_to(folder))
    except ValueError:
        name = risk.path
    return Entry(name, source(risk), note=" ".join(risk.reasons))


def findings(risks, seen, complete, folder):
    found = []
    disguised = [risk for risk in risks if DISGUISED in risk.kinds]
    runnable = [risk for risk in risks if EXECUTABLE_KIND in risk.kinds and DISGUISED not in risk.kinds]
    macro = [risk for risk in risks if MACRO_KIND in risk.kinds and DISGUISED not in risk.kinds]
    images = [risk for risk in risks if CONTAINER_KIND in risk.kinds]
    advice_open = tr("Не открывай файл, если не ждал его. Проверь его антивирусом («Проверить файл») или удали.",
                     "Do not open it unless you expected it. Scan it with the antivirus (Check file) or delete it.")
    if disguised:
        found.append(Finding("files.disguised", "files", "high",
                             tr("Файлы маскируются под другой тип", "Files disguise their type"),
                             tr(f"Найдено: {len(disguised)}. Имя выглядит как документ или картинка, а файл запускается.",
                                f"Found: {len(disguised)}. The name looks like a document or picture, but the file "
                                "runs."),
                             tr("Это частый приём вредоносных рассылок.", "This is a common trick of malicious mail."),
                             advice_open, entries=[entry(risk, folder) for risk in disguised]))
    if runnable:
        internet = [risk for risk in runnable if risk.from_internet]
        found.append(Finding("files.executables", "files", "medium" if internet else "low",
                             tr("Запускаемые файлы в загрузках", "Files that run, in downloads"),
                             tr(f"Всего {len(runnable)}, из них скачано из интернета: {len(internet)}.",
                                f"{len(runnable)} in total, {len(internet)} downloaded from the internet."),
                             tr("Запуск даёт программе те же права, что у тебя. У файлов без отметки о скачивании "
                                "Windows не покажет предупреждение.",
                                "Running one gives it your rights. For files without a download mark Windows will not "
                                "show a warning."),
                             tr("Удали установщики, которые больше не нужны; незнакомые проверь антивирусом.",
                                "Delete installers you no longer need; scan unknown ones."),
                             entries=[entry(risk, folder) for risk in runnable]))
    if macro:
        found.append(Finding("files.macro", "files", "medium",
                             tr("Документы с макросами", "Documents with macros"),
                             tr(f"Найдено: {len(macro)}.", f"Found: {len(macro)}."),
                             tr("Макрос в документе — это программа. Её включение по просьбе из документа — частый "
                                "способ заражения.", "A macro is a program. Enabling it because a document asks is a "
                                                     "common way to get infected."),
                             tr("Открывай такие документы без включения макросов.", "Open them without enabling "
                                                                                     "macros."),
                             entries=[entry(risk, folder) for risk in macro]))
    if images:
        found.append(Finding("files.images", "files", "low",
                             tr("Образы дисков", "Disk images"),
                             tr(f"Найдено: {len(images)}.", f"Found: {len(images)}."),
                             tr("Файлы внутри образа могут потерять отметку о скачивании и открыться без "
                                "предупреждения.", "Files inside an image may lose the download mark and open "
                                                   "without a warning."),
                             tr("Подключай образы только из известных источников.", "Mount images only from known "
                                                                                     "sources."),
                             entries=[entry(risk, folder) for risk in images]))
    found.append(Finding("files.scanned", "files", "ok", tr("Проверено файлов", "Files looked at"),
                         tr(f"{seen} в папке {folder}.", f"{seen} in {folder}.") +
                         ("" if complete else tr(" Проверка остановилась на пределе — остальные не просмотрены.",
                                                 " Stopped at the limit — the rest were not looked at.")) +
                         tr(" Смотрятся только имена и отметка о скачивании; файлы не открываются.",
                            " Only names and the download mark are read; files are not opened.")))
    return found


def check_folder(folder=None):
    folder = Path(folder or downloads_folder())
    risks, seen, complete = scan(folder)
    return findings(risks, seen, complete, folder)


def mpcmdrun():
    """Path of Defender's command-line scanner, newest platform first."""
    platforms = sorted(glob.glob(os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Microsoft",
                                              "Windows Defender", "Platform", "*", "MpCmdRun.exe")), reverse=True)
    classic = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Windows Defender", "MpCmdRun.exe")
    for path in platforms + [classic]:
        if os.path.isfile(path):
            return path
    return None


CLEAN, THREAT, SCAN_FAILED, NO_SCANNER = "clean", "threat", "failed", "no-scanner"


def defender_scan(path, timeout=300):
    """Scan one chosen file with Microsoft Defender, remediation off: (CLEAN | THREAT | SCAN_FAILED | NO_SCANNER,
    output). The file is not opened by Yaytsegate and not sent anywhere by it (Defender's own cloud protection
    follows its own settings)."""
    scanner = mpcmdrun()
    if not scanner:
        return NO_SCANNER, ""
    try:
        result = subprocess.run([scanner, "-Scan", "-ScanType", "3", "-File", str(path), "-DisableRemediation"],
                                capture_output=True, timeout=timeout, creationflags=audit_common.NO_WINDOW)
    except (OSError, subprocess.SubprocessError) as error:
        return SCAN_FAILED, str(error)
    output = result.stdout.decode("utf-8", errors="replace")
    if result.returncode == 0:
        return CLEAN, output
    if result.returncode == 2:
        return THREAT, output
    return SCAN_FAILED, output


def run(progress=None, cancel=None, folder=None):
    return audit_common.run_checks([("files", lambda: check_folder(folder))], AREAS, progress, cancel)
