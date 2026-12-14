"""Shared pieces of the read-only audits (hardware, Windows security, signatures, files, links).

Findings use privacy_audit.Finding and area states use privacy_audit.STATES, so every audit screen speaks one
language: no percentages, no scores. Everything here only reads. System calls go through `powershell_json` and
`command`, which tests replace.
"""
import json
import os
import subprocess
import threading

from i18n import tr
from privacy_audit import Finding, LEVELS, area_state, failed  # noqa: F401  (re-exported for the audit modules)

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def powershell_json(script, timeout=60):
    """Run a read-only PowerShell snippet that prints one JSON value; returns the parsed value or None.
    Raises OSError when PowerShell cannot start (the check becomes "unavailable")."""
    wrapped = ("$ErrorActionPreference='SilentlyContinue'; $ProgressPreference='SilentlyContinue'; "
               "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script)
    try:
        result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                                 "-Command", wrapped], capture_output=True, timeout=timeout, creationflags=NO_WINDOW)
    except subprocess.TimeoutExpired as error:
        raise OSError(tr("PowerShell не ответил вовремя.", "PowerShell did not answer in time.")) from error
    text = result.stdout.decode("utf-8", errors="replace").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def command(args, timeout=30):
    """stdout of a read-only console tool, '' when it fails."""
    try:
        result = subprocess.run(args, capture_output=True, timeout=timeout, creationflags=NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return ""
    for encoding in ("utf-8", "cp866", "cp1251"):
        try:
            return result.stdout.decode(encoding)
        except UnicodeDecodeError:
            continue
    return result.stdout.decode("utf-8", errors="replace")


def as_list(value):
    """PowerShell's ConvertTo-Json gives a bare object for one item and a list for several."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def unavailable(area, title, why):
    return Finding("unavailable." + area + "." + title, area, "low",
                   tr("Часть проверки недоступна", "Part of the check is unavailable"), why,
                   tr("Это направление проверено не полностью — отсутствие замечаний здесь не означает, что "
                      "проблем нет.", "This area is not fully checked — no findings here does not mean no problems."))


def run_checks(steps, areas, progress=None, cancel=None):
    """Run [(area, check)] in order. A check Windows refuses becomes "unavailable", any other failure "error":
    never a crash and never a silent "no problem". Returns (findings worst first, {area: state})."""
    progress = progress or (lambda *_: None)
    cancel = cancel or threading.Event()
    found, outcomes = [], {}
    for index, (area, check) in enumerate(steps):
        if cancel.is_set():
            break
        progress(index, len(steps), tr(*areas[area]))
        try:
            items = check()
            found.extend(items)
            outcomes.setdefault(area, []).append("unavailable" if any(failed(item) for item in items) else "ok")
        except (PermissionError, FileNotFoundError, OSError) as error:
            outcomes.setdefault(area, []).append("unavailable")
            found.append(unavailable(area, str(index), f"{type(error).__name__}: {error}"))
        except Exception as error:  # one broken check must not hide the others
            outcomes.setdefault(area, []).append("error")
            found.append(Finding(f"error.{area}.{index}", area, "medium",
                                 tr("Проверка завершилась ошибкой", "The check failed"),
                                 f"{type(error).__name__}: {error}",
                                 tr("Результат этого направления неизвестен.", "The result of this area is unknown.")))
    progress(len(steps), len(steps), "")
    found.sort(key=lambda item: (LEVELS.index(item.level), list(areas).index(item.area), item.title))
    return found, {area: area_state(found, area, outcomes=outcomes.get(area, [])) for area in areas}


def expand(path):
    return os.path.expandvars(str(path or ""))
