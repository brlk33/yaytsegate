"""Forbid an app to write into a folder it only fills with leftovers (logs, crash reports, caches).

A folder is closed with a deny entry in its Windows permissions, for the current user only: no new files, no
writing, no new subfolders, inherited by everything inside. That is what stops the app: it runs as this user.
Only folders whose contents the app makes again by itself can be closed (app_cleanup decides that); settings and
sign-in folders never, or the app would break.

Every lock is recorded in the changes journal (privacy_audit, type "write_lock") before it is made, so it shows
in History and can be undone there or with "Allow" in the app's passport. Undoing removes exactly the deny
entries of this user on that folder. No administrator rights are needed: a user may change permissions of
their own folders.
"""
from pathlib import Path
import subprocess

from i18n import tr

RIGHTS = "(OI)(CI)(W,AD,WD,DC)"     # write data, append, create files and folders, delete children
NO_WINDOW = 0x08000000


def user_sid():
    out = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True,
                         creationflags=NO_WINDOW, timeout=20).stdout.strip()
    sid = out.split(",")[-1].strip().strip('"')
    if not sid.startswith("S-1-"):
        raise OSError(tr("Не удалось узнать учётную запись Windows.", "Could not find the Windows account."))
    return sid


def icacls(*args, run=None):
    run = run or (lambda command: subprocess.run(command, capture_output=True, text=True, creationflags=NO_WINDOW,
                                                 timeout=60))
    result = run(["icacls", *map(str, args)])
    if result.returncode:
        raise OSError((result.stdout or result.stderr or "icacls").strip().splitlines()[-1])
    return result


def lockable(path, rules=None):
    """The folder holding `path` when the app only keeps leftovers there; else None."""
    import app_cleanup
    rules = rules or app_cleanup.load_rules()
    folder = Path(path) if Path(path).is_dir() else Path(path).parent
    kind = app_cleanup.classify(folder, rules)
    if not kind:
        return None
    category = app_cleanup.CATEGORIES[kind]
    if category.protected or not category.deletable or not category.regenerated:
        return None
    return folder


def active():
    """{folder: change id} of locks in force."""
    import privacy_audit
    return {item["data"]["folder"]: item["id"] for item in privacy_audit.changes()
            if item.get("type") == "write_lock" and not item.get("undone")}


def is_locked(folder):
    return str(folder) in active()


def lock(folder, app_name, *, run=None, sid=None):
    """Close `folder` for writing. Returns the change id."""
    import privacy_audit
    folder = Path(folder)
    if not folder.is_dir():
        raise OSError(tr(f"Папки нет: {folder}", f"No such folder: {folder}"))
    if str(folder) in active():
        return active()[str(folder)]
    sid = sid or user_sid()
    change = privacy_audit.record(tr(f"{app_name}: запрет записи в {folder.name}",
                                     f"{app_name}: writing forbidden in {folder.name}"),
                                  "write_lock", {"folder": str(folder), "sid": sid})
    try:
        icacls(folder, "/deny", f"*{sid}:{RIGHTS}", run=run)
    except OSError:
        forget(change)
        raise
    return change


def unlock(folder, sid, *, run=None):
    icacls(folder, "/remove:d", f"*{sid}", run=run)


def forget(change):
    import privacy_audit
    items = [item for item in privacy_audit.changes() if item.get("id") != change]
    privacy_audit._save_changes(items)
