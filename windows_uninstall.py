"""Yaytsegate in Windows' list of installed apps (Settings → Apps, Control Panel, and any tool that reads it).

The entry lives in the current user's part of the registry, as the app is installed per user. "Uninstall" there
runs `Yaytsegate.exe --uninstall`, which asks first and undoes what the app set up (see uninstall.py).
Only winreg: the installer uses this module too and carries no Qt.
"""
from pathlib import Path
import winreg as reg

import product

KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\\" + product.APP_ID
KEY = KEY.replace("\\\\", "\\")


def folder_size_kb(folder):
    total = 0
    for path in Path(folder).rglob("*"):
        try:
            if path.is_file():
                total += path.stat().st_size
        except OSError:
            continue
    return total // 1024


def register(exe, root, *, hive=reg.HKEY_CURRENT_USER, key=KEY):
    exe, root = Path(exe), Path(root)
    values = {
        "DisplayName": (reg.REG_SZ, product.NAME),
        "DisplayVersion": (reg.REG_SZ, product.VERSION),
        "Publisher": (reg.REG_SZ, product.NAME),
        "DisplayIcon": (reg.REG_SZ, f"{exe},0"),
        "InstallLocation": (reg.REG_SZ, str(root)),
        "UninstallString": (reg.REG_SZ, f'"{exe}" --uninstall'),
        "QuietUninstallString": (reg.REG_SZ, f'"{exe}" --uninstall'),
        "NoModify": (reg.REG_DWORD, 1),
        "NoRepair": (reg.REG_DWORD, 1),
        "EstimatedSize": (reg.REG_DWORD, min(folder_size_kb(exe.parent), 0x7FFFFFFF)),
    }
    with reg.CreateKeyEx(hive, key, 0, reg.KEY_SET_VALUE) as handle:
        for name, (kind, value) in values.items():
            reg.SetValueEx(handle, name, 0, kind, value)


def registered(*, hive=reg.HKEY_CURRENT_USER, key=KEY):
    try:
        with reg.OpenKey(hive, key) as handle:
            return reg.QueryValueEx(handle, "UninstallString")[0]
    except OSError:
        return None


def unregister(*, hive=reg.HKEY_CURRENT_USER, key=KEY):
    try:
        reg.DeleteKey(hive, key)
    except FileNotFoundError:
        pass
