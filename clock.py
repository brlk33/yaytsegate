"""The computer's time zone, matched to the VPN country on request and put back afterwards.

Sites compare the browser's clock with the country of the address; a mismatch shows a VPN user.
Changing the zone needs no administrator rights on Windows ("Change the time zone" belongs to Users).
The zone the user had is kept, so one button returns it.
While the zone is shifted, the core shows local time in a separate tray icon (core/src/taskclock.rs), and
Windows' hover list gets a second clock «Моё время», so the real local time is never lost.
"""
import winreg as reg
import ctypes
import subprocess

import privacy_guard
from i18n import tr

NO_WINDOW = 0x08000000
AUTO_ZONE = r"SYSTEM\CurrentControlSet\Services\tzautoupdate"   # Start 3: Windows sets the zone by itself


def auto_zone():
    """Windows' «Set time zone automatically» is on: it would put the zone back by location."""
    try:
        with reg.OpenKey(reg.HKEY_LOCAL_MACHINE, AUTO_ZONE) as key:
            return reg.QueryValueEx(key, "Start")[0] == 3
    except OSError:
        return False


def set_auto_zone(on):
    """One administrator prompt: Windows' automatic time zone off (while the VPN zone is kept) or back on."""
    import firewall
    value = 3 if on else 4
    firewall.elevated(f"Set-ItemProperty -LiteralPath 'HKLM:\\{AUTO_ZONE}' -Name Start -Value {value} -Type DWord; "
                      + ("Start-Service tzautoupdate -ErrorAction SilentlyContinue" if on else
                         "Stop-Service tzautoupdate -Force -ErrorAction SilentlyContinue"),
                      "Automatic time zone")


def windows_zone(iana):
    """Windows' name for an IANA zone ("Europe/Berlin" -> "W. Europe Standard Time"), or None.
    Uses the ICU that ships with Windows 10 1903 and later."""
    if not iana:
        return None
    try:
        icu = ctypes.WinDLL("icu.dll")
        function = icu.ucal_getWindowsTimeZoneID
    except (OSError, AttributeError):
        return None
    function.restype = ctypes.c_int32
    function.argtypes = (ctypes.c_wchar_p, ctypes.c_int32, ctypes.c_wchar_p, ctypes.c_int32,
                         ctypes.POINTER(ctypes.c_int))
    buffer = ctypes.create_unicode_buffer(128)
    status = ctypes.c_int(0)
    length = function(iana, len(iana), buffer, len(buffer), ctypes.byref(status))
    if status.value > 0 or length <= 0:
        return None
    return buffer.value[:length]


def _tzutil(*args):
    result = subprocess.run(["tzutil", *args], capture_output=True, text=True, timeout=15,
                            creationflags=NO_WINDOW)
    if result.returncode:
        raise OSError((result.stdout or result.stderr or "tzutil").strip())
    return result.stdout.strip()


def current():
    return _tzutil("/g")


def preview_enabled():
    data = privacy_guard.settings()
    return data.get("vpn_clock") is True and data.get("zone_follow") == "off" and not data.get("zone_backup")


def save_preview(iana):
    """Only the zone from the last VPN check. No address or server identifier."""
    import automatic
    target = windows_zone(iana)
    path = privacy_guard.STATE.with_name("vpn-clock.json")
    automatic.write_json(path, {"windows": target, "iana": iana} if target else {})
    return target


def preview_available():
    import automatic
    try:
        snapshot = automatic.read_json(privacy_guard.STATE.with_name("vpn-clock.json"))
    except (OSError, ValueError):
        return False
    return isinstance(snapshot, dict) and bool(snapshot.get("windows"))


def enable_preview(iana=""):
    """Restore a previous shift once, then leave the Windows time zone alone."""
    if iana and not windows_zone(iana):
        raise OSError(tr("Не удалось определить часовой пояс VPN.", "Unknown VPN time zone."))
    if changed():
        restore()
    save_preview(iana)
    privacy_guard.update(zone_follow="off", vpn_clock=True, zone_pinned=False, zone_mode="preview")


def refresh_preview(iana):
    if not preview_enabled():
        return False
    try:
        save_preview(iana)
    except OSError:
        return False
    return True


def switch_verified(target):
    _tzutil("/s", target)
    actual = current()
    if actual.casefold() != target.casefold():
        raise OSError(tr(f"Windows не применила часовой пояс {target}. Сейчас выбран {actual}.",
                         f"Windows did not apply {target}. The current time zone is {actual}."))


def match(iana, pin=False):
    """Read back the system zone before reporting success. Automatic jobs respect a manual choice."""
    if not pin and preview_enabled():
        raise OSError(tr("Включено только отображение времени VPN.", "VPN display only is enabled."))
    target = windows_zone(iana)
    if not target:
        raise OSError("Unknown time zone: " + str(iana))
    before = current()
    if not pin and pinned() and before != target:
        raise OSError(tr("Часовой пояс закреплён вручную.", "Time zone pinned manually."))
    if before != target:
        if not privacy_guard.settings().get("zone_backup"):
            privacy_guard.update(zone_backup=before)
        try:
            switch_verified(target)
        except (OSError, subprocess.SubprocessError):
            if privacy_guard.settings().get("zone_backup") == before and current() == before:
                privacy_guard.update(zone_backup="", zone_pinned=False)
            raise
    if not changed():
        return target
    if pin:
        privacy_guard.update(zone_pinned=True)
        if auto_zone():
            try:
                set_auto_zone(False)
                privacy_guard.update(zone_auto_was=True)
            except OSError as error:
                raise OSError(tr("Пояс изменён, но Windows может вернуть его автоматически.",
                                 "Zone changed, but Windows may reset it automatically.")) from error
    try:
        show_own(privacy_guard.settings()["zone_backup"])
    except OSError:
        pass
    return target


CLOCKS = r"Control Panel\TimeDate\AdditionalClocks"


def _clock_slot(root):
    """Our slot, or the first one the user does not use."""
    used = privacy_guard.settings().get("zone_clock")
    if used in ("1", "2"):
        return used
    for slot in ("1", "2"):
        try:
            with reg.OpenKey(reg.HKEY_CURRENT_USER, root + "\\" + slot) as key:
                if reg.QueryValueEx(key, "Enable")[0]:
                    continue
        except OSError:
            pass
        return slot
    return None


def show_own(zone, root=CLOCKS):
    """A second taskbar clock with the user's own zone, named «Моё время»."""
    slot = _clock_slot(root)
    if not slot or not zone:
        return None
    with reg.CreateKeyEx(reg.HKEY_CURRENT_USER, root + "\\" + slot, 0, reg.KEY_SET_VALUE) as key:
        reg.SetValueEx(key, "Enable", 0, reg.REG_DWORD, 1)
        reg.SetValueEx(key, "DisplayName", 0, reg.REG_SZ, "Моё время")
        reg.SetValueEx(key, "TzRegKeyName", 0, reg.REG_SZ, zone)
    privacy_guard.update(zone_clock=slot)
    return slot


def hide_own(root=CLOCKS):
    slot = privacy_guard.settings().get("zone_clock")
    if slot not in ("1", "2"):
        return
    try:
        reg.DeleteKey(reg.HKEY_CURRENT_USER, root + "\\" + slot)
    except OSError:
        pass
    privacy_guard.update(zone_clock="")


def restore():
    """Put the user's own zone back. Returns it, or None when nothing was changed."""
    zone = privacy_guard.settings().get("zone_backup")
    if not zone:
        return None
    switch_verified(zone)
    privacy_guard.update(zone_backup="", zone_pinned=False)
    hide_own()
    if privacy_guard.settings().get("zone_auto_was"):
        try:
            set_auto_zone(True)
            privacy_guard.update(zone_auto_was=False)
        except OSError:
            pass   # the person declined: the zone is theirs again, only the automatic setting stays off
    return zone


def pinned():
    """The zone was changed by the button: only the person returns it."""
    return bool(privacy_guard.settings().get("zone_pinned")) and changed()


def changed():
    return bool(privacy_guard.settings().get("zone_backup"))
