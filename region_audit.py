"""The countries Windows tells programs about, whatever the VPN shows.

Windows keeps two of them:
- "Страна или регион" (home location, HKCU\\Control Panel\\International\\Geo\\Nation): chosen in Settings → Time &
  language → Language & region; programs read it through GetUserGeoID and the WinRT globalization APIs.
- "Регион настройки устройства" (device setup region, HKLM\\...\\Control Panel\\DeviceRegion): chosen once while
  Windows was installed; Settings shows it read-only. Store apps and Windows features read it.

Both are local settings that any program can read without the network, so a VPN does not hide them. The audit says
which countries they are and how to change them: the home location officially in Settings; the device region can be
made the same as the home location here (the key is writable by ordinary users; the old value goes to the Changes
journal and is put back with one click). Nothing is changed to imitate a device or to get around a ban: the region is
an ordinary user preference.
"""
import ctypes

from i18n import tr
import privacy_audit as audit

HOME = r"Control Panel\International\Geo"
DEVICE = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Control Panel\DeviceRegion"
GEO_ISO2, GEO_FRIENDLYNAME = 4, 8


def geo_text(geo_id, kind):
    """Text about a Windows GeoID (country), from Windows itself; "" when unknown."""
    try:
        size = ctypes.windll.kernel32.GetGeoInfoW(int(geo_id), kind, None, 0, 0)
        if size <= 0:
            return ""
        buffer = ctypes.create_unicode_buffer(size)
        ctypes.windll.kernel32.GetGeoInfoW(int(geo_id), kind, buffer, size, 0)
        return buffer.value
    except (AttributeError, OSError, ValueError, TypeError):
        return ""


def country(geo_id):
    """(name, iso2) of a GeoID, e.g. ("Россия", "RU"); the number itself when Windows doesn't know it."""
    if geo_id is None:
        return "", ""
    return geo_text(geo_id, GEO_FRIENDLYNAME) or str(geo_id), geo_text(geo_id, GEO_ISO2)


def read():
    """{"home": geo id or None, "device": geo id or None}."""
    def number(value):
        if value is None:
            return None
        try:
            return int(value[1])
        except (TypeError, ValueError):
            return None
    return {"home": number(audit.REG.read(audit.HKCU, HOME, "Nation")),
            "device": number(audit.REG.read(audit.HKLM, DEVICE, "DeviceRegion"))}


def align_device():
    """Make the device setup region the same as the home location; reversible from the Changes journal."""
    values = read()
    if values["home"] is None:
        raise ValueError(tr("В Windows не выбрана «Страна или регион».", "No “Country or region” is set in Windows."))
    import winreg
    name, _iso = country(values["home"])
    return audit.set_value(DEVICE, "DeviceRegion", winreg.REG_DWORD, values["home"],
                           tr(f"Регион устройства: {name}", f"Device region: {name}"), hive=audit.HKLM)


def check_region():
    values = read()
    if values["home"] is None and values["device"] is None:
        return []
    home_name, home_iso = country(values["home"])
    device_name, device_iso = country(values["device"])
    lines = []
    if values["home"] is not None:
        lines.append(tr(f"«Страна или регион»: {home_name}", f"“Country or region”: {home_name}"))
    if values["device"] is not None:
        lines.append(tr(f"Регион настройки устройства: {device_name}", f"Device setup region: {device_name}"))
    differ = values["device"] is not None and values["home"] is not None and values["device"] != values["home"]
    advice = tr("«Страну или регион» меняют в Параметрах → «Время и язык» → «Язык и регион». Регион настройки "
                "устройства Параметры не меняют: Яйцегейт может сделать его таким же, как «Страна или регион», — "
                "старое значение сохранится во вкладке «История». Программы увидят новое значение после перезапуска.",
                "Change “Country or region” in Settings → Time & language → Language & region. Settings can't change "
                "the device setup region: Yaytsegate can make it the same as “Country or region”, keeping the old "
                "value in History. Apps see the new value after a restart.")
    finding = audit.Finding(
        "telemetry.region", "telemetry", "low",
        tr("Windows сообщает программам страну", "Windows tells apps your country"),
        "; ".join(lines) + ".",
        tr("Программы и Microsoft Store читают эти настройки прямо с компьютера, без интернета, поэтому VPN их не "
           "скрывает. По ним можно понять, где ты на самом деле.",
           "Apps and the Microsoft Store read these settings straight from the computer, without the internet, so "
           "a VPN doesn't hide them. They can show where you really are."),
        advice, open_uri="ms-settings:regionformatting")
    if differ:
        finding.fix = align_device
        finding.fix_label = tr(f"Регион устройства: {home_name}", f"Device region: {home_name}")
    finding.entries = [audit.Entry(tr("Страна или регион", "Country or region"),
                                   f"{home_name} ({home_iso})" if home_iso else home_name or "—"),
                       audit.Entry(tr("Регион настройки устройства", "Device setup region"),
                                   f"{device_name} ({device_iso})" if device_iso else device_name or "—")]
    return [finding]
