"""What a site can learn about the user: the VPN's exit, time zone, WebRTC, QUIC and IPv6.

The exit address is asked only through the VPN (ipwho.is sees the VPN's address, never the user's).
Results are items (state, title, detail, fix): state is "ok", "warn" or "bad"; fix names an action
the window can offer ("guard" turns on the browser protection, "strict" opens Protection).
"""
import ctypes
from http.client import HTTPException
import json
import socket
from urllib.request import ProxyHandler, Request, build_opener

import automatic
from gate import ENV
from i18n import tr
import product

EXIT = ENV / "exit-info.json"
SERVICE = "https://ipwho.is/"


SPARE = "https://www.cloudflare.com/cdn-cgi/trace"     # when ipwho.is is silent: the address and the country only


class NoAnswer(OSError):
    """No site answered through the VPN. The words are for the person, the cause goes to the log."""


def silent_text():
    return tr("Сайты не ответили через VPN. Подождите минуту и проверьте ещё раз. Если не поможет, выберите другой "
              "сервер.",
              "Sites didn't answer through the VPN. Wait a minute and check again. If that doesn't help, choose "
              "another server.")


def exit_info(port, timeout=12):
    """What sites see. One silent site says nothing about the VPN: ipwho.is gets a second try, then a spare site is
    asked (it knows no time zone: "offset" is None then). Raises NoAnswer when nobody answered."""
    opener = build_opener(ProxyHandler({"http": f"http://127.0.0.1:{port}", "https": f"http://127.0.0.1:{port}"}))
    causes = []
    for ask, wait in ((_full, min(timeout, 6)), (_full, min(timeout, 5)), (_spare, min(timeout, 6))):
        try:
            return ask(opener, wait)
        except (OSError, ValueError, HTTPException) as error:
            causes.append(error)
            if isinstance(getattr(error, "reason", error), ConnectionRefusedError):
                break               # nothing listens at the port: asking again changes nothing
    raise NoAnswer(silent_text()) from causes[0]


def _full(opener, timeout):
    request = Request(SERVICE, headers={"User-Agent": product.APP_ID})
    with opener.open(request, timeout=timeout) as response:
        data = json.loads(response.read(64 * 1024))
    if not data.get("success", True):
        raise OSError(data.get("message") or "ipwho.is")
    zone = data.get("timezone") or {}
    return {"ip": data.get("ip", ""), "country": data.get("country", ""), "code": data.get("country_code", ""),
            "zone": zone.get("id", ""), "offset": zone.get("offset"),
            "city": data.get("city", ""), "lat": data.get("latitude"), "lon": data.get("longitude")}


def _spare(opener, timeout):
    request = Request(SPARE, headers={"User-Agent": product.APP_ID})
    with opener.open(request, timeout=timeout) as response:
        rows = dict(line.split("=", 1) for line in response.read(8192).decode("utf-8", "replace").splitlines()
                    if "=" in line)
    if not rows.get("ip"):
        raise OSError("cloudflare.com")
    from PySide6.QtCore import QLocale
    code = rows.get("loc", "")
    place = QLocale.territoryToString(QLocale.codeToTerritory(code)) if code else ""
    return {"ip": rows["ip"], "country": place or code, "code": code, "zone": "", "offset": None,
            "city": "", "lat": None, "lon": None}


def about_vpn(row):
    """The row says that the VPN is off or silent: a matter of the connection, not a leak."""
    return row[0] == "bad" and row[1] in (tr("VPN не отвечает", "The VPN does not answer"),
                                          tr("VPN не подключён", "The VPN is not connected"))


def local_offset():
    """Read Windows directly. The C runtime may still use the zone from process startup."""
    class TimeZoneInformation(ctypes.Structure):
        _fields_ = [("bias", ctypes.c_long), ("standard_name", ctypes.c_wchar * 32),
                    ("standard_date", ctypes.c_ushort * 8), ("standard_bias", ctypes.c_long),
                    ("daylight_name", ctypes.c_wchar * 32), ("daylight_date", ctypes.c_ushort * 8),
                    ("daylight_bias", ctypes.c_long)]

    zone = TimeZoneInformation()
    state = ctypes.windll.kernel32.GetTimeZoneInformation(ctypes.byref(zone))
    if state not in (0, 1, 2):
        raise ctypes.WinError()
    extra = (0, zone.standard_bias, zone.daylight_bias)[state]
    return -(zone.bias + extra) * 60


def ipv6_direct(timeout=2.5):
    """Whether this computer reaches the internet over IPv6 without the VPN."""
    for address in ("2606:4700:4700::1111", "2001:4860:4860::8888"):
        try:
            with socket.create_connection((address, 443), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def evidence(route):
    import hashlib
    return hashlib.sha256(json.dumps(route).encode()).hexdigest()


def checked_exit(root, port, fetch=None, selected=None):
    """Observe the same selected core on both sides of the network request."""
    import gate
    import time
    before = gate.verified_route(root)
    if not before or before[-1] != port or (selected and selected != before[4]):
        raise OSError(tr("Прокси v2rayN не подтверждён.", "Unverified v2rayN proxy."))
    info = (fetch or exit_info)(port)
    if gate.verified_route(root) != before:
        raise OSError(tr("Профиль или маршрут изменился. Повторите проверку.",
                         "Profile or route changed. Check again."))
    if info.get("country"):
        automatic.write_json(EXIT, {before[4]: {"country": info["country"], "offset": info.get("offset"),
                             "at": time.time(), "route": evidence(before)}})
    return info


def known_exit(server_id, route=None):
    import time
    if not route or route[4] != server_id:
        return None
    try:
        record = automatic.read_json(EXIT)[server_id]
        if record["route"] == evidence(route) and 0 <= time.time() - record["at"] < 300:
            return record
    except (OSError, ValueError, TypeError, KeyError):
        pass
    return None


def zone_mismatch(offset):
    """Hours between the computer's clock and the server's country, or 0."""
    if not isinstance(offset, int):
        return 0
    hours = abs(local_offset() - offset) / 3600
    return int(hours) if hours.is_integer() else round(hours, 2)


def run(port, selected=None, *, strict=False, firewall=False, fetch=None):
    """fetch(port) -> exit info replaces the request to ipwho.is (leak_suite asks once and shares the answer)."""
    import privacy_guard
    items = []
    info = None
    if not port:
        items.append(("bad", tr("VPN не подключён", "The VPN is not connected"),
                      tr("Запустите программу VPN и выберите в ней сервер.", "Start the VPN app and choose a server in it."), None))
    else:
        try:
            info = (fetch or exit_info)(port)
            items.append(("ok", tr(f"Выход через прокси: {info['country']}", f"Proxy exit: {info['country']}"),
                          tr("Адрес при проверке через прокси: ", "Address observed through the proxy: ") + info["ip"], None))
        except (OSError, ValueError) as error:
            import diagnostics
            diagnostics.log("leak check", f"exit: {type(error.__cause__ or error).__name__}")
            items.append(("bad", tr("VPN не отвечает", "The VPN does not answer"), silent_text(), None))
    import clock
    preview = clock.refresh_preview((info or {}).get("zone", ""))
    if info and info.get("offset") is None:
        items.append(("ok", tr("Часовой пояс пока не проверен", "The time zone isn't checked yet"),
                      tr("Сайт, который его знает, не ответил. Проверьте позже.",
                         "The site that knows it didn't answer. Check later."), None))
    elif info:
        hours = zone_mismatch(info.get("offset"))
        if hours and preview:
            items.append(("ok", tr(f"Вы оставили местное время · разница с VPN {hours} ч",
                                   f"You kept local time · VPN difference {hours} h"),
                          tr("Сайты могут видеть местный часовой пояс.", "Sites may see the local time zone."), None))
        elif hours:
            items.append(("warn", tr(f"Часовой пояс отличается на {hours} ч", f"The time zone differs by {hours} h"),
                          tr("Смещение Windows отличается от смещения выхода VPN. Смена пояса затронет все "
                             "программы, включая календарь. Если это ожидаемо, можно оставить как есть.",
                             "Windows and the VPN exit have different UTC offsets. Changing the zone affects "
                             "all programs including your calendar. You can keep the current zone."),
                          "zone:" + info["zone"] if info.get("zone") else None))
        else:
            items.append(("ok", tr("Часовой пояс совпадает со страной VPN", "The time zone matches the VPN country"),
                          "", None))
    guards = privacy_guard.guard_status()
    if not guards or not all(guards.values()):
        items.append(("warn", tr("Проверьте защиту браузеров", "Review browser protection"),
                      tr("Через звонки в браузере сайт может узнать ваш настоящий адрес. Включите «Браузер не выдаёт "
                         "адрес».",
                         "A site may learn your real address through browser calls. Turn on “The browser doesn't "
                         "give away your address”."), "guard"))
    else:
        items.append(("ok", tr("Браузеры настроены", "Browsers are set up"),
                      tr("Звонкам в браузере разрешён только VPN. Яйцегейт проверил настройки, но сами звонки не "
                         "проверял.",
                         "Browser calls may only use the VPN. Yaytsegate checked the settings, not the calls "
                         "themselves."), None))
    if not guards or not all(guards.values()):
        items.append(("warn", tr("Проверьте доступ к местоположению", "Review location access"),
                      tr("Если разрешить сайту узнать место, браузер найдёт его по Wi-Fi. VPN от этого не защищает.",
                         "If you let a site see your location, the browser finds it by Wi-Fi. The VPN doesn't "
                         "protect from that."), "guard"))
    if privacy_guard.windows_status():
        items.append(("ok", tr("Windows не рассказывает о вас лишнего", "Windows doesn't tell extra things about you"),
                      tr("Программы не получают рекламный номер и место, а сайты не видят список языков.",
                         "Programs don't get the advertising ID and location, and sites don't see the language list."), None))
    else:
        items.append(("warn", tr("Windows рассказывает о вас лишнее", "Windows tells extra things about you"),
                      tr("Программы получают рекламный номер и место, а сайты видят список ваших языков.",
                         "Programs get the advertising ID and your location, and sites see your language list."), "windows"))
    if ipv6_direct():
        if strict and firewall:
            items.append(("ok", tr("Приложениям из списка путь мимо VPN закрыт", "Apps on the list can't go around "
                                                                                   "the VPN"),
                          tr("У компьютера есть второй адрес, IPv6. Приложениям из списка он закрыт. Остальные "
                             "программы не проверялись.",
                             "The computer has a second address, IPv6. It's closed to apps on the list. Other "
                             "programs weren't checked."), None))
        else:
            items.append(("warn", tr("У компьютера есть второй адрес, IPv6", "The computer has a second address, IPv6"),
                          tr("Через него программы могут выйти мимо VPN. Если включён TUN, скорее всего, и этот "
                             "адрес идёт через него.",
                             "Programs may use it to go around the VPN. If TUN is on, this address most likely goes "
                             "through it too."), "strict"))
    else:
        items.append(("ok", tr("Нет ответа по IPv6", "No response over IPv6"),
                      tr("Проверены два адреса.", "Two addresses were tested."), None))
    # DNS traffic is tested separately in leak_suite.part_dns. Neither a live adapter nor the
    # strict-mode preference proves that a particular resolver handled the requests.
    import firewall as fw
    if not strict and not fw.tun_up():
        items.append(("warn", tr("Провайдер может видеть названия сайтов", "Your provider may see site names"),
                      tr("Чтобы открыть сайт, программа спрашивает его адрес. Без kill switch для сайтов некоторые "
                         "спрашивают у провайдера.",
                         "To open a site, a program asks for its address. Without the kill switch for sites some ask your "
                         "provider."), "strict"))
    return items
