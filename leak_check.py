"""What a site can learn about the user: the VPN's exit, time zone, WebRTC, QUIC and IPv6.

The exit address is asked only through the VPN (ipwho.is sees the VPN's address, never the user's).
Results are items (state, title, detail, fix): state is "ok", "warn" or "bad"; fix names an action
the window can offer ("guard" turns on the browser protection, "strict" opens Protection).
"""
from datetime import datetime
import json
import socket
from urllib.request import ProxyHandler, Request, build_opener

import automatic
from gate import ENV
from i18n import tr
import product

EXIT = ENV / "exit-info.json"
SERVICE = "https://ipwho.is/"


def exit_info(port, timeout=12):
    opener = build_opener(ProxyHandler({"http": f"http://127.0.0.1:{port}", "https": f"http://127.0.0.1:{port}"}))
    request = Request(SERVICE, headers={"User-Agent": product.APP_ID})
    with opener.open(request, timeout=timeout) as response:
        data = json.loads(response.read(64 * 1024))
    if not data.get("success", True):
        raise OSError(data.get("message") or "ipwho.is")
    zone = data.get("timezone") or {}
    return {"ip": data.get("ip", ""), "country": data.get("country", ""), "code": data.get("country_code", ""),
            "zone": zone.get("id", ""), "offset": zone.get("offset"),
            "city": data.get("city", ""), "lat": data.get("latitude"), "lon": data.get("longitude")}


def local_offset():
    return int(datetime.now().astimezone().utcoffset().total_seconds())


def ipv6_direct(timeout=2.5):
    """Whether this computer reaches the internet over IPv6 without the VPN."""
    for address in ("2606:4700:4700::1111", "2001:4860:4860::8888"):
        try:
            with socket.create_connection((address, 443), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def remember_exit(server_id, info):
    """Keep only what the site cards need: the server's country and time offset, no addresses."""
    try:
        data = automatic.read_json(EXIT) if EXIT.exists() else {}
    except (OSError, ValueError):
        data = {}
    data = data if isinstance(data, dict) else {}
    data[server_id] = {"country": info.get("country", ""), "offset": info.get("offset")}
    automatic.write_json(EXIT, data)


def known_exit(server_id):
    try:
        data = automatic.read_json(EXIT) if EXIT.exists() else {}
        return data.get(server_id) if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def zone_mismatch(offset):
    """Hours between the computer's clock and the server's country, or 0."""
    if not isinstance(offset, int):
        return 0
    return round(abs(local_offset() - offset) / 3600)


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
            if selected:
                remember_exit(selected, info)
            items.append(("ok", tr(f"Сайты видят: {info['country']}", f"Sites see: {info['country']}"),
                          tr(f"Они получают адрес VPN {info['ip']}, а не ваш.",
                             f"They get the VPN's address {info['ip']}, not yours."), None))
        except (OSError, ValueError) as error:
            items.append(("bad", tr("VPN не отвечает", "The VPN does not answer"), str(error), None))
    if info:
        hours = zone_mismatch(info.get("offset"))
        if hours:
            items.append(("warn", tr(f"Часовой пояс отличается на {hours} ч", f"The time zone differs by {hours} h"),
                          tr("По разнице сайт поймёт, что вы через VPN. Открывайте важные сайты из Яйцегейта: Chrome, "
                             "Edge и Brave покажут время страны VPN, а часы компьютера не изменятся. Firefox в "
                             "отдельном профиле показывает время UTC.",
                             "The difference tells a site you use a VPN. Open important sites from Yaytsegate: "
                             "Chrome, Edge and Brave show the VPN country's time and the computer's clock doesn't "
                             "change. Firefox in a separate profile shows UTC."),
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
