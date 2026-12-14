"""What an internet address says about the connection (spec item 17): country, network operator, AS number
and the kind of network (data centre, home provider, mobile operator…), with the source and its date.

Local facts (local_facts) need no network: the IP version, private / shared (CGNAT) / public range.

lookup() makes ONE HTTPS request to ipapi.is, and only when the user presses the button:
* through the VPN (port given): the service sees the VPN server's address — the user's own stays hidden;
* without the VPN: the service sees the user's real address. The window must say so before asking.
* lookup(address=...) asks about another address (for example the DNS resolver): the service sees that
  address and the address the request came from.
Nothing else is sent (User-Agent is the app's name). The answer is kept only in memory.

Why ipapi.is: one public service, HTTPS without a key, and it publishes how it decides the network kind
(company.type / asn.type from registry WHOIS data and its own hosting-range lists, is_datacenter,
is_mobile). Its other fields — "abuser" scores, VPN/proxy/Tor guesses — are deliberately dropped: this app
does not judge how "clean" an address is, nor guess who is behind it.
"""
from dataclasses import dataclass, field
import ipaddress
import json
import time
from urllib.parse import quote
from urllib.request import ProxyHandler, Request, build_opener

from i18n import tr
import product

SERVICE = "https://api.ipapi.is/"
SOURCE_NAME = "ipapi.is"
TIMEOUT = 12
LIMIT = 64 * 1024

KINDS = {
    "datacenter": ("дата-центр или хостинг", "data centre or hosting"),
    "isp": ("интернет-провайдер", "internet provider"),
    "mobile": ("мобильный оператор", "mobile operator"),
    "business": ("сеть организации", "an organisation's network"),
    "education": ("учебное заведение", "education network"),
    "government": ("государственная сеть", "government network"),
    "unknown": ("не определён", "unknown"),
}

KIND_EXPLAINED = {
    "datacenter": ("Адреса дата-центров принадлежат хостингу: так выглядят VPN-серверы, облака и сайты. Сайты "
                   "легко понимают, что пользователь пришёл не из дома.",
                   "Data-centre addresses belong to hosting: VPN servers, clouds and sites look like this. Sites "
                   "easily see the user is not coming from a home connection."),
    "isp": ("Адрес домашнего или офисного провайдера. Провайдер знает, какому договору он выдан.",
            "A home or office provider's address. The provider knows which contract it was given to."),
    "mobile": ("Адрес мобильного оператора. Обычно им одновременно пользуется много абонентов.",
               "A mobile operator's address. Usually many subscribers share it at once."),
    "business": ("Адрес сети компании или организации.", "An address of a company or organisation network."),
    "education": ("Адрес сети учебного заведения.", "An address of an education network."),
    "government": ("Адрес государственной сети.", "An address of a government network."),
    "unknown": ("Сервис не смог определить тип сети.", "The service could not tell the network kind."),
}


def explain_types():
    """Plain words about address types, for the help block next to the result."""
    return [
        (tr("Общий адрес", "Shared address"),
         tr("Одним адресом пользуются многие сразу (мобильный интернет, CGNAT провайдера, VPN). Сайт видит толпу, "
            "а не одного человека.", "Many people use one address at once (mobile internet, provider CGNAT, VPN). "
            "A site sees a crowd, not one person.")),
        (tr("Выделенный адрес", "Dedicated address"),
         tr("Адрес только у тебя. Удобно для доступа к своим сервисам, но всё, что с него делается, связывается "
            "между собой.", "The address is yours alone. Handy for reaching your own services, but everything done "
            "from it links together.")),
        (tr("Статический адрес", "Static address"),
         tr("Не меняется месяцами. Сайты могут узнавать тебя по нему между визитами.",
            "Does not change for months. Sites can recognise you by it between visits.")),
        (tr("Динамический адрес", "Dynamic address"),
         tr("Провайдер меняет его время от времени. Это не анонимность: провайдер помнит, кому и когда его выдал.",
            "The provider changes it from time to time. That is not anonymity: the provider remembers who had it "
            "and when.")),
        (tr("Адрес дата-центра", "Data-centre address"),
         tr("Принадлежит хостингу. Типичен для VPN и серверов; некоторые сайты чаще просят такие адреса пройти "
            "проверку.", "Belongs to hosting. Typical for VPNs and servers; some sites more often ask such "
                         "addresses to pass a check.")),
        (tr("Важно", "Note"),
         tr("Постоянный адрес не делает тебя анонимным, а смена адреса не прячет от сайтов, где ты вошёл в "
            "аккаунт. По одному адресу нельзя установить личность — но провайдер по запросу может.",
            "A fixed address does not make you anonymous, and changing it does not hide you from sites you are "
            "signed in to. One address does not identify a person — but the provider can on request.")),
    ]


@dataclass
class IpReport:
    ip: str
    version: int
    country: str = ""
    country_code: str = ""
    region: str = ""
    city: str = ""
    operator: str = ""           # the network operator (company that runs the address range)
    asn: str = ""                # "AS13335"
    asn_name: str = ""
    kind: str = "unknown"        # one of KINDS
    kind_source: str = ""        # which field of the source said so
    source: str = SOURCE_NAME
    checked_at: float = 0.0
    through_vpn: bool = False
    note: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def kind_text(self):
        return tr(*KINDS.get(self.kind, KINDS["unknown"]))

    @property
    def explanation(self):
        return tr(*KIND_EXPLAINED.get(self.kind, KIND_EXPLAINED["unknown"]))

    @property
    def freshness(self):
        when = time.strftime("%d.%m.%Y %H:%M", time.localtime(self.checked_at)) if self.checked_at else "?"
        return tr(f"Сведения {self.source} на {when}. Базы адресов обновляются раз в несколько дней и могут "
                  "ошибаться, особенно в городе.",
                  f"Data from {self.source} as of {when}. Address databases update every few days and can be "
                  "wrong, especially about the city.")


def local_facts(address):
    """What the address itself says, without asking anyone: {version, scope, text}."""
    try:
        parsed = ipaddress.ip_address(str(address).strip().strip("[]").split("%")[0])
    except ValueError:
        return {"version": 0, "scope": "invalid", "text": tr("Это не IP-адрес.", "This is not an IP address.")}
    if parsed.is_loopback:
        scope, text = "loopback", tr("Адрес этого же компьютера.", "This computer's own address.")
    elif parsed.version == 4 and parsed in ipaddress.ip_network("100.64.0.0/10"):
        scope, text = "cgnat", tr("Общий адрес провайдера (CGNAT): за ним много абонентов, наружу виден другой "
                                  "адрес.", "A provider's shared address (CGNAT): many subscribers behind it, "
                                            "another address is seen outside.")
    elif parsed.is_private or parsed.is_link_local:
        scope, text = "private", tr("Адрес внутри локальной сети, в интернете не виден.",
                                    "An address inside the local network, not seen on the internet.")
    elif parsed.is_global:
        scope, text = "public", tr("Публичный адрес: его видят сайты.", "A public address: sites see it.")
    else:
        scope, text = "reserved", tr("Служебный диапазон, в интернете не используется.",
                                     "A reserved range, not used on the internet.")
    return {"version": parsed.version, "scope": scope, "text": text}


def _kind(data):
    """(kind, which field said so). Order: explicit flags first, then the company type, then the AS type."""
    company = data.get("company") if isinstance(data.get("company"), dict) else {}
    asn = data.get("asn") if isinstance(data.get("asn"), dict) else {}
    if data.get("is_mobile") is True:
        return "mobile", "is_mobile"
    if data.get("is_datacenter") is True:
        return "datacenter", "is_datacenter"
    for name, source in ((company.get("type"), "company.type"), (asn.get("type"), "asn.type")):
        value = str(name or "").casefold()
        mapped = {"hosting": "datacenter", "isp": "isp", "business": "business", "education": "education",
                  "government": "government", "banking": "business"}.get(value)
        if mapped:
            return mapped, source
    return "unknown", ""


def parse(data, *, through_vpn=False, now=None):
    """IpReport from an ipapi.is answer. Raises ValueError when the answer is not about an address."""
    if not isinstance(data, dict) or not data.get("ip"):
        raise ValueError(tr("Сервис не вернул адрес.", "The service returned no address."))
    if data.get("error"):
        raise ValueError(str(data["error"]))
    ip = str(data["ip"])
    facts = local_facts(ip)
    location = data.get("location") if isinstance(data.get("location"), dict) else {}
    company = data.get("company") if isinstance(data.get("company"), dict) else {}
    asn = data.get("asn") if isinstance(data.get("asn"), dict) else {}
    datacenter = data.get("datacenter") if isinstance(data.get("datacenter"), dict) else {}
    kind, kind_source = _kind(data)
    number = asn.get("asn")
    return IpReport(
        ip=ip, version=facts["version"], country=str(location.get("country") or ""),
        country_code=str(location.get("country_code") or "").upper(), region=str(location.get("state") or ""),
        city=str(location.get("city") or ""),
        operator=str(company.get("name") or datacenter.get("datacenter") or asn.get("org") or ""),
        asn=f"AS{number}" if number else "", asn_name=str(asn.get("org") or asn.get("descr") or ""),
        kind=kind, kind_source=kind_source, checked_at=now or time.time(), through_vpn=through_vpn,
        note=facts["text"] if facts["scope"] != "public" else "")


def _opener(port):
    handlers = []
    if port:
        handlers.append(ProxyHandler({"http": f"http://127.0.0.1:{port}", "https": f"http://127.0.0.1:{port}"}))
    else:
        handlers.append(ProxyHandler({}))   # no system proxy either: "without the VPN" means direct
    return build_opener(*handlers)


def what_is_sent(port=None, address=None):
    """Plain words for the window, shown before the request."""
    via = tr("через VPN — сервис увидит адрес VPN-сервера, твой останется скрыт",
             "through the VPN — the service sees the VPN server's address, yours stays hidden") if port else \
        tr("напрямую — сервис увидит твой настоящий адрес", "directly — the service sees your real address")
    asked = tr(f" и спрошенный адрес {address}", f" and the address asked about, {address}") if address else ""
    return tr(f"Один запрос к {SOURCE_NAME} {via}. Он получит адрес, с которого пришёл запрос{asked}, и название "
              "программы. Ответ хранится только в памяти.",
              f"One request to {SOURCE_NAME} {via}. It gets the address the request came from{asked} and the app's "
              "name. The answer is kept in memory only.")


def lookup(port=None, address=None, *, opener=None, now=None):
    """Ask ipapi.is about the address this computer goes out with (through the VPN when port is given), or about
    `address`. Raises OSError / ValueError on failure. Call only on the user's explicit action."""
    url = SERVICE + (f"?q={quote(str(address))}" if address else "")
    request = Request(url, headers={"User-Agent": product.APP_ID, "Accept": "application/json"})
    with (opener or _opener(port)).open(request, timeout=TIMEOUT) as response:
        body = response.read(LIMIT + 1)
    if len(body) > LIMIT:
        raise ValueError(tr("Слишком большой ответ сервиса.", "The service's answer is too large."))
    return parse(json.loads(body.decode("utf-8")), through_vpn=bool(port) and not address, now=now)
