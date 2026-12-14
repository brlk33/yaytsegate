"""What a program's connections are for (spec item 18), from local lists only. No HTTPS interception.

classify(host, address) gives a Destination: a category, how sure that is, why, and where the knowledge
comes from. A host name, an address or how often it is used never PROVE a purpose: one domain can serve
several functions, and most connections stay "unknown". Confidence levels:
* "fact"   — the address itself says it (this computer, the local network);
* "listed" — the name is on a list: the built-in table below (taken from the vendors' own published
             endpoint lists, named in `source`), or the tracker lists (Yaytsegate's short list and HaGeZi's);
* "name"   — only the words in the name hint at it (for example "telemetry"), not verified;
* "none"   — nothing is known.

Data for the classifier comes from app_monitor (Endpoint: host from Windows' DNS cache, address) and the
lists already in the project (privacy_guard.is_tracker → filter_lists). Nothing is downloaded here.
"""
from dataclasses import dataclass
import re

from i18n import tr
import net_checks

CATEGORIES = {
    "core": ("основная функция программы", "the program's main function"),
    "auth": ("вход и авторизация", "sign-in and authorization"),
    "licensing": ("проверка лицензии", "licence check"),
    "updates": ("обновления", "updates"),
    "security_updates": ("обновления защиты", "security updates"),
    "sync": ("облачная синхронизация", "cloud sync"),
    "diagnostics": ("диагностика и отчёты о сбоях", "diagnostics and crash reports"),
    "telemetry": ("необязательная телеметрия", "optional telemetry"),
    "ads_tracking": ("реклама и отслеживание", "ads and tracking"),
    "cdn": ("сеть доставки контента (CDN)", "content delivery network (CDN)"),
    "vendor": ("сервер разработчика программы", "the program developer's server"),
    "local": ("этот компьютер или локальная сеть", "this computer or the local network"),
    "unknown": ("назначение неизвестно", "purpose unknown"),
}

CONFIDENCE = {
    "fact": ("точно: видно по адресу", "certain: the address shows it"),
    "listed": ("по списку", "from a list"),
    "name": ("предположение по имени, не проверено", "a guess from the name, not verified"),
    "none": ("нет сведений", "nothing known"),
}

# What blocking a category may break — shown before the user restricts anything.
CONSEQUENCES = {
    "core": ("Программа может перестать работать.", "The program may stop working."),
    "auth": ("Не получится войти в аккаунт, уже открытый сеанс может закончиться.",
             "You will not be able to sign in; an open session may end."),
    "licensing": ("Программа может решить, что лицензии нет, и ограничить функции или перестать запускаться.",
                  "The program may decide it has no licence and limit features or stop starting."),
    "updates": ("Программа перестанет обновляться — со временем в ней останутся известные уязвимости.",
                "The program stops updating — over time known vulnerabilities stay in it."),
    "security_updates": ("Не придут обновления защиты: компьютер станет уязвимее. Не рекомендуется.",
                         "Security updates stop arriving: the computer becomes more vulnerable. Not recommended."),
    "sync": ("Данные перестанут сохраняться в облаке и появляться на других устройствах; локальные копии "
             "останутся.", "Data stops saving to the cloud and reaching other devices; local copies stay."),
    "diagnostics": ("Разработчик не получит отчёты о сбоях. На работу программы обычно не влияет.",
                    "The developer gets no crash reports. Usually no effect on the program."),
    "telemetry": ("Обычно ни на что не влияет: это сбор статистики использования.",
                  "Usually no effect: this is usage statistics."),
    "ads_tracking": ("Обычно ни на что не влияет; иногда в программе пропадает реклама или часть страницы.",
                     "Usually no effect; sometimes ads or part of a page disappear in the program."),
    "cdn": ("Через CDN приходят файлы, страницы и обновления многих компаний — может сломаться что угодно.",
            "Files, pages and updates of many companies come through a CDN — anything may break."),
    "vendor": ("Сервер разработчика может отвечать за вход, лицензию, обновления и основную работу — "
               "последствия заранее не известны.",
               "The developer's server may handle sign-in, licence, updates and the main work — the effect is not "
               "known in advance."),
    "local": ("Пропадёт связь с устройствами дома (принтер, роутер, другие компьютеры) или между частями самой "
              "программы.", "Contact with home devices (printer, router, other computers) or between parts of the "
                            "program itself is lost."),
    "unknown": ("Назначение неизвестно — может сломаться что угодно, от входа до основной работы.",
                "The purpose is unknown — anything from sign-in to the main work may break."),
}

MS_ENDPOINTS = "Microsoft: «Manage connection endpoints for Windows 11» (learn.microsoft.com)"
GOOGLE_DOC = "Google: «Chrome Enterprise network settings» (support.google.com)"

# (domain suffix, category, vendor, source). Longest suffix wins. Only well-documented endpoints.
KNOWN = [
    ("windowsupdate.com", "updates", "Microsoft", MS_ENDPOINTS),
    ("update.microsoft.com", "updates", "Microsoft", MS_ENDPOINTS),
    ("delivery.mp.microsoft.com", "updates", "Microsoft", MS_ENDPOINTS),
    ("dl.delivery.mp.microsoft.com", "updates", "Microsoft", MS_ENDPOINTS),
    ("definitionupdates.microsoft.com", "security_updates", "Microsoft", MS_ENDPOINTS),
    ("wdcp.microsoft.com", "security_updates", "Microsoft Defender", MS_ENDPOINTS),
    ("wdcpalt.microsoft.com", "security_updates", "Microsoft Defender", MS_ENDPOINTS),
    ("smartscreen.microsoft.com", "security_updates", "Microsoft Defender", MS_ENDPOINTS),
    ("smartscreen-prod.microsoft.com", "security_updates", "Microsoft Defender", MS_ENDPOINTS),
    ("ctldl.windowsupdate.com", "security_updates", "Microsoft", MS_ENDPOINTS),
    ("login.microsoftonline.com", "auth", "Microsoft", MS_ENDPOINTS),
    ("login.live.com", "auth", "Microsoft", MS_ENDPOINTS),
    ("licensing.mp.microsoft.com", "licensing", "Microsoft", MS_ENDPOINTS),
    ("activation-v2.sls.microsoft.com", "licensing", "Microsoft", MS_ENDPOINTS),
    ("validation-v2.sls.microsoft.com", "licensing", "Microsoft", MS_ENDPOINTS),
    ("v10.events.data.microsoft.com", "telemetry", "Microsoft", MS_ENDPOINTS),
    ("v20.events.data.microsoft.com", "telemetry", "Microsoft", MS_ENDPOINTS),
    ("events.data.microsoft.com", "telemetry", "Microsoft", MS_ENDPOINTS),
    ("watson.telemetry.microsoft.com", "diagnostics", "Microsoft", MS_ENDPOINTS),
    ("watson.microsoft.com", "diagnostics", "Microsoft", MS_ENDPOINTS),
    ("onedrive.live.com", "sync", "Microsoft", MS_ENDPOINTS),
    ("storage.live.com", "sync", "Microsoft", MS_ENDPOINTS),
    ("accounts.google.com", "auth", "Google", GOOGLE_DOC),
    ("oauth2.googleapis.com", "auth", "Google", GOOGLE_DOC),
    ("update.googleapis.com", "updates", "Google", GOOGLE_DOC),
    ("dl.google.com", "updates", "Google", GOOGLE_DOC),
    ("clients2.google.com", "updates", "Google", GOOGLE_DOC),
    ("safebrowsing.googleapis.com", "security_updates", "Google", GOOGLE_DOC),
    ("drive.google.com", "sync", "Google", GOOGLE_DOC),
    ("appleid.apple.com", "auth", "Apple", "Apple: «Use Apple products on enterprise networks» (support.apple.com)"),
    ("aus5.mozilla.org", "updates", "Mozilla", "Mozilla: «Firefox network connections» (support.mozilla.org)"),
    ("incoming.telemetry.mozilla.org", "telemetry", "Mozilla",
     "Mozilla: «Firefox network connections» (support.mozilla.org)"),
    ("crash-reports.mozilla.com", "diagnostics", "Mozilla",
     "Mozilla: «Firefox network connections» (support.mozilla.org)"),
    ("shavar.services.mozilla.com", "security_updates", "Mozilla",
     "Mozilla: «Firefox network connections» (support.mozilla.org)"),
    ("sentry.io", "diagnostics", "Sentry", "sentry.io: сервис отчётов об ошибках"),
    ("bugsnag.com", "diagnostics", "Bugsnag", "bugsnag.com: сервис отчётов об ошибках"),
]

# Content delivery networks: they carry many companies' traffic, so the owner of the content is unknown.
CDN = ("akamai.net", "akamaiedge.net", "akamaized.net", "akamaihd.net", "edgekey.net", "edgesuite.net",
       "cloudfront.net", "fastly.net", "fastlylb.net", "cdn77.org", "azureedge.net", "azurefd.net", "msecnd.net",
       "b-cdn.net", "llnwd.net", "edgecastcdn.net", "footprint.net", "jsdelivr.net", "unpkg.com", "kxcdn.com",
       "stackpathdns.com", "cdn.cloudflare.net", "gvt1.com", "gvt2.com", "1e100.net", "cachefly.net",
       "cdnjs.cloudflare.com", "ytimg.com", "fbcdn.net", "steamcontent.com", "githubusercontent.com")

# Publisher words -> the vendor's own domains (for "vendor"). The name match below covers the rest.
VENDOR_DOMAINS = {
    "microsoft": ("microsoft.com", "windows.com", "live.com", "office.com", "office.net", "msn.com", "bing.com",
                  "skype.com", "azure.com", "msedge.net", "microsoftonline.com", "xbox.com"),
    "google": ("google.com", "googleapis.com", "gstatic.com", "youtube.com", "googleusercontent.com"),
    "mozilla": ("mozilla.org", "mozilla.com", "mozilla.net", "firefox.com"),
    "adobe": ("adobe.com", "adobe.io", "adobelogin.com", "typekit.net"),
    "valve": ("steampowered.com", "steamcommunity.com", "steamstatic.com", "valvesoftware.com"),
    "yandex": ("yandex.ru", "yandex.net", "yandex.com", "ya.ru"),
    "telegram": ("telegram.org", "t.me"),
    "discord": ("discord.com", "discord.gg", "discordapp.com", "discordapp.net"),
    "zoom": ("zoom.us", "zoom.com"),
    "apple": ("apple.com", "icloud.com", "mzstatic.com"),
    "jetbrains": ("jetbrains.com", "jetbrains.space", "intellij.net"),
    "brave": ("brave.com", "bravesoftware.com"),
}

GENERIC_WORDS = {"inc", "llc", "ltd", "corporation", "corp", "software", "gmbh", "s", "r", "o", "the", "company",
                 "co", "limited", "technologies", "studio", "studios", "games", "systems", "foundation", "group"}
TELEMETRY_WORDS = re.compile(r"telemetry|analytic|metrics?\b|statistic|appcenter|segment\.io|mixpanel|amplitude|"
                             r"app-measurement|clarity\.ms|hotjar|beacon|vortex", re.I)
DIAGNOSTIC_WORDS = re.compile(r"crash|sentry|bugsnag|watson|errors?\.|diagnostic", re.I)
UPDATE_WORDS = re.compile(r"(^|[.-])(update|updates|updater|autoupdate|upgrade|download)s?[.-]", re.I)
AUTH_WORDS = re.compile(r"(^|[.-])(login|auth|oauth|sso|accounts?|signin|id)[.-]", re.I)


@dataclass
class Destination:
    host: str
    address: str
    category: str
    confidence: str
    reason: str
    source: str = ""
    vendor: str = ""

    @property
    def category_text(self):
        return tr(*CATEGORIES[self.category])

    @property
    def confidence_text(self):
        return tr(*CONFIDENCE[self.confidence])

    @property
    def consequence(self):
        return tr(*CONSEQUENCES[self.category])


def company(host):
    import app_monitor
    return app_monitor.company(host)


def _suffix(host, suffix):
    return host == suffix or host.endswith("." + suffix)


def vendor_domains(publishers):
    """The developer's own domains from the app's publisher names (app_cleanup.App.publisher)."""
    domains, words = set(), set()
    for publisher in publishers or ():
        for word in re.findall(r"[a-z0-9]+", str(publisher).casefold()):
            if word in VENDOR_DOMAINS:
                domains.update(VENDOR_DOMAINS[word])
            if len(word) >= 4 and word not in GENERIC_WORDS:
                words.add(word)
    return domains, words


def classify(host, address="", *, publishers=(), tracker=None):
    """A Destination for one connection. publishers: the app's publisher names, to spot its developer's own
    servers. tracker: is_tracker(host) override (tests)."""
    host = (host or "").casefold().strip(".")
    if address and net_checks.is_local(address):
        return Destination(host, address, "local", "fact",
                           tr("Адрес в локальной сети или на этом компьютере.", "The address is local."))
    if not host:
        return Destination(host, address, "unknown", "none",
                           tr("Имени нет в DNS-кэше Windows: по одному адресу назначение не определить.",
                              "The name is not in Windows' DNS cache: one address does not tell the purpose."))
    best = None
    for suffix, category, vendor, source in KNOWN:
        if _suffix(host, suffix) and (best is None or len(suffix) > len(best[0])):
            best = (suffix, category, vendor, source)
    if best:
        return Destination(host, address, best[1], "listed",
                           tr(f"Адрес {best[0]} указан разработчиком ({best[2]}) в списке своих серверов.",
                              f"{best[0]} is listed by its developer ({best[2]}) among its servers."),
                           best[3], best[2])
    if tracker is None:
        import privacy_guard
        tracker = privacy_guard.is_tracker
    if tracker(host):
        return Destination(host, address, "ads_tracking", "listed",
                           tr("Имя есть в списке рекламы и трекеров. Такие списки иногда задевают домены с "
                              "несколькими функциями.", "The name is on the ads and trackers list. Such lists "
                                                        "sometimes catch domains with several functions."),
                           tr("встроенный список Яйцегейта и список HaGeZi (если скачан)",
                              "Yaytsegate's built-in list and HaGeZi's list (if downloaded)"))
    domains, words = vendor_domains(publishers)
    own = company(host)
    if any(_suffix(host, domain) for domain in domains) or (own and own.split(".")[0] in words):
        hint = _hint(host)
        return Destination(host, address, "vendor", "listed" if any(_suffix(host, d) for d in domains) else "name",
                           tr(f"Сервер разработчика ({own}). Чем именно он занят, снаружи не видно",
                              f"The developer's server ({own}). What it does is not visible from outside")
                           + (tr(f"; по имени похоже на «{tr(*CATEGORIES[hint])}»",
                                 f"; by the name it looks like “{tr(*CATEGORIES[hint])}”") if hint else "") + ".",
                           tr("издатель программы", "the program's publisher"), own)
    if any(_suffix(host, suffix) for suffix in CDN):
        return Destination(host, address, "cdn", "listed",
                           tr("Сеть доставки контента: через неё работают многие компании, чьи это данные — "
                              "не видно.", "A content delivery network: many companies use it, whose data it is "
                                           "is not visible."), tr("встроенный список CDN", "built-in CDN list"))
    hint = _hint(host)
    if hint:
        return Destination(host, address, hint, "name",
                           tr("Только по словам в имени; назначение не проверено.",
                              "Only by words in the name; the purpose is not verified."))
    return Destination(host, address, "unknown", "none",
                       tr("Адреса нет в списках. Трафик зашифрован, назначение не видно.",
                          "The address is on no list. Traffic is encrypted, the purpose is not visible."))


def _hint(host):
    for pattern, category in ((DIAGNOSTIC_WORDS, "diagnostics"), (TELEMETRY_WORDS, "telemetry"),
                              (UPDATE_WORDS, "updates"), (AUTH_WORDS, "auth")):
        if pattern.search(host):
            return category
    return ""


def classify_endpoints(endpoints, publishers=(), tracker=None):
    """[(endpoint, Destination)] for app_monitor.Endpoint objects (or anything with .host and .address)."""
    return [(item, classify(getattr(item, "host", ""), getattr(item, "address", ""), publishers=publishers,
                            tracker=tracker)) for item in endpoints]


def classify_monitor(monitor, tracker=None):
    """Classify everything an app_monitor.Monitor has seen, using the watched app's publishers."""
    publishers = [getattr(app, "publisher", "") for app in getattr(monitor.group, "apps", []) or []]
    return classify_endpoints(list(monitor.endpoints.values()), publishers, tracker)


def summary(pairs):
    """{category: count} for a list of (endpoint, Destination)."""
    found = {}
    for _endpoint, destination in pairs:
        found[destination.category] = found.get(destination.category, 0) + 1
    return found
