"""Check a link before opening it (spec item 70). Entirely local: the link is not visited, not looked up anywhere
and not written to disk or the log.

Signals: a link that runs code or opens a local file, text before "@" that pretends to be the site, a bare or
disguised IP address, international (punycode) names with mixed alphabets, names that imitate well-known sites,
link shorteners, redirects to another site inside the parameters, secrets in the parameters, unusual ports and
domain endings. No signal does not mean the link is safe: new phishing sites look ordinary. risk_check.py covers
the other kind of risk — a rule site loading while the clock gives away the VPN.
"""
from dataclasses import dataclass, field
import ipaddress
import re
from urllib.parse import parse_qsl, unquote, urlsplit

from i18n import tr
from privacy_audit import ATTENTION, CHECKED, PROBLEM

HIGH, MEDIUM, LOW = "high", "medium", "low"
NOTE = tr("Проверка идёт только по самой ссылке, без её открытия. Если признаков нет, это не гарантия: новые "
          "поддельные сайты выглядят обычно. Вводи пароли только на сайтах, которые открыл сам.",
          "Only the link itself is examined; it is not opened. No signs is not a guarantee: new fake sites look "
          "ordinary. Enter passwords only on sites you opened yourself.")

BRANDS = {
    "google": ("google.com", "google.ru", "googleapis.com", "googleusercontent.com", "googlevideo.com"),
    "youtube": ("youtube.com", "youtu.be", "youtube-nocookie.com"), "gmail": ("gmail.com", "google.com"),
    "apple": ("apple.com",), "icloud": ("icloud.com", "apple.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "microsoftonline.com"),
    "outlook": ("outlook.com", "live.com", "office.com"),
    "paypal": ("paypal.com",), "amazon": ("amazon.com",), "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",), "whatsapp": ("whatsapp.com", "whatsapp.net"),
    "telegram": ("telegram.org", "t.me"), "yandex": ("yandex.ru", "ya.ru", "yandex.com"),
    "sberbank": ("sberbank.ru", "sber.ru"), "gosuslugi": ("gosuslugi.ru",), "tinkoff": ("tinkoff.ru", "tbank.ru"),
    "alfabank": ("alfabank.ru",), "wildberries": ("wildberries.ru", "wb.ru"), "avito": ("avito.ru",),
    "ozon": ("ozon.ru",), "vkontakte": ("vk.com",), "steamcommunity": ("steamcommunity.com",),
    "steampowered": ("steampowered.com",), "github": ("github.com",), "binance": ("binance.com",),
    "coinbase": ("coinbase.com",), "netflix": ("netflix.com",), "linkedin": ("linkedin.com",),
    "twitter": ("twitter.com", "x.com"), "discord": ("discord.com", "discord.gg"), "roblox": ("roblox.com",),
    "epicgames": ("epicgames.com",), "dropbox": ("dropbox.com",), "mailru": ("mail.ru",),
}
SHORTENERS = {"bit.ly", "t.co", "goo.gl", "tinyurl.com", "clck.ru", "cutt.ly", "is.gd", "ow.ly", "rb.gy", "t.ly",
              "shorturl.at", "vk.cc", "buff.ly", "rebrand.ly", "s.id", "tiny.cc", "v.gd", "qps.ru", "u.to",
              "lnkd.in", "bitly.com", "short.io", "tg.pn"}
FILE_TLDS = {"zip", "mov"}
ABUSED_TLDS = {"top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga", "work", "support", "rest", "cam",
               "loan", "men", "kim", "monster", "cyou", "icu", "sbs", "buzz"}
MULTI_SUFFIX = {"co.uk", "org.uk", "com.au", "co.jp", "com.br", "com.tr", "co.kr", "com.cn", "com.ru", "org.ru",
                "net.ru", "msk.ru", "spb.ru", "com.ua", "co.in", "com.mx", "co.za"}
REDIRECT_KEYS = {"url", "u", "redirect", "redirect_uri", "redirect_url", "redir", "next", "return", "returnurl",
                 "return_to", "returnto", "goto", "go", "dest", "destination", "target", "continue", "to", "out",
                 "link", "r", "q"}
SECRET_KEYS = re.compile(r"^(access_?token|id_?token|refresh_?token|token|auth|authorization|api_?key|apikey|key|"
                         r"secret|password|passwd|pass|pwd|session|sessionid|sid|code|otp|signature|sig|"
                         r"x-amz-signature|jwt|ticket)$", re.I)
CODE_SCHEMES = {"javascript", "data", "vbscript", "file", "ms-msdt", "search-ms", "ms-officecmd"}
# letters from other alphabets that look like Latin ones
CONFUSABLE = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "к": "k",
                            "м": "m", "т": "t", "н": "h", "в": "b", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
                            "ɡ": "g", "ӏ": "l", "ԛ": "q", "ԝ": "w", "ο": "o", "α": "a", "ν": "v", "ρ": "p",
                            "τ": "t", "ε": "e", "ι": "i", "κ": "k", "υ": "u", "0": "o", "1": "l", "ı": "i",
                            "ё": "e", "з": "3"})


@dataclass
class Signal:
    code: str
    level: str
    text: str


@dataclass
class LinkReport:
    shown: str                    # the link with parameter values and secret-looking path parts hidden
    host: str = ""                # as typed (punycode when the link used it)
    readable_host: str = ""       # international names decoded
    site: str = ""                # registrable domain, e.g. example.co.uk
    signals: list = field(default_factory=list)

    @property
    def state(self):
        """privacy_audit state: a problem, needs attention, or checked with no signs (which is not a guarantee)."""
        if any(signal.level == HIGH for signal in self.signals):
            return PROBLEM
        if self.signals:
            return ATTENTION
        return CHECKED


def skeleton(text):
    """What a label looks like to the eye: lookalike letters folded to Latin, rn -> m, vv -> w."""
    return text.casefold().translate(CONFUSABLE).replace("rn", "m").replace("vv", "w")


def distance(a, b, limit=3):
    """Levenshtein distance, cut off above `limit`."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (char_a != char_b)))
        previous = current
    return previous[-1]


def scripts(label):
    found = set()
    for char in label:
        if "a" <= char <= "z":
            found.add("latin")
        elif "Ѐ" <= char <= "ӿ":
            found.add("cyrillic")
        elif "Ͱ" <= char <= "Ͽ":
            found.add("greek")
        elif ord(char) > 127 and char.isalpha():
            found.add("other")
    return found


def decode_label(label):
    if label.startswith("xn--"):
        try:
            return label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError):
            return label
    return label


def registrable(host):
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_SUFFIX:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def ip_host(host):
    """An ipaddress object for dotted, bracketed, decimal (3232235777), hex (0x7f.0.0.1) or octal hosts; else None."""
    text = host.strip("[]")
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        pass
    parts = text.split(".")
    if not 1 <= len(parts) <= 4 or not all(re.fullmatch(r"0x[0-9a-f]+|0[0-7]*|[1-9]\d*", part, re.I) for part in parts):
        return None
    try:
        numbers = [int(part, 16) if part.lower().startswith("0x") else int(part, 8) if part.startswith("0") and
                   len(part) > 1 else int(part) for part in parts]
    except ValueError:
        return None
    value = 0                     # like inet_aton: leading parts are bytes, the last one fills the rest
    for index, number in enumerate(numbers[:-1]):
        if number > 255:
            return None
        value += number << (8 * (3 - index))
    if numbers[-1] >= 256 ** (5 - len(numbers)):
        return None
    return ipaddress.ip_address(value + numbers[-1])


def mask_path(path):
    parts = []
    for part in path.split("/"):
        long_token = len(part) >= 20 and re.search(r"\d", part) and re.search(r"[A-Za-z]", part) and \
            re.fullmatch(r"[\w\-.~%=+]+", part)
        parts.append("•••" if long_token else part)
    return "/".join(parts)


def masked(url):
    """The link safe to show or log: no user:password, parameter values and token-like path parts hidden."""
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return "•••"
    query = "&".join(f"{key}=•••" for key, _value in parse_qsl(parts.query, keep_blank_values=True))
    shown = f"{parts.scheme}://{host}{port}{mask_path(parts.path)}"
    return shown + (f"?{query}" if query else "") + ("#•••" if parts.fragment else "")


def brand_signals(readable, site, signals):
    """Signals for names that imitate a well-known site. The site itself and its own domains are left alone."""
    if any(site in official for official in BRANDS.values()):
        return
    readable_site = registrable(readable)
    site_label = skeleton(readable_site.split(".")[0])
    subdomains = [skeleton(part) for part in re.split(r"[-.]", readable[:-len(readable_site)].rstrip("."))]
    for brand, official in BRANDS.items():
        if site_label == brand:            # only lookalike letters differ: paypa1.com, аррle.com
            signals.append(Signal("lookalike", HIGH, tr(
                f"Имя сайта подделано под {official[0]} похожими буквами. На самом деле это {readable_site}.",
                f"The name imitates {official[0]} with lookalike letters. It is really {readable_site}.")))
        elif brand in subdomains:          # paypal.com.secure-login.ru
            signals.append(Signal("brand", HIGH, tr(
                f"Адрес начинается с «{brand}», но сайт — {readable_site}, а не {official[0]}.",
                f"The address starts with “{brand}” but the site is {readable_site}, not {official[0]}.")))
        elif len(brand) >= 6 and distance(site_label, brand) <= (2 if len(brand) >= 9 else 1):
            signals.append(Signal("similar", MEDIUM, tr(f"Имя сайта похоже на {official[0]}, но это другой сайт: "
                                                        f"{readable_site}.", f"The name resembles {official[0]} but it is "
                                                                    f"another site: {readable_site}.")))
        elif len(brand) >= 6 and brand in site_label:
            signals.append(Signal("contains", MEDIUM, tr(f"В имени сайта есть «{brand}», но он не принадлежит "
                                                         f"{official[0]}: {readable_site}.", f"The site name contains "
                                                                                    f"“{brand}” but it is not "
                                                                                    f"{official[0]}: {readable_site}.")))
        else:
            continue
        return


def check_url(text):
    """LinkReport for one link typed or pasted by the person. Never opens it."""
    raw = str(text or "").strip()
    signals = []
    if not raw:
        return LinkReport("", signals=[Signal("empty", LOW, tr("Ссылка пустая.", "The link is empty."))])
    scheme_match = re.match(r"^([a-z][a-z0-9+.-]*):", raw, re.I)
    scheme = scheme_match.group(1).lower() if scheme_match else ""
    if scheme in CODE_SCHEMES:
        return LinkReport(scheme + ":•••", signals=[Signal("scheme", HIGH, tr(
            f"Ссылка «{scheme}:» не открывает сайт, а запускает код или открывает файл на компьютере.",
            f"A “{scheme}:” link does not open a site; it runs code or opens a file on the computer."))])
    if not raw.lower().startswith(("http://", "https://")) and "://" not in raw:
        raw = "http://" + raw if not scheme or "." in scheme else raw
        implied = True
    else:
        implied = False
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
    except ValueError:
        return LinkReport("•••", signals=[Signal("broken", MEDIUM, tr("Ссылка составлена неправильно.",
                                                                    "The link is malformed."))])
    if parts.scheme not in ("http", "https"):
        return LinkReport(masked(raw), host, signals=[Signal("scheme", LOW, tr(
            f"Ссылка открывает не сайт, а программу ({parts.scheme}:).",
            f"The link opens a program, not a site ({parts.scheme}:)."))])
    if not host:
        return LinkReport(masked(raw), signals=[Signal("broken", MEDIUM, tr("В ссылке нет адреса сайта.",
                                                                          "The link has no site address."))])
    shown = masked(raw)
    if not host.isascii():
        try:
            typed, host = host, host.encode("idna").decode("ascii")
            shown = shown.replace(typed, host, 1)   # show the real (punycode) name, not the lookalike letters
        except UnicodeError:
            pass
    readable = ".".join(decode_label(label) for label in host.split("."))
    report = LinkReport(shown, host, readable, "", signals)

    if parts.username or parts.password or "@" in parts.netloc:
        signals.append(Signal("userinfo", HIGH, tr(f"Текст до «@» — не адрес сайта. На самом деле откроется {readable}.",
                                                   f"The text before “@” is not the site. It actually opens "
                                                   f"{readable}.")))
    address = ip_host(host)
    if address is not None:
        report.site = str(address)
        if address.is_private or address.is_loopback or address.is_link_local:
            signals.append(Signal("ip_local", LOW, tr("Ссылка ведёт на устройство в локальной сети или на этот "
                                                      "компьютер.", "The link leads to a device on the local network "
                                                                    "or this computer.")))
        else:
            plain = host.strip("[]") == str(address)
            signals.append(Signal("ip", MEDIUM if plain else HIGH, tr(
                "Вместо имени сайта — числовой адрес." if plain else
                f"Числовой адрес записан в замаскированном виде (это {address}).",
                "A numeric address instead of a site name." if plain else
                f"A numeric address written in a disguised form (it is {address}).")))
    else:
        report.site = registrable(host)
        labels = host.split(".")
        if any(label.startswith("xn--") for label in labels):
            signals.append(Signal("punycode", MEDIUM, tr(f"Международное имя: в браузере может выглядеть как "
                                                         f"«{readable}».", f"An international name: a browser may "
                                                                           f"show it as “{readable}”.")))
        for label in readable.split("."):
            found = scripts(label)
            if len(found) > 1:
                signals.append(Signal("mixed", HIGH, tr(f"В части имени «{label}» смешаны буквы разных алфавитов — "
                                                        "так подделывают известные адреса.",
                                                        f"The name part “{label}” mixes letters of different "
                                                        "alphabets — a way to fake well-known addresses.")))
                break
        brand_signals(readable, report.site, signals)
        if host in SHORTENERS or report.site in SHORTENERS:
            signals.append(Signal("shortener", LOW, tr("Короткая ссылка скрывает, куда она ведёт. Яйцегейт не "
                                                       "открывает её, чтобы узнать.",
                                                       "A short link hides where it goes. Yaytsegate does not open "
                                                       "it to find out.")))
        tld = labels[-1].lower()
        if tld in FILE_TLDS:
            signals.append(Signal("file_tld", MEDIUM, tr(f"Окончание «.{tld}» выглядит как имя файла, но это сайт.",
                                                         f"The “.{tld}” ending looks like a file name, but it is a "
                                                         "site.")))
        elif tld in ABUSED_TLDS:
            signals.append(Signal("tld", LOW, tr(f"Окончание «.{tld}» часто используют однодневные сайты.",
                                                 f"The “.{tld}” ending is often used by throwaway sites.")))
        if len(labels) >= 5:
            signals.append(Signal("deep", LOW, tr("Очень длинное имя из многих частей — настоящий сайт в нём только в "
                                                  f"конце: {report.site}.", "A very long name of many parts — the real "
                                                                            f"site is only at the end: {report.site}.")))
    if port and port not in (80, 443, 8080, 8443):
        signals.append(Signal("port", LOW, tr(f"Необычный порт {port}.", f"An unusual port {port}.")))
    if parts.scheme == "http" and not implied and address is None:
        signals.append(Signal("http", LOW, tr("Соединение без шифрования (http): данные можно подсмотреть по пути.",
                                              "No encryption (http): data can be read on the way.")))
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        value = unquote(value)
        if key.lower() in REDIRECT_KEYS and re.match(r"^(https?:)?//", value, re.I):
            try:
                target = (urlsplit(value if "://" in value else "http:" + value).hostname or "").rstrip(".")
            except ValueError:
                target = ""
            if target and registrable(target) != report.site:
                signals.append(Signal("redirect", MEDIUM, tr(f"Ссылка переадресует на другой сайт: {target}.",
                                                             f"The link redirects to another site: {target}.")))
        if SECRET_KEYS.match(key):
            signals.append(Signal("secret", LOW, tr(f"В ссылке есть секретный параметр «{key}». Не пересылай её "
                                                    "другим: по ней могут войти от твоего имени.",
                                                    f"The link carries a secret parameter “{key}”. Do not forward it: "
                                                    "it may let others act as you.")))
    unique = {}
    for signal in signals:
        unique.setdefault(signal.code, signal)
    report.signals = sorted(unique.values(), key=lambda signal: (HIGH, MEDIUM, LOW).index(signal.level))
    return report
