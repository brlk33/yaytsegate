"""Three browsers with three jobs, from comfortable to invisible:

* every day (Firefox): mail, social networks, YouTube with your accounts;
* private (Brave): searches and sites you don't want tied to you, always incognito;
* maximum stealth (Tor Browser): through the Tor network, nearly impossible to trace, slow.

Browsers that are not installed yet can be installed with winget, Windows' own package manager:
it downloads from the publisher's site and checks the file's hash before installing.
"""
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess

import browser_setup
from i18n import tr

# browser_setup's names -> the policy names privacy_guard writes for
POLICY_NAMES = {"Chrome": "Google Chrome", "Edge": "Microsoft Edge", "Brave": "Brave", "Chromium": "Chromium",
                "Vivaldi": "Vivaldi", "Яндекс Браузер": "Yandex", "Firefox": "Firefox"}
# already private by design: nothing to write for them
PRIVATE_BY_DESIGN = {"Mullvad Browser", "Tor Browser", "LibreWolf"}
FIREFOX_FAMILY = {"Firefox", "LibreWolf", "Waterfox", "Tor Browser", "Mullvad Browser"}


@dataclass(frozen=True)
class Offer:
    name: str
    winget: str
    role: str            # "private", "daily", "stealth" or "both"
    ru: str
    en: str
    site: str
    any_folder: bool = True   # the installer accepts a folder of the user's choice


OFFERS = (
    Offer("Mullvad Browser", "MullvadVPN.MullvadBrowser", "private",
          "Сделан вместе с создателями Tor: у всех пользователей одинаковый «отпечаток», поэтому сайту не за что "
          "зацепиться. История и cookies стираются при закрытии. Работает через ваш VPN.",
          "Made with the Tor Project: every user has the same fingerprint, so a site has nothing to latch onto. "
          "History and cookies are wiped on exit. Works through your VPN.", "https://mullvad.net/browser"),
    Offer("LibreWolf", "LibreWolf.LibreWolf", "private",
          "Firefox без телеметрии, со встроенным блокировщиком рекламы и защитой от отпечатка браузера.",
          "Firefox without telemetry, with a built-in ad blocker and fingerprint protection.",
          "https://librewolf.net"),
    Offer("Brave", "Brave.Brave", "both",
          "Похож на Chrome, но сам блокирует рекламу, трекеры и сбор отпечатка. Расширения Chrome работают.",
          "Feels like Chrome but blocks ads, trackers and fingerprinting itself. Chrome extensions work.",
          "https://brave.com", any_folder=False),
    Offer("Firefox", "Mozilla.Firefox", "daily",
          "Удобный повседневный браузер от некоммерческой Mozilla. Яйцегейт закроет в нём утечки адреса.",
          "A comfortable everyday browser from non-profit Mozilla. Yaytsegate closes its address leaks.",
          "https://www.mozilla.org/firefox"),
    Offer("Vivaldi", "Vivaldi.Vivaldi", "daily",
          "Похож на Chrome, сам блокирует рекламу и не собирает профиль для рекламы.",
          "Feels like Chrome, blocks ads itself and builds no advertising profile.", "https://vivaldi.com"),
    Offer("Chrome", "Google.Chrome", "daily",
          "Самый привычный, но Google узнаёт, какие сайты вы открываете.",
          "The most familiar one, but Google learns which sites you open.", "https://www.google.com/chrome",
          any_folder=False),
    Offer("Tor Browser", "TorProject.TorBrowser", "stealth",
          "Максимальная анонимность через сеть Tor, а не через VPN. Медленный, многие сайты просят капчу.",
          "Maximum anonymity through the Tor network rather than the VPN. Slow; many sites ask for captchas.",
          "https://www.torproject.org"),
)


@dataclass(frozen=True)
class Tier:
    key: str             # "daily", "private" or "stealth": also the settings key <key>_browser
    browser: str         # the suggested browser
    alternatives: tuple  # other browsers that fit the job


TIERS = (
    Tier("daily", "Firefox", ("Firefox", "Chrome", "Edge", "Brave", "Vivaldi", "Яндекс Браузер", "Opera")),
    Tier("private", "Brave", ("Brave", "LibreWolf", "Mullvad Browser")),
    Tier("stealth", "Tor Browser", ("Tor Browser", "Mullvad Browser")),
)


def tier_text(key):
    """(title, one line) for a tier, in the current language."""
    return {
        "daily": (tr("Повседневный", "Everyday"),
                  tr("Для почты, соцсетей и YouTube под своими аккаунтами", "For mail, social networks and YouTube under "
                                                                      "your accounts")),
        "private": (tr("Приватный", "Private"),
                    tr("Для сайтов, где вы не хотите оставлять следов. Всегда в режиме инкогнито", "For sites where you don't want to leave "
                                                                        "traces. Always incognito")),
        "stealth": (tr("Максимально скрытный", "Maximum stealth"),
                    tr("Открывает сайты через сеть Tor. Медленно, зато найти вас почти невозможно", "Opens sites through the Tor network. "
                                                                          "Slow, but you're almost impossible to "
                                                                          "trace")),
    }[key]


def advice(tier, name):
    """(recommended, short reason) for a browser in this role."""
    notes = {
        "daily": {"Firefox": (True, tr("Советуем: открытый код, мало рассказывает разработчику", "Recommended: open source, "
                                                                                     "tells its developer little")),
                  "Brave": (True, tr("Хороший выбор: сам блокирует рекламу", "A good choice: blocks ads itself")),
                  "Vivaldi": (True, tr("Подходит", "Fits")),
                  "Chrome": (False, tr("Подойдёт, но Google узнает, какие сайты вы открываете", "It will do, but Google learns which sites "
                                                                          "you open")),
                  "Edge": (False, tr("Подойдёт, но Microsoft узнает, какие сайты вы открываете", "It will do, but Microsoft learns which "
                                                                           "sites you open")),
                  "Яндекс Браузер": (False, tr("Не советуем: отправляет Яндексу много данных о вас", "Not recommended: "
                                                                                              "sends Yandex a lot of "
                                                                                              "data about you")),
                  "Opera": (False, tr("Не советуем: код закрыт, и он много рассказывает разработчику", "Not recommended: closed "
                                                                                        "source and it tells its "
                                                                                        "developer a lot"))},
        "private": {"Brave": (True, tr("Советуем: сразу блокирует рекламу и мешает узнать вас по настройкам "
                                       "компьютера", "Recommended: blocks "
                                                                                                "ads from the start "
                                                                                                "and keeps sites "
                                                                                                "from recognising "
                                                                                                "your computer")),
                    "Mullvad Browser": (True, tr("Отличный выбор: для сайтов все его пользователи выглядят одинаково", "An excellent "
                                                                                                    "choice: all its "
                                                                                                    "users look the "
                                                                                                    "same to sites")),
                    "LibreWolf": (True, tr("Хороший выбор: Firefox, который ничего не отправляет разработчику", "A good choice: Firefox that sends its "
                                                                             "developer nothing"))},
        "stealth": {"Tor Browser": (True, tr("Советуем: прячет вас лучше всех", "Recommended: hides "
                                                                                                 "you best of all")),
                    "Mullvad Browser": (True, tr("Хорошо, но без сети Tor", "Good, but without the Tor network"))},
    }
    return notes.get(tier, {}).get(name, (False, ""))


def tier(key):
    return next(item for item in TIERS if item.key == key)


def choices(key, found):
    """[(name, recommended, reason)] to choose from for a job: the suggested one, the good ones, then the rest. What
    is neither installed nor offered is left out, and so is a bad choice the person doesn't have."""
    known = [name for name in tier(key).alternatives if name in found or (offer(name) and advice(key, name)[0])]
    if key == "daily" and "Chrome" not in known:
        known.append("Chrome")
    rows = [(name, name == tier(key).browser, _reason(key, name)) for name in known]
    return sorted(rows, key=lambda row: (not row[1], not advice(key, row[0])[0]))


def _reason(key, name):
    text = advice(key, name)[1]
    head, _, tail = text.partition(": ")
    return (tail[:1].upper() + tail[1:] if tail and len(head) < 24 else text) + ("." if text else "")


def offer(name):
    return next((item for item in OFFERS if item.name == name), None)


def drives():
    """[(root like "D:\\", free GB)] of local fixed drives."""
    import ctypes
    found = []
    for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
        root = f"{letter}:\\"
        try:
            if ctypes.windll.kernel32.GetDriveTypeW(root) != 3:   # DRIVE_FIXED
                continue
            found.append((root, shutil.disk_usage(root).free // (1 << 30)))
        except OSError:
            continue
    return found


def folder_for(name, drive):
    """Where a browser goes on the chosen drive; None keeps the installer's own place (system drive)."""
    system = os.environ.get("SystemDrive", "C:").rstrip("\\") + "\\"
    if not drive or drive.upper() == system.upper():
        return None
    return str(Path(drive) / "Browsers" / name)


# Each option is a policy level in privacy_guard ("private.<key>"), written only for the private browser.
def options():
    """[(key, title, description)] in the current language."""
    return [
    ("always_private", tr("Всегда приватное окно", "Always a private window"),
     tr("Закроете браузер — история и cookies удалятся",
        "Close the browser and the history and cookies are gone")),
    ("no_saving", tr("Ничего не запоминать", "Remember nothing"),
     tr("Не сохранять пароли, адреса, карты и историю", "Don't save passwords, addresses, cards or history")),
    ("no_account", tr("Без аккаунта браузера", "No browser account"),
     tr("В браузер нельзя войти под аккаунтом Google или Firefox, поэтому поиск не свяжется с вами",
        "You can't sign in to the browser with a Google or Firefox account, so searches aren't linked to you")),
    ("https_only", tr("Только HTTPS", "HTTPS only"),
     tr("Перед сайтом без HTTPS браузер предупредит", "The browser warns you before a site without "
                                                                      "HTTPS")),
    ("less_tracking", tr("Меньше слежки", "Less tracking"),
     tr("Рекламным сетям сложнее следить за вами, а поиск не получает недописанное",
        "Ad networks find it harder to follow you, and search doesn't get unfinished words")),
    ("fingerprint", tr("Защита от отпечатка", "Fingerprint protection"),
     tr("Сайтам сложнее узнать ваш компьютер по шрифтам и видеокарте. Только Firefox и Brave",
        "Sites find it harder to recognise your computer by fonts and graphics card. Firefox and Brave only")),
    ]


OPTION_KEYS = ("always_private", "no_saving", "no_account", "https_only", "less_tracking", "fingerprint")
# Incognito-only and "remember nothing" (history, cookies, passwords) are off unless the user turns them on.
DEFAULT_OPTIONS = {key: key not in ("always_private", "no_saving") for key in OPTION_KEYS}


def assign(tier, name, exe=None):
    """Give a browser its job and set it up for it:
    every day: links from other apps open in it, and the browser protection covers it;
    private: incognito, no account, no saved passwords, less tracking (see options());
    stealth: remembered, nothing to change in Tor Browser itself."""
    import privacy_guard
    import diagnostics
    diagnostics.log("browsers", f"{tier} = {name or '-'}")
    if tier == "daily":
        privacy_guard.set_roles(daily_browser=name)
        if exe:
            import link_router
            link_router.set_fallback(exe)
        if name and not privacy_guard.settings()["browser_guard"]:
            privacy_guard.set_guard(True)
        configure_daily(name)
    elif tier == "private":
        privacy_guard.set_roles(private_browser=name)
        if name and not privacy_guard.settings()["browser_guard"]:
            privacy_guard.set_guard(True)
    elif tier == "stealth":
        privacy_guard.update(stealth_browser=name)


def configure_daily(name):
    """The everyday Chrome gets uBlock Origin Lite through its policy; the browser that had it before gets it
    taken back. Brave blocks ads by itself; Firefox is left alone, because Tor Browser reads its policies."""
    import diagnostics
    import privacy_guard
    target = policy_name(name)
    before = privacy_guard.settings().get("daily_blocker") or ""
    try:
        if before and before != target:
            privacy_guard.set_blocker(before, False)
        placed = bool(target) and privacy_guard.set_blocker(target, True)
    except OSError as error:
        diagnostics.log_error("blocker", error)
        return None
    privacy_guard.update(daily_blocker=target if placed else "")
    return placed


def private_exe(found=None):
    """The private browser's executable, or None when none is chosen or it is gone."""
    import privacy_guard
    name = privacy_guard.settings()["private_browser"]
    if not name:
        return None
    for item, exe in (found if found is not None else installed()):
        if item == name:
            return exe
    return None


def stealth_exe(found=None):
    """The stealth browser's executable (Tor Browser), or None."""
    import privacy_guard
    name = privacy_guard.settings().get("stealth_browser") or ""
    if not name:
        return None
    return next((exe for item, exe in (found if found is not None else installed()) if item == name), None)


def configured(tier, name, exe):
    """[(done, text)]: what Yaytsegate has set up for a browser in this role."""
    import link_router
    import privacy_guard
    data = privacy_guard.settings()
    if tier == "daily":
        links = link_router.handles_links() and os.path.normcase(link_router.fallback() or "") == os.path.normcase(exe or "")
        return [(links, tr("Ссылки из Telegram и других программ открываются здесь",
                           "Links from Telegram and other apps open here")),
                (bool(data["browser_guard"]), tr("Звонки в браузере не выдают адрес, разработчик не получает "
                                                 "статистику",
                                                  "Browser calls don't give away your address and the developer gets "
                                                  "no statistics")),
                (bool(data.get("daily_blocker")), tr("Блокировщик рекламы uBlock Origin Lite",
                                                     "uBlock Origin Lite ad blocker"))]
    if tier == "private":
        chosen = DEFAULT_OPTIONS | (data["private_options"] or {})
        titles = {key: title for key, title, _ in options()}
        items = [(True, tr("Сайты «только в приватном браузере» открываются здесь",
                           "“Private browser only” sites open here"))]
        if name in PRIVATE_BY_DESIGN:
            items.append((True, tr("Он и так приватный, настраивать нечего", "It's private already, nothing "
                                                                                    "to set up")))
        else:
            items += [(bool(chosen.get(key)), titles[key]) for key in OPTION_KEYS if supports(name, key)]
        return items
    if tier == "stealth":
        return [(True, tr("Здесь открываются сайты .onion", ".onion sites open here")),
                (True, tr("Подключается к Tor сам. Первый раз ждать до минуты",
                          "Connects to Tor itself. The first time it takes up to a minute")),
                (True, tr("Открываются все сайты: уровень защиты Tor обычный",
                          "All sites open: Tor's protection level is standard"))]
    return []


BROWSER_EXES = {"firefox.exe", "chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe", "chromium.exe",
                "browser.exe", "librewolf.exe", "waterfox.exe", "mullvadbrowser.exe", "floorp.exe", "zen.exe",
                "yandex.exe", "iexplore.exe", "thorium.exe", "arc.exe"}


def policy_name(name):
    return POLICY_NAMES.get(name or "")


def supports(name, option):
    if option == "fingerprint":
        return name in ("Firefox", "Brave")
    return policy_name(name) is not None


def installed(fresh=False):
    """[(name, exe)] of installed browsers."""
    return [(browser.name, str(path)) for browser, path in browser_setup.discover(0 if fresh else browser_setup.FRESH)]


def offers_missing(found=None):
    names = {name for name, _exe in (found if found is not None else installed())}
    return [offer for offer in OFFERS if offer.name not in names]


def winget():
    path = shutil.which("winget")
    if path:
        return path
    candidate = Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "WindowsApps" / "winget.exe"
    return str(candidate) if candidate.exists() else None


def install(offer, location=None):
    """Install a browser with winget, into `location` when the installer allows it.
    Returns None on success, raises OSError otherwise."""
    tool = winget()
    if not tool:
        raise OSError(tr("Яйцегейт ставит браузеры через winget, а в этой Windows его нет. Скачайте браузер с сайта: ",
                         "Yaytsegate installs browsers with winget, and this Windows doesn't have it. Get the browser "
                         "from its site: ") + offer.site)
    command = [tool, "install", "--id", offer.winget, "--exact", "--silent", "--accept-package-agreements",
               "--accept-source-agreements", "--disable-interactivity"]
    if location and offer.any_folder:
        command += ["--location", location]
    import diagnostics
    diagnostics.log("install", f"{offer.winget} location={'custom' if location else 'default'}")
    result = subprocess.run(command,
                            capture_output=True, text=True, encoding="utf-8", errors="replace",
                            creationflags=subprocess.CREATE_NO_WINDOW, timeout=1800)
    # 0: installed; -1978335189 (0x8A15002B): already installed and nothing newer
    if result.returncode not in (0, -1978335189, 2316632107):
        tail = "\n".join((result.stdout or result.stderr or "").strip().splitlines()[-3:])
        diagnostics.log("install", f"{offer.winget} failed {result.returncode}: {tail}")
        raise OSError(tr(f"winget не смог установить {offer.name}.", f"winget could not install {offer.name}.") +
                      (f"\n{tail}" if tail else ""))
    return None
