"""Which DNS this computer really uses and whether it is encrypted (spec item 16). Read-only.

audit() reads only local settings, nothing leaves the computer:
* DNS servers of the active adapters and who runs them (a short built-in table of public resolvers;
  a private address means the router, which passes the questions on to the provider);
* Windows' own DNS-over-HTTPS: the known DoH servers (Get-DnsClientDohServerAddress), the per-adapter
  DoH entries, automatic upgrade (EnableAutoDoh) and the DoH group policy (DoHPolicy);
* whether Windows may fall back to ordinary, unencrypted DNS;
* the DNS encryption setting of installed browsers (Chromium "Local State", Firefox prefs.js, policies);
* corporate name rules (NRPT): some names may go to a company's own DNS.
Encryption is judged by these settings; whether Windows encrypted a given query is not measured.

resolver_test() is the one part that uses the network, and only when the user starts a check: it asks the
system resolver for whoami.akamai.net. Akamai's name server answers with the address of whatever resolver
asked it, so the answer is the DNS resolver that really carries this computer's questions to the internet.

Encrypting DNS protects the questions on the way; the chosen DNS operator still sees and may keep them,
and the sites' addresses stay visible to everyone on the path of the connection itself.
"""
import json
import os
from pathlib import Path
import re
import socket
import subprocess

from i18n import tr
import net_checks
from net_checks import CLEAR, FOUND, POSSIBLE, UNCHECKED, Check

NO_WINDOW = 0x08000000
WHOAMI = "whoami.akamai.net"

# Public resolvers by address (operator, encrypted variant exists). Used only to name the operator.
RESOLVERS = {
    "1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "2606:4700:4700::1111": "Cloudflare",
    "2606:4700:4700::1001": "Cloudflare", "1.1.1.2": "Cloudflare", "1.0.0.2": "Cloudflare",
    "1.1.1.3": "Cloudflare", "1.0.0.3": "Cloudflare",
    "8.8.8.8": "Google", "8.8.4.4": "Google", "2001:4860:4860::8888": "Google", "2001:4860:4860::8844": "Google",
    "9.9.9.9": "Quad9", "149.112.112.112": "Quad9", "2620:fe::fe": "Quad9", "2620:fe::9": "Quad9",
    "94.140.14.14": "AdGuard", "94.140.15.15": "AdGuard", "2a10:50c0::ad1:ff": "AdGuard", "2a10:50c0::ad2:ff": "AdGuard",
    "208.67.222.222": "OpenDNS (Cisco)", "208.67.220.220": "OpenDNS (Cisco)",
    "77.88.8.8": "Яндекс", "77.88.8.1": "Яндекс", "77.88.8.88": "Яндекс", "77.88.8.2": "Яндекс",
    "2a02:6b8::feed:0ff": "Яндекс", "76.76.2.0": "Control D", "76.76.10.0": "Control D",
    "185.228.168.9": "CleanBrowsing", "45.90.28.0": "NextDNS", "45.90.30.0": "NextDNS",
}

COLLECT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$adapters = @(Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object {
  [pscustomobject]@{ index = $_.ifIndex; name = $_.Name; description = $_.InterfaceDescription; guid = "$($_.InterfaceGuid)" } })
$servers = @(Get-DnsClientServerAddress | ForEach-Object {
  [pscustomobject]@{ index = $_.InterfaceIndex; family = [int]$_.AddressFamily; servers = @($_.ServerAddresses) } })
$doh = @(Get-DnsClientDohServerAddress | ForEach-Object {
  [pscustomobject]@{ server = "$($_.ServerAddress)"; template = "$($_.DohTemplate)";
                     fallback = [bool]$_.AllowFallbackToUdp; auto = [bool]$_.AutoUpgrade } })
$flags = @()
$base = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters'
foreach ($interface in @(Get-ChildItem $base)) {
  foreach ($kind in 'Doh', 'Doh6') {
    foreach ($entry in @(Get-ChildItem "$($interface.PSPath)\DohInterfaceSettings\$kind")) {
      $flags += [pscustomobject]@{ guid = $interface.PSChildName; server = $entry.PSChildName;
                                   flags = (Get-ItemProperty $entry.PSPath).DohFlags } } } }
$policy = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient').DoHPolicy
$auto = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters').EnableAutoDoh
$nrpt = @(Get-DnsClientNrptPolicy).Count
[pscustomobject]@{ adapters = $adapters; servers = $servers; doh = $doh; flags = @($flags);
                   policy = $policy; auto = $auto; nrpt = $nrpt; ok = $true } | ConvertTo-Json -Depth 5 -Compress
"""


def powershell(script, timeout=40, runner=subprocess.run):
    """Run a read-only PowerShell script and parse its JSON output; None when it fails."""
    exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    try:
        output = runner([str(exe), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                        capture_output=True, timeout=timeout, creationflags=NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return None
    raw = output.stdout if isinstance(output.stdout, bytes) else (output.stdout or "").encode()
    text = raw.decode("utf-8", "ignore").strip()
    if not text:
        return None
    try:
        return json.loads(text[text.find("{"):])
    except ValueError:
        return None


def _list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def collect(runner=subprocess.run):
    """Raw DNS facts from Windows (see COLLECT), or None when PowerShell could not read them."""
    return powershell(COLLECT, runner=runner)


def operator(address):
    """Who runs a DNS server, as far as this computer can tell without asking anyone."""
    address = str(address).split("%")[0].casefold()
    if address in RESOLVERS:
        return RESOLVERS[address]
    if address in {"::1", "127.0.0.1"} or address.startswith("127."):
        return tr("программа на этом компьютере", "a program on this computer")
    if net_checks.is_local(address):
        return tr("роутер или локальная сеть (передаёт вопросы провайдеру)",
                  "the router or local network (passes questions to the provider)")
    return tr("провайдер или другой сервер", "the provider or another server")


def adapters_dns(facts):
    """[{adapter, servers:[{address, operator, encrypted, fallback}]}] for the adapters that are up."""
    adapters = {item.get("index"): item for item in _list(facts.get("adapters"))}
    templates = {str(item.get("server", "")).casefold(): item for item in _list(facts.get("doh"))}
    per_adapter = {}
    for item in _list(facts.get("flags")):
        per_adapter.setdefault(str(item.get("guid", "")).strip("{}").casefold(), set()).add(
            str(item.get("server", "")).casefold())
    automatic = str(facts.get("auto") or "") == "2"
    rows = []
    for entry in _list(facts.get("servers")):
        adapter = adapters.get(entry.get("index"))
        if not adapter:
            continue
        configured = per_adapter.get(str(adapter.get("guid", "")).strip("{}").casefold(), set())
        found = []
        for address in _list(entry.get("servers")):
            address = str(address)
            if address.casefold().startswith("fec0:0:0:ffff::"):
                continue    # Windows' placeholder when no IPv6 DNS is set: never asked in practice
            known = templates.get(address.casefold())
            on_adapter = address.casefold() in configured
            encrypted = bool(known and (on_adapter or (automatic and known.get("auto"))))
            fallback = bool(encrypted and (known.get("fallback") or not on_adapter))
            found.append({"address": address, "operator": operator(address), "encrypted": encrypted,
                          "fallback": fallback, "template": (known or {}).get("template", "")})
        if found:
            row = next((item for item in rows if item["adapter"] == adapter.get("name")), None)
            if row:
                row["servers"].extend(found)
            else:
                rows.append({"adapter": adapter.get("name", ""), "description": adapter.get("description", ""),
                             "servers": found})
    return rows


# ------------------------------------------------------------------ browsers

CHROMIUM = (("Google Chrome", r"Google\Chrome\User Data", r"Software\Policies\Google\Chrome"),
            ("Microsoft Edge", r"Microsoft\Edge\User Data", r"Software\Policies\Microsoft\Edge"),
            ("Brave", r"BraveSoftware\Brave-Browser\User Data", r"Software\Policies\BraveSoftware\Brave"),
            ("Яндекс Браузер", r"Yandex\YandexBrowser\User Data", r"Software\Policies\YandexBrowser"))
FIREFOX_MODES = {"0": "default", "2": "automatic", "3": "secure", "5": "off", "1": "default", "4": "default"}


def _policy(path):
    import privacy_audit
    for hive in (privacy_audit.HKLM, privacy_audit.HKCU):
        value = privacy_audit.REG.read(hive, path, "DnsOverHttpsMode")
        if value and isinstance(value[1], str):
            return value[1]
    return None


def browsers(local=None, roaming=None, policy=_policy):
    """[{browser, mode, source}] for browsers found on this computer. mode: secure (only encrypted),
    automatic (encrypted when the system DNS supports it, else ordinary), off, default (the browser decides)."""
    local = Path(local or os.environ.get("LOCALAPPDATA", ""))
    roaming = Path(roaming or os.environ.get("APPDATA", ""))
    found = []
    for name, folder, policy_path in CHROMIUM:
        state_file = local / folder / "Local State"
        if not state_file.is_file():
            continue
        forced = policy(policy_path)
        if forced in ("off", "automatic", "secure"):
            found.append({"browser": name, "mode": forced, "source": tr("политика", "policy")})
            continue
        try:
            data = json.loads(state_file.read_text(encoding="utf-8", errors="replace"))
            mode = str((data.get("dns_over_https") or {}).get("mode") or "")
        except (OSError, ValueError, AttributeError):
            mode = ""
        found.append({"browser": name, "mode": mode if mode in ("off", "automatic", "secure") else "automatic",
                      "source": tr("настройки браузера", "browser settings") if mode else
                      tr("по умолчанию браузера", "browser default")})
    profiles = roaming / "Mozilla" / "Firefox" / "Profiles"
    if profiles.is_dir():
        modes = []
        for prefs in sorted(profiles.glob("*/prefs.js")):
            try:
                text = prefs.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            match = re.search(r'user_pref\("network\.trr\.mode",\s*(\d+)\)', text)
            modes.append(FIREFOX_MODES.get(match.group(1) if match else "0", "default"))
        if modes:
            order = ["off", "default", "automatic", "secure"]
            found.append({"browser": "Firefox", "mode": min(modes, key=order.index),
                          "source": tr("настройки профиля", "profile settings")})
    return found


MODE_TEXT = {
    "secure": (("только зашифрованный DNS", "encrypted DNS only"), CLEAR),
    "automatic": (("шифрует, если может, иначе обычный DNS", "encrypts when it can, else ordinary DNS"), POSSIBLE),
    "default": (("как решит браузер (может быть обычный DNS)", "as the browser decides (may be ordinary DNS)"), POSSIBLE),
    "off": (("обычный, незашифрованный DNS", "ordinary, unencrypted DNS"), POSSIBLE),
}


# ------------------------------------------------------------------ the audit

def method():
    return tr("Яйцегейт посмотрел настройки DNS в Windows. По ним видно, может ли она шифровать запросы. Шифрует ли "
              "на самом деле, не проверялось.",
            "Yaytsegate looked at the DNS settings in Windows. They show whether it can encrypt requests. Whether it "
            "really does wasn't checked.")


def audit(facts=None, browser_list=None, runner=subprocess.run):
    """Local DNS audit: [Check]. Nothing leaves the computer."""
    if facts is None:
        facts = collect(runner)
    checks = []
    if not isinstance(facts, dict) or not facts.get("ok"):
        checks.append(Check("dns.encryption", "dns", UNCHECKED,
                            tr("DNS-настройки Windows не прочитаны", "Windows DNS settings could not be read"),
                            tr("Windows не ответила. Возможно, это старая версия.",
                               "Windows didn't answer. It may be an old version."),
                            method()))
    else:
        checks.extend(_encryption_checks(facts))
    for item in (browsers() if browser_list is None else browser_list):
        text, state = MODE_TEXT.get(item["mode"], MODE_TEXT["default"])
        checks.append(Check("dns.browser." + re.sub(r"\W+", "-", item["browser"].casefold()).strip("-"), "dns", state,
                            f"{item['browser']}: " + tr(*text),
                            tr(f"Источник: {item['source']}. Это касается сайтов, которые открываются без VPN. Через "
                               f"VPN адреса ищет его сервер.",
                               f"Source: {item['source']}. This applies to sites opened without the VPN. Through the "
                               f"VPN, its server looks up addresses."),
                            tr("Прочитаны настройки браузера на диске.", "The browser's settings on disk were read."),
                            advice="" if state == CLEAR else tr(
                                "В настройках браузера: «Конфиденциальность» → «Использовать безопасный DNS», "
                                "выбрать поставщика.", "In the browser: Privacy → Use secure DNS, pick a provider."),
                            data=dict(item)))
    return checks


def _encryption_checks(facts):
    rows = adapters_dns(facts)
    policy = facts.get("policy")
    nrpt = int(facts.get("nrpt") or 0)
    checks = []
    if str(policy) == "1":
        checks.append(Check("dns.policy", "dns", FOUND,
                            tr("Шифрование DNS запрещено политикой", "DNS encryption is forbidden by policy"),
                            tr("Администратор запретил Windows шифровать DNS (политика DoHPolicy).",
                               "An administrator forbade Windows to encrypt DNS (the DoHPolicy policy)."), method(), data={"policy": 1}))
    servers = [server for row in rows for server in row["servers"]]
    plain = [server for server in servers if not server["encrypted"]]
    fallback = [server for server in servers if server["encrypted"] and server["fallback"]]
    detail = "; ".join(f"{row['adapter']}: " + ", ".join(
        f"{server['address']} ({server['operator']}" + (tr(", шифруется", ", encrypted") if server["encrypted"] else "")
        + ")" for server in row["servers"]) for row in rows)
    if nrpt:
        detail += tr(f". Правил для корпоративных имён: {nrpt} — такие имена спрашиваются у заданных серверов.",
                     f". Corporate name rules: {nrpt} — those names are asked of the set servers.")
    data = {"adapters": rows, "policy": policy, "auto": facts.get("auto"), "nrpt": nrpt}
    impact = tr("Провайдер видит названия сайтов, которые открываются без VPN. Если зашифровать DNS, их увидит "
                "только владелец DNS-сервера.",
                "Your provider sees the names of sites opened without the VPN. If DNS is encrypted, only the DNS "
                "server's owner sees them.")
    advice = tr("«Параметры» → «Сеть и Интернет» → адаптер → «Назначение DNS-сервера» → «Изменить»: сервер с "
                "шифрованием (например, 1.1.1.1 или 9.9.9.9) и «Только зашифрованный».",
                "Settings → Network & internet → adapter → DNS server assignment → Edit: a server with encryption "
                "(for example 1.1.1.1 or 9.9.9.9) and “Encrypted only”.")
    if not servers:
        checks.append(Check("dns.encryption", "dns", UNCHECKED,
                            tr("DNS-серверы активных адаптеров не найдены", "No DNS servers found on active adapters"),
                            tr("Похоже, компьютер не подключён к сети.",
                               "The computer doesn't seem to be connected to a network."), method(), data=data))
    elif plain:
        checks.append(Check("dns.encryption", "dns", POSSIBLE,
                            tr("DNS не шифруется", "DNS is not encrypted"), detail + ". " + impact, method(),
                            advice=advice, data=data))
    elif fallback:
        checks.append(Check("dns.encryption", "dns", POSSIBLE,
                            tr("DNS шифруется не всегда", "DNS isn't always encrypted"),
                            detail + tr(". Если зашифрованный сервер недоступен, Windows спросит без шифрования.",
                                        ". If the encrypted server is unreachable, Windows asks without encryption."),
                            method(), advice=advice, data=data))
    else:
        checks.append(Check("dns.encryption", "dns", CLEAR,
                            tr("DNS шифруется всегда", "DNS is always encrypted"),
                            detail + tr(". Владелец DNS-сервера всё равно видит названия сайтов.",
                                        ". The DNS server's owner still sees the site names."), method(), data=data))
    return checks


# ------------------------------------------------------------------ the real resolver (network)

def resolver_sent():
    return tr("DNS-серверу из настроек Windows уходит вопрос об имени whoami.akamai.net. Сервер имён Akamai "
                   "видит только адрес резолвера, который спросил (провайдера или публичного DNS), а не содержимое "
                   "компьютера.",
                   "The DNS server from Windows settings gets a question for whoami.akamai.net. Akamai's name server "
                   "sees only the address of the resolver that asked (the provider's or a public DNS), nothing from "
                   "the computer.")


def resolver_address(resolve=socket.getaddrinfo):
    """The public address of the resolver that carries this computer's DNS questions, or "" when no answer."""
    try:
        answers = resolve(WHOAMI, None, socket.AF_INET, socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return ""
    for item in answers:
        address = item[4][0]
        if address and not net_checks.is_local(address):
            return address
    return ""


def through_tunnel(address="192.0.2.53", timeout=2.0):
    """True when the VPN catches DNS questions by itself: a question to an address where no server exists gets an
    answer, and the way there leads into the TUN adapter. None when there is no TUN or it can't be told."""
    import re
    import firewall
    import psutil
    question = os.urandom(2) + b"\x01\x00\x00\x01" + b"\0" * 6 + b"\x07example\x03com\0\x00\x01\x00\x01"
    try:
        own = {item.address for name, items in psutil.net_if_addrs().items()
               if re.search(firewall.TUN_PATTERN, name, re.IGNORECASE) for item in items}
        if not own:
            return None
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as talk:
            talk.settimeout(timeout)
            talk.connect((address, 53))
            if talk.getsockname()[0] not in own:
                return None
            talk.send(question)
            return talk.recv(512)[:2] == question[:2]
    except OSError:
        return None


def loose_tunnel():
    """True when v2rayN's TUN is set not to keep DNS inside (StrictRoute off)."""
    try:
        import clients
        import v2rayn_dns
        client = clients.active()
        return getattr(client, "family", "") == "v2rayn" and v2rayn_dns.leaks(client.info.exe)[1]
    except Exception:
        return False


def resolver_test(vpn_exit="", *, resolve=socket.getaddrinfo, servers=None, caught=None, loose=False):
    """One Check: does the system resolver reach the internet through the VPN? servers: configured DNS addresses
    (from audit data) to name the operator."""
    method = tr("Яйцегейт спросил у сайта whoami.akamai.net, какой сервер ищет адреса для этого компьютера.",
                "Yaytsegate asked whoami.akamai.net which server looks up addresses for this computer.")
    address = resolver_address(resolve)
    if not address:
        return Check("dns.resolver", "dns", UNCHECKED, tr("Резолвер DNS не определён", "The DNS resolver is unknown"),
                     tr("Ответа нет: нет сети или запрос не пропустила защита.",
                        "No answer: there's no network or protection stopped the request."),
                     method, resolver_sent())
    known = RESOLVERS.get(address)
    data = {"resolver": address, "operator": known or "", "configured": list(servers or [])}
    if vpn_exit and address == vpn_exit:
        return Check("dns.resolver", "dns", CLEAR, tr("DNS идёт через VPN", "DNS goes through the VPN"),
                     tr("Адреса сайтов ищет сервер VPN. Провайдер их не видит.",
                        "The VPN server looks up site addresses. Your provider doesn't see them."), method, resolver_sent(), data=data)
    if caught and not loose:     # a public resolver answers from its own address: the way to it is what matters
        return Check("dns.resolver", "dns", CLEAR, tr("DNS идёт через VPN", "DNS goes through the VPN"),
                     tr("VPN сам забирает запросы адресов, поэтому провайдер не видит названия сайтов.",
                        "The VPN catches address requests itself, so your provider doesn't see site names."),
                     method, resolver_sent(), data=data)
    who = known or tr("не VPN-сервер", "not the VPN server")
    detail = tr(f"Адреса сайтов ищет {net_checks.mask(address)} ({who}). Он и провайдер видят названия сайтов, "
                f"которые программы открывают без VPN.",
                f"{net_checks.mask(address)} ({who}) looks up site addresses. It and your provider see the names of "
                f"sites programs open without the VPN.")
    if not vpn_exit:
        detail += tr(" Адрес VPN неизвестен — сравнить не с чем.", " The VPN address is unknown — nothing to compare with.")
    return Check("dns.resolver", "dns", POSSIBLE, tr("Системный DNS идёт мимо VPN", "System DNS goes around the VPN"),
                 detail, method, resolver_sent(), fix="dns" if caught and loose else "strict", data=data)
