"""Local network protection (spec item 19). Read-only: nothing is changed and no other device is scanned.

What is read, all on this computer:
* the current Wi-Fi network's security (netsh wlan show interfaces): open / WEP / WPA / WPA2 / WPA3;
* how many Wi-Fi networks Windows remembers (netsh wlan show profiles) — it reconnects to them by itself;
* the Windows network profile of each connection (Get-NetConnectionProfile): public or private;
* remote desktop (RDP): whether Windows accepts it, with or without network level authentication, and
  whether its port is listening;
* ports this computer listens on for other devices, and incoming connections to them (psutil);
* shared folders (the LanmanServer\\Shares registry key, without the hidden admin shares).
Whether a port can actually be reached from the network depends on the firewall and on the network: it is
not tested from outside, so open ports are reported as "possible", not as "found".

Since Windows 11 24H2 netsh shows Wi-Fi details only when apps may use location; when it refuses, the
Wi-Fi check says so ("unchecked") instead of guessing.
"""
import ctypes
import os
from pathlib import Path
import re
import subprocess

from i18n import tr
import net_checks
from net_checks import CLEAR, FOUND, POSSIBLE, UNCHECKED, Check

NO_WINDOW = 0x08000000
RDP_KEY = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
RDP_TCP = RDP_KEY + r"\WinStations\RDP-Tcp"
SHARES = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Shares"

# Ports that matter when reachable from the local network: (name, why).
RISKY_PORTS = {
    21: ("FTP", ("передаёт пароли открытым текстом", "sends passwords in plain text")),
    22: ("SSH", ("удалённый вход в консоль", "remote console sign-in")),
    23: ("Telnet", ("удалённый вход без шифрования", "remote sign-in without encryption")),
    135: ("RPC", ("служебный доступ Windows", "Windows service access")),
    139: ("NetBIOS", ("общие папки по старому протоколу", "shared folders over the old protocol")),
    445: ("SMB", ("общие папки и принтеры", "shared folders and printers")),
    3389: ("RDP", ("удалённый рабочий стол", "remote desktop")),
    5900: ("VNC", ("удалённое управление экраном", "remote screen control")),
    5985: ("WinRM", ("удалённое управление PowerShell", "remote PowerShell management")),
    5986: ("WinRM", ("удалённое управление PowerShell", "remote PowerShell management")),
}

AUTH_KEYS = ("authentication", "проверка подлинности", "authentification", "authentifizierung")
CIPHER_KEYS = ("cipher", "шифр", "chiffrement", "verschlüsselung")
OPEN_VALUES = {"open", "открытая", "открыть", "открытый", "ouvrir", "offen", "none", "нет"}


def oem_text(raw):
    """netsh writes in the console (OEM) code page: cp866 on Russian Windows."""
    if isinstance(raw, str):
        return raw
    try:
        page = f"cp{ctypes.windll.kernel32.GetOEMCP()}"
    except (AttributeError, OSError):
        page = "cp866"
    try:
        return raw.decode(page, "replace")
    except LookupError:
        return raw.decode("utf-8", "replace")


def netsh(*args, runner=subprocess.run):
    exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "netsh.exe"
    try:
        output = runner([str(exe), *args], capture_output=True, timeout=15, creationflags=NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return None, -1
    return oem_text(output.stdout or b""), output.returncode


def _pairs(text):
    for line in text.splitlines():
        if " : " in line or line.rstrip().endswith(" :"):
            key, _, value = line.partition(" :")
            yield key.strip().casefold(), value.strip()


# ------------------------------------------------------------------ Wi-Fi


def parse_wlan(text):
    """[{ssid, auth, cipher, connected}] from `netsh wlan show interfaces` in any interface language."""
    networks, current = [], None
    for key, value in _pairs(text):
        if key == "ssid":
            current = {"ssid": value, "auth": "", "cipher": ""}
            networks.append(current)
        elif current is not None and any(key.startswith(word) for word in AUTH_KEYS):
            current["auth"] = value
        elif current is not None and any(key.startswith(word) for word in CIPHER_KEYS):
            current["cipher"] = value
    return networks


def security(auth, cipher=""):
    """open, wep, wpa, wpa2, wpa3, owe or unknown — from netsh's authentication and cipher values."""
    value, cipher = (auth or "").casefold(), (cipher or "").casefold()
    if "wpa3" in value or "sae" in value:
        return "wpa3"
    if "owe" in value:
        return "owe"
    if "wpa2" in value:
        return "wpa2"
    if "wpa" in value:
        return "wpa"
    if "wep" in value or "shared" in value or cipher == "wep":
        return "wep"
    if value in OPEN_VALUES or (value and cipher in OPEN_VALUES):
        return "open"
    return "unknown"


SECURITY_TEXT = {
    "open": ("открытая сеть без пароля", "an open network without a password"),
    "owe": ("открытая сеть с шифрованием (Enhanced Open)", "an open network with encryption (Enhanced Open)"),
    "wep": ("устаревшая защита WEP — взламывается за минуты", "outdated WEP — broken in minutes"),
    "wpa": ("устаревшая защита WPA", "outdated WPA protection"),
    "wpa2": ("защита WPA2", "WPA2 protection"),
    "wpa3": ("защита WPA3", "WPA3 protection"),
    "unknown": ("тип защиты не распознан", "the security type was not recognised"),
}


def check_wifi(runner=subprocess.run):
    method = tr("Прочитано «netsh wlan show interfaces»: тип проверки подлинности и шифр текущей сети.",
                "Read `netsh wlan show interfaces`: the current network's authentication and cipher.")
    text, code = netsh("wlan", "show", "interfaces", runner=runner)
    if text is None:
        return Check("lan.wifi", "wifi", UNCHECKED, tr("Wi-Fi не проверен", "Wi-Fi not checked"),
                     tr("netsh не запустился.", "netsh did not start."), method)
    lowered = text.casefold()
    if "location" in lowered or "расположени" in lowered or "местоположени" in lowered:
        return Check("lan.wifi", "wifi", UNCHECKED, tr("Wi-Fi не проверен", "Wi-Fi not checked"),
                     tr("Windows показывает сведения о Wi-Fi только программам с доступом к местоположению. "
                        "Включать его ради этой проверки не обязательно: тип защиты виден и в «Параметры» → "
                        "«Сеть и Интернет» → «Wi-Fi» → свойства сети.",
                        "Windows shows Wi-Fi details only to apps with location access. You do not need to turn it "
                        "on for this: the security type is also in Settings → Network & internet → Wi-Fi → network "
                        "properties."), method)
    networks = parse_wlan(text)
    if not networks:
        if "wlansvc" in lowered or "служба" in lowered:
            detail = tr("Служба беспроводной сети не запущена: Wi-Fi не используется.",
                        "The wireless service is not running: Wi-Fi is not used.")
        else:
            detail = tr("Компьютер сейчас не подключён к Wi-Fi.", "The computer is not on Wi-Fi now.")
        return Check("lan.wifi", "wifi", CLEAR, tr("Подключения к Wi-Fi нет", "No Wi-Fi connection"), detail, method,
                     data={"connected": False})
    checks = []
    for network in networks:
        kind = security(network["auth"], network["cipher"])
        title = tr(f"Wi-Fi «{network['ssid']}»: ", f"Wi-Fi “{network['ssid']}”: ") + tr(*SECURITY_TEXT[kind])
        data = {"connected": True, "ssid": network["ssid"], "security": kind, "auth": network["auth"],
                "cipher": network["cipher"]}
        if kind in ("open", "wep", "wpa"):
            state = FOUND
            detail = tr("Соседи по сети могут видеть незашифрованный трафик и пытаться подключиться к компьютеру. "
                        "Держи VPN включённым, профиль сети — «Общедоступная», общий доступ — выключенным.",
                        "Others on the network can see unencrypted traffic and try to reach the computer. Keep the "
                        "VPN on, the network profile Public and sharing off.") if kind == "open" else \
                tr("Пароль от такой сети подбирается быстро. Если это твой роутер — включи в нём WPA2 или WPA3.",
                   "The password of such a network is quickly cracked. If it is your router, switch it to WPA2 or "
                   "WPA3.")
        elif kind == "unknown":
            state = UNCHECKED
            detail = tr(f"netsh ответил «{network['auth']}» — такой тип не известен этой проверке.",
                        f"netsh said “{network['auth']}” — this check does not know the type.")
        else:
            state = CLEAR
            detail = tr("Трафик до роутера зашифрован. Владелец сети и роутер по-прежнему видят, куда ты ходишь "
                        "без VPN.", "Traffic to the router is encrypted. The network owner and the router still "
                                    "see where you go without the VPN.")
            if kind == "owe":
                detail += tr(" Пароля нет: подключиться может любой.", " There is no password: anyone can join.")
        checks.append(Check("lan.wifi", "wifi", state, title, detail, method, data=data))
    return checks[0] if len(checks) == 1 else checks


def saved_networks(runner=subprocess.run):
    """Names of Wi-Fi networks Windows remembers, or None when netsh could not say."""
    text, _code = netsh("wlan", "show", "profiles", runner=runner)
    if text is None:
        return None
    names = []
    for key, value in _pairs(text):
        if value and ("profile" in key or "профил" in key or "profil" in key):
            names.append(value)
    return names


def check_saved(runner=subprocess.run):
    method = tr("Прочитано «netsh wlan show profiles».", "Read `netsh wlan show profiles`.")
    names = saved_networks(runner)
    if names is None:
        return Check("lan.saved_wifi", "wifi", UNCHECKED, tr("Сохранённые Wi-Fi не проверены",
                                                              "Saved Wi-Fi not checked"),
                     tr("netsh не запустился.", "netsh did not start."), method)
    if len(names) <= 5:
        return Check("lan.saved_wifi", "wifi", CLEAR,
                     tr(f"Сохранённых Wi-Fi сетей: {len(names)}", f"Saved Wi-Fi networks: {len(names)}"),
                     ", ".join(names), method, data={"count": len(names)})
    return Check("lan.saved_wifi", "wifi", POSSIBLE,
                 tr(f"Сохранённых Wi-Fi сетей: {len(names)}", f"Saved Wi-Fi networks: {len(names)}"),
                 tr("Windows сама подключается к знакомым сетям — сеть с таким же именем в кафе или аэропорту "
                    "может этим воспользоваться. Старые сети лучше забыть.",
                    "Windows joins known networks by itself — a network with the same name in a café or airport "
                    "can use that. Forget old networks."), method,
                 advice=tr("«Параметры» → «Сеть и Интернет» → «Wi-Fi» → «Управление известными сетями» → «Забыть».",
                           "Settings → Network & internet → Wi-Fi → Manage known networks → Forget."),
                 data={"count": len(names), "names": names})


# ------------------------------------------------------------------ network profile

PROFILE_SCRIPT = ("$ErrorActionPreference='SilentlyContinue'; [pscustomobject]@{ ok = $true; profiles = @("
                  "Get-NetConnectionProfile | ForEach-Object { [pscustomobject]@{ name = \"$($_.Name)\"; "
                  "alias = \"$($_.InterfaceAlias)\"; category = [int]$_.NetworkCategory } }) } | "
                  "ConvertTo-Json -Depth 4 -Compress")
CATEGORY = {0: "public", 1: "private", 2: "domain"}


def check_profiles(profiles=None, wifi=None, runner=subprocess.run):
    """Private on a network you don't control lets others find the computer and its shares."""
    import dns_audit
    method = tr("Прочитано Get-NetConnectionProfile.", "Read Get-NetConnectionProfile.")
    if profiles is None:
        data = dns_audit.powershell(PROFILE_SCRIPT, runner=runner)
        if not isinstance(data, dict) or not data.get("ok"):
            return [Check("lan.profile", "lan", UNCHECKED, tr("Профиль сети не проверен", "Network profile not checked"),
                          tr("PowerShell не ответил.", "PowerShell did not answer."), method)]
        profiles = data.get("profiles") or []
        profiles = profiles if isinstance(profiles, list) else [profiles]
    open_wifi = {item.data.get("ssid") for item in (wifi or []) if item.data.get("security") in ("open", "owe", "wep")}
    checks = []
    for item in profiles:
        category = CATEGORY.get(item.get("category"), "unknown")
        name = item.get("name") or item.get("alias") or "?"
        where = f"{name} ({item.get('alias', '')})"
        advice = tr("«Параметры» → «Сеть и Интернет» → подключение → «Тип сетевого профиля» → «Общедоступная сеть».",
                    "Settings → Network & internet → the connection → Network profile type → Public network.")
        if category == "private" and name in open_wifi:
            checks.append(Check("lan.profile", "lan", FOUND,
                                tr(f"Открытая сеть {where} отмечена как частная", f"Open network {where} is marked private"),
                                tr("В частной сети компьютер виден другим, доступны общие папки. Для открытой сети "
                                   "нужна «Общедоступная».", "On a private network the computer is visible to others "
                                   "and shares are reachable. An open network should be Public."), method,
                                advice=advice, data=dict(item, profile=category)))
        elif category == "private":
            checks.append(Check("lan.profile", "lan", POSSIBLE, tr(f"Сеть {where}: частная", f"Network {where}: private"),
                                tr("Компьютер виден другим устройствам этой сети. Это нормально дома; в чужой сети "
                                   "(кафе, гостиница, работа) выбери «Общедоступная».",
                                   "The computer is visible to other devices here. Fine at home; on someone else's "
                                   "network (café, hotel, work) choose Public."), method, advice=advice,
                                data=dict(item, profile=category)))
        elif category in ("public", "domain"):
            text = tr("общедоступная", "public") if category == "public" else tr("сеть организации", "domain network")
            checks.append(Check("lan.profile", "lan", CLEAR, tr(f"Сеть {where}: {text}", f"Network {where}: {text}"),
                                tr("Компьютер скрыт от других устройств сети, брандмауэр строже.",
                                   "The computer is hidden from other devices, the firewall is stricter.")
                                if category == "public" else
                                tr("Правила сети задаёт администратор организации.",
                                   "The organisation's administrator sets the rules."), method,
                                data=dict(item, profile=category)))
    if not checks:
        checks.append(Check("lan.profile", "lan", CLEAR, tr("Активных сетевых подключений нет", "No active connections"),
                            "", method))
    return checks


# ------------------------------------------------------------------ remote desktop


def _registry():
    import privacy_audit
    return privacy_audit.REG, privacy_audit.HKLM


def check_rdp(registry=None, listening=None):
    reg, hklm = registry or _registry()
    method = tr("Прочитаны параметры удалённого рабочего стола в реестре и список слушающих портов.",
                "Read the remote desktop registry settings and the listening ports.")
    deny = reg.read(hklm, RDP_KEY, "fDenyTSConnections")
    if deny is None:
        return Check("lan.rdp", "lan", UNCHECKED, tr("Удалённый рабочий стол не проверен", "Remote desktop not checked"),
                     tr("Параметр не прочитан.", "The setting could not be read."), method)
    enabled = int(deny[1]) == 0
    port_value = reg.read(hklm, RDP_TCP, "PortNumber")
    port = int(port_value[1]) if port_value else 3389
    nla_value = reg.read(hklm, RDP_TCP, "UserAuthentication")
    nla = bool(nla_value and int(nla_value[1]) == 1)
    is_listening = None if listening is None else port in listening
    data = {"enabled": enabled, "port": port, "nla": nla, "listening": is_listening}
    if not enabled:
        return Check("lan.rdp", "lan", CLEAR, tr("Удалённый рабочий стол выключен", "Remote desktop is off"),
                     tr("Подключиться к этому компьютеру по RDP нельзя.", "Nobody can connect to this computer by RDP."),
                     method, data=data)
    detail = tr(f"Windows принимает удалённые подключения на порт {port}", f"Windows accepts remote connections on port {port}")
    detail += tr(", с проверкой на уровне сети (NLA)." if nla else ", без проверки на уровне сети (NLA) — хуже защищено.",
                 ", with network level authentication (NLA)." if nla else ", without network level authentication — "
                                                                           "weaker.")
    if is_listening is False:
        detail += tr(" Порт сейчас не слушается.", " The port is not listening now.")
    return Check("lan.rdp", "lan", FOUND, tr("Удалённый рабочий стол включён", "Remote desktop is on"),
                 detail + tr(" Если ты им не пользуешься — выключи.", " If you do not use it, turn it off."), method,
                 advice=tr("«Параметры» → «Система» → «Удалённый рабочий стол» → выключить.",
                           "Settings → System → Remote Desktop → off."), data=data)


# ------------------------------------------------------------------ ports and incoming connections


def sockets():
    """(listening [(port, address, process)], incoming [(port, remote masked, process)]) — psutil, no network."""
    import psutil
    try:
        table = psutil.net_connections(kind="tcp")
    except (OSError, psutil.Error):
        return None
    names = {}

    def name(pid):
        if pid not in names:
            try:
                names[pid] = psutil.Process(pid).name() if pid else "System"
            except (psutil.Error, OSError):
                names[pid] = f"PID {pid}"
        return names[pid]
    listening, incoming, ports = [], [], set()
    for item in table:
        if item.status == "LISTEN" and item.laddr:
            address = item.laddr.ip
            if address.startswith("127.") or address == "::1":
                continue
            ports.add(item.laddr.port)
            listening.append((item.laddr.port, address, name(item.pid)))
    for item in table:
        if item.status == "ESTABLISHED" and item.laddr and item.raddr and item.laddr.port in ports:
            remote = item.raddr.ip
            if remote.startswith("127.") or remote == "::1":
                continue
            incoming.append((item.laddr.port, net_checks.mask(remote), name(item.pid)))
    return sorted(set(listening)), sorted(set(incoming))


def check_ports(found=...):
    method = tr("Прочитана таблица соединений Windows: какие порты открыты для других устройств и кто к ним "
                "подключён. Снаружи ничего не сканировалось; дойдёт ли подключение, решает брандмауэр.",
                "Read Windows' connection table: which ports are open to other devices and who is connected. "
                "Nothing was scanned from outside; the firewall decides whether a connection gets in.")
    found = sockets() if found is ... else found
    if found is None:
        return Check("lan.ports", "lan", UNCHECKED, tr("Открытые порты не проверены", "Open ports not checked"),
                     tr("Windows не отдала таблицу соединений.", "Windows did not give the connection table."), method)
    listening, incoming = found
    risky = sorted({(port, process) for port, _address, process in listening if port in RISKY_PORTS})
    data = {"listening": [{"port": p, "address": a, "process": n} for p, a, n in listening],
            "incoming": [{"port": p, "remote": r, "process": n} for p, r, n in incoming],
            "risky": [port for port, _ in risky]}
    lines = [f"{port} {RISKY_PORTS[port][0]} ({tr(*RISKY_PORTS[port][1])}) — {process}" for port, process in risky]
    if incoming:
        lines.append(tr(f"Входящих подключений сейчас: {len(incoming)} (", f"Incoming connections now: {len(incoming)} (")
                     + ", ".join(f"{remote}→{port} {process}" for port, remote, process in incoming[:5]) + ")")
    if risky or incoming:
        return Check("lan.ports", "lan", POSSIBLE,
                     tr(f"Открыто для сети портов: {len({p for p, _a, _n in listening})}",
                        f"Ports open to the network: {len({p for p, _a, _n in listening})}"),
                     "; ".join(lines) + ".", method,
                     advice=tr("В профиле «Общедоступная» брандмауэр Windows закрывает их для входящих. Ненужные "
                               "службы лучше выключить.", "With the Public profile Windows Firewall closes them for "
                               "incoming traffic. Turn off services you do not need."), data=data)
    return Check("lan.ports", "lan", CLEAR,
                 tr("Опасных открытых портов нет", "No risky open ports") if listening else
                 tr("Порты для сети не открыты", "No ports open to the network"),
                 ", ".join(f"{p} — {n}" for p, _a, n in listening[:10]), method, data=data)


def ports_listening(found):
    return {port for port, _address, _process in found[0]} if found else None


# ------------------------------------------------------------------ shared folders


def check_shares(registry=None):
    reg, hklm = registry or _registry()
    method = tr("Прочитан список общих папок Windows (без скрытых административных).",
                "Read Windows' shared folders (without the hidden admin shares).")
    values = reg.values(hklm, SHARES)
    shares = []
    for name, (_kind, value) in sorted(values.items()):
        if name.endswith("$"):
            continue
        lines = value if isinstance(value, list) else str(value).split("\x00")
        path = next((line.split("=", 1)[1] for line in lines if str(line).startswith("Path=")), "")
        shares.append({"name": name, "path": path})
    if not shares:
        return Check("lan.shares", "lan", CLEAR, tr("Общих папок нет", "No shared folders"), "", method)
    return Check("lan.shares", "lan", POSSIBLE, tr(f"Общих папок: {len(shares)}", f"Shared folders: {len(shares)}"),
                 "; ".join(f"{item['name']} → {item['path']}" for item in shares) +
                 tr(". Кто их видит, зависит от прав доступа и профиля сети.",
                    ". Who can see them depends on permissions and the network profile."), method,
                 advice=tr("Убрать общий доступ: свойства папки → «Доступ» → «Расширенная настройка».",
                           "To stop sharing: folder properties → Sharing → Advanced Sharing."), data={"shares": shares})


# ------------------------------------------------------------------ the whole check


def audit(runner=subprocess.run, registry=None, found=..., profiles=None):
    """Every LAN check: [Check]. Read-only."""
    checks = []
    wifi = check_wifi(runner)
    wifi = wifi if isinstance(wifi, list) else [wifi]
    checks.extend(wifi)
    checks.append(check_saved(runner))
    checks.extend(check_profiles(profiles, wifi, runner))
    found = sockets() if found is ... else found
    checks.append(check_rdp(registry, ports_listening(found)))
    checks.append(check_ports(found))
    checks.append(check_shares(registry))
    return checks
