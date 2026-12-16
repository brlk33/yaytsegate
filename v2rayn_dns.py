"""Set v2rayN's DNS for direct sites (only when the user presses the button).

The VPN is never stopped for this. v2rayN reads its settings when it starts and writes them back when it
exits, so a change made while it runs would be lost. While it runs the choice waits in dns-pending.json and
is written at the next moment v2rayN is not running: at Windows start, right before Yaytsegate starts it.
A copy of the old settings file is kept next to it.
"""
import json
from pathlib import Path
import shutil

import gate
from i18n import tr

CHOICES = (("1.1.1.1", "Cloudflare 1.1.1.1"), ("9.9.9.9", "Quad9 9.9.9.9"), ("8.8.8.8", "Google 8.8.8.8"))
PENDING = gate.ENV / "dns-pending.json"


def settings_file(root):
    return gate.configs(Path(root)) / "guiNConfig.json"


def running(exe):
    import psutil
    name = Path(exe).name.casefold()
    return any((process.info.get("name") or "").casefold() == name for process in psutil.process_iter(["name"]))


def write(exe, server=None, strict=False):
    """Put the choice into v2rayN's settings file (v2rayN must not be running). server: DNS for direct sites;
    strict: the TUN closes DNS requests that try to go around it."""
    import protection_status
    target = settings_file(Path(exe).parent)
    data = json.loads(target.read_bytes())
    if server:
        dns = data.setdefault("SimpleDNSItem", {})
        if not isinstance(dns, dict):
            raise OSError(tr("Неизвестный формат настроек v2rayN.", "Unknown v2rayN settings format."))
        dns["DirectDNS"] = server
        if str(dns.get("BootstrapDNS") or "") in protection_status.CHINESE_DNS:
            dns["BootstrapDNS"] = server
    if strict and isinstance(data.get("TunModeItem"), dict):
        data["TunModeItem"]["StrictRoute"] = True
    shutil.copy2(target, target.with_name(target.name + ".yg-backup"))
    temporary = target.with_suffix(".yg-tmp")
    temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    temporary.replace(target)


def leaks(exe):
    """(server to set or None, whether the TUN has to be told to keep DNS inside) for this v2rayN."""
    import protection_status
    data = json.loads(settings_file(Path(exe).parent).read_bytes().decode("utf-8-sig"))
    dns = data.get("SimpleDNSItem") or {}
    named = [str(dns.get(key) or "").strip() for key in ("DirectDNS", "BootstrapDNS")]
    tun = data.get("TunModeItem") or {}
    return (CHOICES[0][0] if any(name in protection_status.CHINESE_DNS for name in named) else None,
            isinstance(tun, dict) and tun.get("StrictRoute") is False)


def settle(exe, pending=None):
    """«Настроить»: the DNS that gives site names away is replaced without touching a running VPN.
    Returns "ok" (nothing to change), "done" or "waiting" (until v2rayN starts next time)."""
    server, strict = leaks(exe)
    if not server and not strict:
        return "ok"
    pending = Path(pending or PENDING)
    if running(exe):
        pending.parent.mkdir(parents=True, exist_ok=True)
        pending.write_text(json.dumps({"exe": str(exe), "server": server or waiting(pending), "strict": strict}),
                           encoding="utf-8")
        return "waiting"
    write(exe, server, strict)
    pending.unlink(missing_ok=True)
    return "done"


def set_direct(exe, server, pending=None):
    """Returns "done" when written now, "waiting" when v2rayN runs and the change waits for its next start."""
    if server not in {value for value, _name in CHOICES}:
        raise ValueError(server)
    pending = Path(pending or PENDING)
    if running(exe):
        pending.parent.mkdir(parents=True, exist_ok=True)
        pending.write_text(json.dumps({"exe": str(exe), "server": server}), encoding="utf-8")
        return "waiting"
    write(exe, server)
    pending.unlink(missing_ok=True)
    return "done"


def waiting(pending=None):
    try:
        data = json.loads(Path(pending or PENDING).read_text(encoding="utf-8"))
        return data.get("server") if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def apply_pending(pending=None):
    """Called while v2rayN is not running (before Yaytsegate starts it)."""
    pending = Path(pending or PENDING)
    try:
        data = json.loads(pending.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    exe, server = data.get("exe"), data.get("server")
    if not exe or running(exe):
        return None
    write(exe, server, bool(data.get("strict")))
    pending.unlink(missing_ok=True)
    return server or "strict"
