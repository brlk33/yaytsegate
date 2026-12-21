"""Turn on v2rayN's TUN mode from Yaytsegate (only when the user presses the button).

With TUN every program goes through the VPN, also the ones that ignore the system proxy (curl, Node.js, games).
v2rayN keeps its settings in memory and writes them back when it exits, and TUN needs administrator rights, so:
the new settings file is prepared here, then one elevated step stops v2rayN with its core, puts the file in place
(the old one is kept as guiNConfig.json.yg-backup) and starts v2rayN again as administrator. The VPN is down for
the few seconds this takes, and during them Windows Firewall lets nothing but v2rayN go online (no second without
the VPN); the block is lifted once the TUN adapter is up, or in any case when the step ends.
"""
import json
from pathlib import Path

import gate
from i18n import tr

CORES = ("xray.exe", "sing-box.exe", "sing-box-client.exe", "mihomo.exe", "mihomo-windows-amd64.exe",
         "hysteria.exe", "tuic-client.exe", "naiveproxy.exe", "clash.exe", "clash-meta.exe")


def settings_file(root):
    return gate.configs(Path(root)) / "guiNConfig.json"


def enabled(root):
    try:
        data = json.loads(settings_file(root).read_bytes())
    except (OSError, ValueError):
        return False
    return bool((data.get("TunModeItem") or {}).get("EnableTun")) if isinstance(data, dict) else False


def prepared(root):
    """The settings with TUN on, written next to the real file. Returns (prepared, target)."""
    target = settings_file(root)
    data = json.loads(target.read_bytes())
    if not isinstance(data, dict):
        raise OSError(tr("Неизвестный формат настроек v2rayN.", "Unknown v2rayN settings format."))
    tun = data.setdefault("TunModeItem", {})
    if not isinstance(tun, dict):
        raise OSError(tr("Неизвестный формат настроек v2rayN.", "Unknown v2rayN settings format."))
    tun["EnableTun"] = True
    ready = target.with_name(target.name + ".yg-tun")
    ready.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return ready, target


def lock_code(exe):
    """While v2rayN restarts nothing but v2rayN and its core may go online: Windows Firewall blocks every other
    outgoing connection until the TUN adapter is up. What the firewall had is written to a file first: if the step
    is cut off (sleep, a killed process), the helper and the Start menu recovery put exactly that back
    (firewall.YgTunLeftover). Needs $exe and $tunfile."""
    import integration
    paths = [Path(exe), *gate.core_files(Path(exe).parent)]
    allowed = ",".join(integration.literal(str(p)) for p in paths)
    return (
        "$saved=Get-NetFirewallProfile -PolicyStore PersistentStore | Select-Object Name,Enabled,DefaultOutboundAction; "
        "if(@($saved).Count -ne 3){ throw 'missing profiles' }; "
        "$profiles=@($saved | ForEach-Object { @{name=[string]$_.Name; enabled=[string]$_.Enabled; action=[string]$_.DefaultOutboundAction} }) "
        "; YgPending; $profiles | ConvertTo-Json | Set-Content -LiteralPath $tunfile -Encoding UTF8; "
        "Remove-NetFirewallRule -Group 'YaytsegateTunSwitch' -ErrorAction SilentlyContinue; "
        f"@({allowed}) | ForEach-Object {{ New-NetFirewallRule -DisplayName 'Yaytsegate: v2rayN while TUN starts' "
        "-Group 'YaytsegateTunSwitch' -Direction Outbound -Action Allow -Program $_ | Out-Null }; "
        # zapret (Discord Fix) sends v2rayN's packets again as "System", see firewall.YgKillSpecs
        "New-NetFirewallRule -DisplayName 'Yaytsegate: packet tools while TUN starts' -Group 'YaytsegateTunSwitch' "
        "-Direction Outbound -Action Allow -Program System -Protocol TCP -RemotePort 80,443,2053,2083,2087,2096,8443 | Out-Null; "
        "New-NetFirewallRule -DisplayName 'Yaytsegate: packet tools while TUN starts' -Group 'YaytsegateTunSwitch' "
        "-Direction Outbound -Action Allow -Program System -Protocol UDP -RemotePort 443,'19294-19344','50000-50100' | Out-Null; "
        "Set-NetFirewallProfile -All -Enabled True -DefaultOutboundAction Block; "
    )


def unlock_code():
    """Lifts the lock (in `finally`, whatever happens)."""
    return (
        "foreach($p in $saved){ Set-NetFirewallProfile -Name $p.Name -Enabled $p.Enabled "
        "-DefaultOutboundAction $p.DefaultOutboundAction }; "
        "YgCheckProfiles $profiles; "
        "Remove-NetFirewallRule -Group 'YaytsegateTunSwitch' -ErrorAction SilentlyContinue; "
        "if(Get-NetFirewallRule -ErrorAction Stop | Where-Object { $_.Group -eq 'YaytsegateTunSwitch' }){ throw 'rules' }; "
        "if(Test-Path -LiteralPath $tunfile){ Remove-Item -LiteralPath $tunfile -Force }; "
    )


def enable(root, run=None):
    """Turns TUN on now, together with the quiet start with Windows (v2rayn_setup): one UAC prompt."""
    if enabled(root):
        import v2rayn_setup
        if v2rayn_setup.tun_up():
            return "already"
    import v2rayn_setup
    v2rayn_setup.configure(Path(root) / gate.V2RAY_NAME, run=run)
    return "done"
