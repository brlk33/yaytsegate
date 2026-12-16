"""Administrator changes without a UAC prompt each time: through the helper task the firewall already uses.

Only two fixed kinds of change exist, and the helper's own script checks every request again (the request file is
written by an ordinary process, so it is not trusted):
- a scheduled task is enabled or disabled: never under \\Microsoft\\, never a security, VPN or driver task;
- a service's start is set to Manual or Automatic (never Disabled): never a service of Windows itself (its file in
  the Windows folder), never a security, VPN or driver service.
At most MAX requests per run. Anything else in the file is ignored and counted as refused.

Without the helper (never set up, or an older version) the first change installs it: one UAC prompt, after which
there are none.
"""
import time

import automatic
import gate
from i18n import tr

OPS = gate.ENV / "admin-ops.json"
RESULT = gate.ENV / "admin-result.txt"
MAX = 20
# The same words as privacy_audit.CRITICAL: what the audit never offers to turn off is refused here too.
CRITICAL = (r"defender|antivirus|antimalware|kaspersky|\beset\b|avast|\bavg\b|bitdefender|norton|mcafee|"
            r"malwarebytes|sophos|drweb|dr\.web|firewall|security|wireguard|openvpn|v2ray|xray|sing-?box|"
            r"clash|yaytsegate|nvidia|amd|intel|realtek|audio|bluetooth|driver|wscsvc|mpssvc|windefend|bfe")
NAME = r"^[A-Za-z0-9_.\- ]{1,120}$"


def task(path, name, enabled):
    return {"op": "task", "p": path, "n": name, "e": bool(enabled)}


def service(name, start):
    if start not in ("Manual", "Automatic"):
        raise ValueError(start)
    return {"op": "service", "n": name, "s": start}


def script():
    """PowerShell for the helper. Every check is made here, with administrator rights, not in the app."""
    import integration
    return (
        f"$aops={integration.literal(OPS)}; $ares={integration.literal(RESULT)}; "
        "if(Test-Path -LiteralPath $aops){ try { "
        f"$crit='{CRITICAL}'; $okname='{NAME}'; $win=$env:SystemRoot; $done=0; $refused=0; $i=0; "
        "foreach($o in @((Get-Content -Raw -LiteralPath $aops | ConvertFrom-Json) | ForEach-Object { $_ })){ "
        f" $i++; if($i -gt {MAX}){{ $refused++; continue }}; "
        " try { "
        "  if($o.op -eq 'task'){ "
        "   $p=[string]$o.p; $n=[string]$o.n; "
        "   if(($p -like '\\Microsoft\\*') -or (($p+' '+$n) -match $crit) -or -not ($p.StartsWith('\\') -and $p.EndsWith('\\'))){ $refused++; continue }; "
        "   $t=Get-ScheduledTask -TaskPath $p -TaskName $n -ErrorAction Stop; "
        "   $exe=(@($t.Actions | ForEach-Object { [string]$_.Execute }) -join ' '); "
        "   if($exe -match $crit){ $refused++; continue }; "
        "   if($o.e -eq $true){ Enable-ScheduledTask -InputObject $t | Out-Null } else { Disable-ScheduledTask -InputObject $t | Out-Null }; $done++ "
        "  } elseif($o.op -eq 'service'){ "
        "   $n=[string]$o.n; $s=[string]$o.s; "
        "   if(($n -notmatch $okname) -or ($s -notin 'Manual','Automatic')){ $refused++; continue }; "
        "   $c=Get-CimInstance Win32_Service -Filter (\"Name='\"+$n+\"'\") -ErrorAction Stop; "
        "   if(-not $c){ $refused++; continue }; "
        "   $path=([string]$c.PathName).Trim('\"'); "
        "   if($path.StartsWith($win, [StringComparison]::OrdinalIgnoreCase) -or (($n+' '+$c.DisplayName+' '+$path) -match $crit)){ $refused++; continue }; "
        "   Set-Service -Name $n -StartupType $s; $done++ "
        "  } else { $refused++ } "
        " } catch { $refused++ } }; "
        "Remove-Item -LiteralPath $aops; Set-Content -LiteralPath $ares -Value ('ok '+$done+' refused '+$refused) -Encoding UTF8 "
        "} catch { Set-Content -LiteralPath $ares -Value ('error '+$_.Exception.Message) -Encoding UTF8 } }; "
    )


def parse(text):
    """"ok 2 refused 1" -> (2, 1); an error raises OSError with the helper's words."""
    parts = text.split()
    if not parts or parts[0] != "ok":
        raise OSError(text.removeprefix("error ").strip() or tr("Помощник не ответил.", "The helper did not answer."))
    try:
        return int(parts[1]), int(parts[3]) if len(parts) > 3 else 0
    except (IndexError, ValueError):
        return 0, 0


def run(ops, stage, *, allow_prompt=True, wait=30.0):
    """Hand the requests to the helper and wait for its answer. Raises OSError if any was not done."""
    import diagnostics
    import firewall
    import integration
    if not ops:
        return 0
    automatic.write_json(OPS, ops[:MAX])
    RESULT.unlink(missing_ok=True)
    state = firewall.helper_state()
    diagnostics.log("admin", f"{len(ops)} requests, helper {state}")
    if state == "ok":
        integration.ps(f"Start-ScheduledTask -TaskPath '\\' -TaskName {integration.literal(firewall.HELPER)}", stage)
    elif allow_prompt:
        firewall.install_helper()      # one UAC prompt; the fresh helper runs at once and reads the requests
    else:
        OPS.unlink(missing_ok=True)
        raise OSError(tr("Нужно разрешение администратора.", "Administrator permission is needed."))
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline and not firewall.answered(RESULT):
        time.sleep(.2)
    try:
        answer = RESULT.read_text(encoding="utf-8-sig").strip()
    except OSError:
        raise OSError(tr("Помощник не ответил. Попробуйте ещё раз.", "The helper did not answer. Try again.")) from None
    diagnostics.log("admin", answer[:200])
    done, refused = parse(answer)
    if refused or done < len(ops):
        raise OSError(tr("Это часть Windows, защита или VPN. Яйцегейт такое не выключает.",
                         "This is part of Windows, protection or a VPN. Yaytsegate doesn't turn these off."))
    return done
