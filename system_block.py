"""System-wide blocks that hold without Yaytsegate: sites that don't open and programs that don't start.

Everything is written into Windows itself, so it keeps working when Yaytsegate is closed, turned off or removed:
* sites — the hosts file (every program asks Windows for the address and gets 0.0.0.0) and the browsers' own
  policies (URLBlocklist in Chrome, Edge, Brave…, WebsiteFilter in Firefox). The policies matter because a browser
  that goes through a proxy (a VPN client in proxy mode) never asks Windows for the address, so hosts alone is not
  enough there;
* programs — Image File Execution Options: Windows starts a harmless system program instead of the blocked one, for
  every way of launching it (shortcut, Explorer, another program).

Both need administrator rights, so they go through the helper task the firewall already uses (one UAC prompt when
it is installed). The helper reads the list itself and checks every entry again: only plain domain names, only
.exe names that are not part of Windows, of security software, of a VPN or of Yaytsegate. Its entries are marked,
so it only ever removes what it wrote. Limits, said in the window: a program can be renamed or copied under another
name; a site can be reached by its address or through another browser without policies; a VPN in TUN mode with its
own DNS resolves names past hosts — the browser policies still hold there.
"""
import re
import time

import automatic
import gate
from i18n import tr

FILE = gate.ENV / "system-block.json"           # {"sites": [...], "apps": [...], "patterns": [...]}
RESULT = gate.ENV / "system-block-result.txt"
MARK_BEGIN, MARK_END = "# Yaytsegate block begin", "# Yaytsegate block end"
DOMAIN = r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+([a-z]{2,63}|xn--[a-z0-9-]{2,59})$"
EXE = r"^[A-Za-z0-9_.\- ]{1,100}\.exe$"
CORE = ("explorer.exe", "svchost.exe", "winlogon.exe", "csrss.exe", "lsass.exe", "services.exe", "smss.exe",
        "wininit.exe", "dwm.exe", "taskmgr.exe", "regedit.exe", "cmd.exe", "powershell.exe", "pwsh.exe",
        "conhost.exe", "systray.exe", "mmc.exe", "rundll32.exe", "sihost.exe", "ctfmon.exe", "fontdrvhost.exe",
        "logonui.exe", "userinit.exe", "consent.exe", "msiexec.exe", "schtasks.exe", "taskhostw.exe",
        "runtimebroker.exe", "searchhost.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe",
        "applicationframehost.exe", "dllhost.exe", "wmiprvse.exe", "spoolsv.exe", "audiodg.exe", "sppsvc.exe",
        "msmpeng.exe", "mpcmdrun.exe", "nissrv.exe", "smartscreen.exe")


def critical():
    import admin_ops
    return admin_ops.CRITICAL


def site(text):
    """"https://www.Example.com/path" -> "example.com"; ValueError when it is not a site name."""
    host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", str(text or "").strip().lower()).split("/")[0].split("?")[0]
    host = host.split("@")[-1].split(":")[0].strip(".")
    host = host[4:] if host.startswith("www.") else host
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError(tr("Это не похоже на адрес сайта.", "This doesn't look like a site address.")) from None
    if not re.match(DOMAIN, host):
        raise ValueError(tr("Это не похоже на адрес сайта.", "This doesn't look like a site address."))
    return host


def app(text):
    """A path or a name -> "name.exe"; ValueError for a part of Windows, security software, a VPN or Yaytsegate."""
    name = re.split(r"[\\/]", str(text or "").strip().strip('"'))[-1]
    if not name.lower().endswith(".exe"):
        name += ".exe"
    if not re.match(EXE, name):
        raise ValueError(tr("Нужен файл программы (.exe).", "A program file (.exe) is needed."))
    if name.lower() in CORE or re.search(critical(), name, re.I):
        raise ValueError(tr("Эту программу нельзя запретить: она нужна Windows, защите, VPN или Яйцегейту.",
                            "This program can't be blocked: Windows, protection, a VPN or Yaytsegate needs it."))
    return name


def load():
    try:
        data = automatic.read_json(FILE)
    except (OSError, ValueError):
        data = None
    data = data if isinstance(data, dict) else {}
    return {"sites": [item for item in data.get("sites", []) if isinstance(item, str)],
            "apps": [item for item in data.get("apps", []) if isinstance(item, str)],
            "patterns": [item for item in data.get("patterns", []) if isinstance(item, str)]}


def chromium_patterns(sites):
    return list(sites)


def firefox_patterns(sites):
    return [pattern for name in sites for pattern in (f"*://{name}/*", f"*://*.{name}/*")]


def policy_change(sites, previous):
    """change(root) for policy_sync: our URLBlocklist / WebsiteFilter entries become `sites`, others stay."""
    import winreg as reg
    import privacy_guard

    def rewrite(root, path, wanted):
        full = root + "\\" + path
        try:
            with reg.CreateKeyEx(reg.HKEY_CURRENT_USER, full, 0, reg.KEY_ALL_ACCESS) as key:
                values, index = {}, 0
                while True:
                    try:
                        name, value, _kind = reg.EnumValue(key, index)
                    except OSError:
                        break
                    values[name] = value
                    index += 1
                for name, value in values.items():
                    if value in previous or value in wanted:
                        reg.DeleteValue(key, name)
                taken = {name for name, value in values.items() if value not in previous and value not in wanted}
                number = 1
                for pattern in wanted:
                    while str(number) in taken:
                        number += 1
                    reg.SetValueEx(key, str(number), 0, reg.REG_SZ, pattern)
                    taken.add(str(number))
        except OSError:
            pass

    def change(root):
        for path in privacy_guard.CHROMIUM.values():
            rewrite(root, path + "\\URLBlocklist", chromium_patterns(sites))
        rewrite(root, privacy_guard.FIREFOX + "\\WebsiteFilter\\Block", firefox_patterns(sites))
    return change


def policy_paths():
    """Extra policy keys the helper may write (added to policy_sync.managed())."""
    import privacy_guard
    return [path + "\\URLBlocklist" for path in privacy_guard.CHROMIUM.values()] + \
        [privacy_guard.FIREFOX + "\\WebsiteFilter\\Block"]


def script():
    """PowerShell for the helper: the hosts section and the launch blocks follow system-block.json."""
    import integration
    core = ",".join(f"'{name}'" for name in CORE)
    return (
        f"$sbf={integration.literal(FILE)}; $sbr={integration.literal(RESULT)}; "
        "if(Test-Path -LiteralPath $sbf){ try { "
        f"$crit='{critical()}'; $j=Get-Content -Raw -LiteralPath $sbf | ConvertFrom-Json; "
        "$h=Join-Path $env:SystemRoot 'System32\\drivers\\etc\\hosts'; "
        "$old=@(Get-Content -LiteralPath $h -ErrorAction SilentlyContinue); $out=@(); $skip=$false; "
        f"foreach($l in $old){{ if($l -eq '{MARK_BEGIN}'){{ $skip=$true; continue }}; "
        f"if($l -eq '{MARK_END}'){{ $skip=$false; continue }}; if(-not $skip){{ $out+=$l }} }}; "
        "$s=0; $add=@(); foreach($d in @($j.sites)){ "
        f" if(($d -is [string]) -and ($d -cmatch '{DOMAIN}')){{ $add+=('0.0.0.0 '+$d); $add+=('0.0.0.0 www.'+$d); "
        "$add+=(':: '+$d); $add+=(':: www.'+$d); $s++ } }; "
        f"if($add.Count){{ $out+='{MARK_BEGIN}'; $out+=$add; $out+='{MARK_END}' }}; "
        "if(($out -join \"`n\") -ne ($old -join \"`n\")){ Set-Content -LiteralPath $h -Value $out -Encoding ASCII; "
        "ipconfig /flushdns | Out-Null }; "
        "$ifeo='HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options'; "
        f"$core=@({core}); $dbg=Join-Path $env:SystemRoot 'System32\\systray.exe'; "
        "$want=@(foreach($a in @($j.apps)){ "
        f" if(($a -is [string]) -and ($a -match '{EXE}') -and ($a -notmatch $crit) -and ($core -notcontains $a.ToLower())){{ $a.ToLower() }} }}); "
        "foreach($k in @(Get-ChildItem -LiteralPath $ifeo -ErrorAction SilentlyContinue)){ "
        " if(((Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue).YaytsegateBlock -eq 1) -and "
        "($want -notcontains $k.PSChildName.ToLower())){ "
        "  Remove-ItemProperty -LiteralPath $k.PSPath -Name Debugger,YaytsegateBlock -ErrorAction SilentlyContinue } }; "
        "$n=0; foreach($a in $want){ $p=Join-Path $ifeo $a; $e=Get-ItemProperty -LiteralPath $p -ErrorAction SilentlyContinue; "
        " if($e -and $e.Debugger -and ($e.YaytsegateBlock -ne 1)){ continue }; "
        " if(-not (Test-Path -LiteralPath $p)){ New-Item -Path $p -Force | Out-Null }; "
        " New-ItemProperty -LiteralPath $p -Name Debugger -Value $dbg -PropertyType String -Force | Out-Null; "
        " New-ItemProperty -LiteralPath $p -Name YaytsegateBlock -Value 1 -PropertyType DWord -Force | Out-Null; $n++ }; "
        "Set-Content -LiteralPath $sbr -Value ('ok '+$s+' '+$n) -Encoding UTF8 "
        "} catch { Set-Content -LiteralPath $sbr -Value ('error '+$_.Exception.Message) -Encoding UTF8 } }; "
    )


def run_helper(allow_prompt=True, wait=40.0):
    import diagnostics
    import firewall
    import integration
    RESULT.unlink(missing_ok=True)
    state = firewall.helper_state()
    if state == "ok":
        integration.ps(f"Start-ScheduledTask -TaskPath '\\' -TaskName {integration.literal(firewall.HELPER)}",
                       tr("Системные запреты", "System blocks"))
    elif allow_prompt:
        firewall.install_helper()
    else:
        raise OSError(tr("Нужно разрешение администратора.", "Administrator permission is needed."))
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline and not firewall.answered(RESULT):
        time.sleep(.3)
    try:
        answer = RESULT.read_text(encoding="utf-8-sig").strip()
    except OSError:
        raise OSError(tr("Помощник не ответил. Попробуйте ещё раз.", "The helper did not answer. Try again.")) from None
    diagnostics.log("system-block", answer[:200])
    if not answer.startswith("ok"):
        raise OSError(answer.removeprefix("error ").strip())
    parts = answer.split()
    return int(parts[1]), int(parts[2])


def apply(sites, apps, *, allow_prompt=True):
    """Make Windows hold exactly these blocks. Returns (sites, programs) the helper put in place."""
    import policy_sync
    sites = sorted(dict.fromkeys(site(item) for item in sites))
    apps = sorted(dict.fromkeys(app(item) for item in apps), key=str.lower)
    previous = load()["patterns"]
    patterns = chromium_patterns(sites) + firefox_patterns(sites)
    automatic.write_json(FILE, {"sites": sites, "apps": apps, "patterns": sorted(set(previous) | set(patterns))})
    policy_sync.run(policy_change(sites, set(previous) | set(patterns)), allow_prompt)
    automatic.write_json(FILE, {"sites": sites, "apps": apps, "patterns": patterns})
    done = run_helper(allow_prompt)
    if done[0] < len(sites) or done[1] < len(apps):
        raise OSError(tr(f"Запретить получилось не всё. Сайтов: {done[0]} из {len(sites)}, программ: {done[1]} из "
                         f"{len(apps)}. Возможно, мешает другая программа, которая следит за запуском.",
                         f"Not everything was forbidden. Sites: {done[0]} of {len(sites)}, programs: {done[1]} of "
                         f"{len(apps)}. Another program that watches starts may be in the way."))
    return done
