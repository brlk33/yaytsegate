"""Discord Fix inside Yaytsegate: zapret's winws makes Discord voice and the app work where the provider breaks
them, and touches nothing else.

How it runs. winws needs administrator rights (its WinDivert driver sees the packets). One administrator prompt
installs it: the files are copied to a folder only administrators can change (ProgramData\\Yaytsegate\\zapret),
their SHA-256 is checked, and a task «Yaytsegate Discord» starts at logon with a fixed script inside the task
itself (an elevated task never runs a file a user could change). The script only reads one small file of this
user, {"on": true/false, "with_discord": true/false}, and writes back what it does. So the tray switches the fix
on and off without new prompts.

What the fix touches. Only Discord: its domains and addresses (the lists of zapret-discord-youtube), only on the
real network card (traffic inside a VPN tunnel is not seen), never the addresses of VPN servers. The strategy is
the one that worked on this computer before («general (ALT9)», the Discord-only part).

Games. Some games refuse to start, or lose their network, while the WinDivert driver is loaded (Minecraft
Launcher among them). While such a game runs the fix pauses itself and unloads the driver; it comes back when
the game is closed.
"""
import hashlib
import json
import sys
import time
from pathlib import Path

import automatic
import gate
import integration
from i18n import tr

TASK = "Yaytsegate Discord"
FOLDER = r"C:\ProgramData\Yaytsegate\zapret"
WANT = gate.ENV / "discord-fix.json"
STATE = gate.ENV / "discord-fix-state.json"
CODE = ("winws.exe", "WinDivert.dll", "WinDivert64.sys", "cygwin1.dll")
DATA = ("quic_initial_www_google_com.bin", "list-discord.txt", "ipset-discord.txt", "list-exclude.txt")
GAMES = ("Minecraft", "MinecraftLauncher", "Minecraft.Windows")   # + java with .minecraft in its command


def source():
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / "assets" / "zapret"


def hashes(folder=None):
    folder = Path(folder or source())
    return {name: hashlib.sha256((folder / name).read_bytes()).hexdigest().upper() for name in CODE}


def arguments(folder=FOLDER):
    """The winws command line: «general (ALT9)», Discord only, VPN servers excluded. $wan is filled in by the
    script with the real network card."""
    d = folder.rstrip("\\") + "\\"
    skip = f"--ipset-exclude={d}vpn-exclude.txt"
    lists = f"--hostlist={d}list-discord.txt --hostlist-exclude={d}list-exclude.txt"
    quic = f"{d}quic_initial_www_google_com.bin"
    profiles = [
        f"--filter-udp=443 {skip} {lists} --dpi-desync=fake --dpi-desync-repeats=6 --dpi-desync-fake-quic={quic}",
        f"--filter-udp=19294-19344,50000-50100 {skip} --filter-l7=discord,stun --dpi-desync=fake "
        f"--dpi-desync-fake-discord={quic} --dpi-desync-fake-stun={quic} --dpi-desync-repeats=6",
        f"--filter-tcp=2053,2083,2087,2096,8443 {skip} --hostlist-domains=discord.media --dpi-desync=hostfakesplit "
        "--dpi-desync-repeats=4 --dpi-desync-fooling=ts --dpi-desync-hostfakesplit-mod=host=ozon.ru",
        f"--filter-tcp=80,443 {skip} {lists} --dpi-desync=hostfakesplit --dpi-desync-repeats=4 "
        "--dpi-desync-fooling=ts,md5sig --dpi-desync-hostfakesplit-mod=host=ozon.ru",
        f"--filter-udp=443 {skip} --ipset={d}ipset-discord.txt --hostlist-exclude={d}list-exclude.txt "
        f"--dpi-desync=fake --dpi-desync-repeats=6 --dpi-desync-fake-quic={quic}",
        f"--filter-tcp=80,443 {skip} --ipset={d}ipset-discord.txt --hostlist-exclude={d}list-exclude.txt "
        "--dpi-desync=hostfakesplit --dpi-desync-repeats=4 --dpi-desync-fooling=ts "
        "--dpi-desync-hostfakesplit-mod=host=ozon.ru",
    ]
    return ("--wf-iface=$wan --wf-tcp=80,443,2053,2083,2087,2096,8443 --wf-udp=443,19294-19344,50000-50100 "
            + " --new ".join(profiles))


def supervisor_script(sums=None):
    """The loop the elevated task runs (inline in the task). Every 2 s: what the person wants, whether Discord
    or a game runs, and winws started or stopped to match."""
    sums = sums or hashes()
    table = "@{" + "; ".join(f"{integration.literal(k)}={integration.literal(v)}" for k, v in sums.items()) + "}"
    games = ",".join(integration.literal(name) for name in GAMES)
    args = arguments().replace("$wan", "' + $wan + '")
    return (
        "$ErrorActionPreference='Continue'; "
        f"$Dir={integration.literal(FOLDER)}; $Want={integration.literal(WANT)}; $Stat={integration.literal(STATE)}; "
        f"$Sums={table}; $Games=@({games}); $Vpn='v2rayN','xray','sing-box','mihomo','Hiddify','HiddifyCli'; "
        "$m=New-Object Threading.Mutex($false,'Global\\Yaytsegate.Discord'); if(-not $m.WaitOne(0)){ exit 0 }; "
        "function YgFiles(){ foreach($k in $Sums.Keys){ $f=Join-Path $Dir $k; "
        "  if(-not (Test-Path -LiteralPath $f)){ return $false }; "
        "  if((Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash -ne $Sums[$k]){ return $false } }; $true }; "
        "function YgWan(){ foreach($r in @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
        "  Sort-Object { $_.RouteMetric + $_.InterfaceMetric })){ $a=Get-NetAdapter -InterfaceIndex $r.ifIndex -ErrorAction SilentlyContinue; "
        "  if($a -and $a.Status -eq 'Up' -and $a.HardwareInterface -and (($a.InterfaceDescription+' '+$a.Name) -notmatch "
        "  '(?i)wintun|wireguard|tap-|\\btun\\b|vpn|radmin|virtual|hyper-v|loopback')){ return [int]$r.ifIndex } }; "
        "  $a=Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up' | Select-Object -First 1; "
        "  if($a){ return [int]$a.ifIndex }; return 0 }; "
        "function YgGame(){ foreach($n in $Games){ if(Get-Process -Name $n -ErrorAction SilentlyContinue){ return $n } }; "
        "  foreach($p in @(Get-CimInstance Win32_Process -Filter \"Name='javaw.exe' OR Name='java.exe'\" -ErrorAction SilentlyContinue)){ "
        "   if([string]$p.CommandLine -match '(?i)\\.minecraft|minecraft'){ return 'Minecraft' } }; return '' }; "
        "function YgVpnIps(){ $ips=@('127.0.0.1/32'); $ids=@(Get-Process -Name $Vpn -ErrorAction SilentlyContinue | ForEach-Object Id); "
        "  if($ids.Count){ foreach($c in @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $ids -contains $_.OwningProcess })){ "
        "   $ip=[string]$c.RemoteAddress; if($ip -notmatch '^(127\\.|0\\.|::1$|::$|169\\.254\\.|fdfe:)'){ "
        "    $ips+=$(if($ip -like '*:*'){ $ip+'/128' } else { $ip+'/32' }) } } }; "
        "  [IO.File]::WriteAllText((Join-Path $Dir 'vpn-exclude.txt'), ((@($ips | Select-Object -Unique)) -join \"`r`n\")+\"`r`n\") }; "
        "function YgSay($state, $note){ try { [IO.File]::WriteAllText($Stat, (@{state=$state; note=$note; "
        "  at=[int][double]::Parse((Get-Date -UFormat %s))} | ConvertTo-Json -Compress)) } catch { } }; "
        "$last=''; $vpnAt=[DateTime]::MinValue; "
        "while($true){ "
        " $w=$null; try { $w=Get-Content -Raw -LiteralPath $Want -ErrorAction Stop | ConvertFrom-Json } catch { }; "
        " $on=[bool]($w -and $w.on -eq $true); $withDiscord=-not ($w -and $w.with_discord -eq $false); "
        " $game=YgGame; $discord=[bool](Get-Process -Name 'Discord' -ErrorAction SilentlyContinue); "
        " $run=$on -and -not $game -and ((-not $withDiscord) -or $discord); "
        " $p=@(Get-Process -Name 'winws' -ErrorAction SilentlyContinue); "
        " if($run -and -not $p.Count){ "
        "  if(YgFiles){ YgVpnIps; $vpnAt=Get-Date; $wan=YgWan; "
        "   netsh interface tcp set global timestamps=enabled | Out-Null; "
        f"   $a='{args}'; if(-not $wan){{ $a=$a -replace '--wf-iface=0 ','' }}; "
        "   Start-Process -FilePath (Join-Path $Dir 'winws.exe') -ArgumentList $a -WorkingDirectory $Dir -WindowStyle Hidden; "
        "   Start-Sleep 2; if(Get-Process -Name 'winws' -ErrorAction SilentlyContinue){ YgSay 'on' '' } else { YgSay 'failed' 'winws' } "
        "  } else { YgSay 'damaged' '' } "
        " } elseif(-not $run -and $p.Count){ $p | Stop-Process -Force -ErrorAction SilentlyContinue; "
        "  if($game){ Start-Sleep 1; sc.exe stop WinDivert | Out-Null } } "
        " elseif($run -and ((Get-Date)-$vpnAt).TotalSeconds -gt 60){ YgVpnIps; $vpnAt=Get-Date }; "
        " $now=$(if(-not $on){ 'off' } elseif($game){ 'paused' } elseif(-not $run){ 'waiting' } "
        "  elseif(Get-Process -Name 'winws' -ErrorAction SilentlyContinue){ 'on' } else { 'failed' }); "
        " if($now -ne $last){ YgSay $now $game; $last=$now }; "
        " Start-Sleep -Seconds 2 }"
    )


def task_code(script):
    """Writes the supervisor's script and registers its task; $task and $user are set by the caller."""
    import firewall
    program, args = firewall.launch(script)
    return (
        firewall.store_code(script) +
        f"$a=New-ScheduledTaskAction -Execute {integration.literal(program)} -Argument {integration.literal(args)}; "
        "$t=New-ScheduledTaskTrigger -AtLogOn -User $user; "
        "$p=New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest; "
        "$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew "
        "-ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1); "
        "Register-ScheduledTask -TaskPath '\\' -TaskName $task -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null; "
    )


def renew_code(user=None):
    """Put the task of an installed Discord Fix on the current script, without stopping what runs now; "" when
    it is not installed. Up to 1.19.0 the script was packed, and Defender stops such scripts."""
    import firewall
    try:
        if not installed() or hashes(Path(FOLDER)) != hashes(source()):
            return ""
    except OSError:
        return ""
    return (f"$task={integration.literal(TASK)}; $user={integration.literal(user or firewall.current_user())}; " +
            task_code(supervisor_script(hashes(source()))))


def install_code(user=None):
    """Run as administrator once: protected folder, files checked, the task registered and started."""
    import firewall
    src = source()
    sums = hashes(src)
    copies = "; ".join(
        f"Copy-Item -LiteralPath {integration.literal(src / name)} -Destination $Dir -Force"
        for name in (*CODE, *DATA))
    checks = "; ".join(
        f"if((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $Dir {integration.literal(name)})).Hash -ne "
        f"{integration.literal(digest)}){{ throw 'file check failed: {name}' }}" for name, digest in sums.items())
    return (
        f"$Dir={integration.literal(FOLDER)}; $task={integration.literal(TASK)}; "
        f"$user={integration.literal(user or firewall.current_user())}; "
        "Stop-ScheduledTask -TaskPath '\\' -TaskName $task -ErrorAction SilentlyContinue; "
        "Get-Process -Name 'winws' -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 1; "
        "New-Item -ItemType Directory -Force -Path $Dir | Out-Null; "
        "icacls $Dir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null; "
        + copies + "; " + checks + "; "
        + task_code(supervisor_script(sums)) +
        "Start-ScheduledTask -TaskPath '\\' -TaskName $task"
    )


def remove_code():
    return (
        f"$task={integration.literal(TASK)}; "
        "Stop-ScheduledTask -TaskPath '\\' -TaskName $task -ErrorAction SilentlyContinue; "
        "Unregister-ScheduledTask -TaskPath '\\' -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue; "
        "Get-Process -Name 'winws' -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 1; "
        "sc.exe stop WinDivert | Out-Null; "
        f"Remove-Item -LiteralPath {integration.literal(FOLDER)} -Recurse -Force -ErrorAction SilentlyContinue"
    )


# ------------------------------------------------------------------ for the window and the tray

def installed():
    import subprocess
    result = subprocess.run(["schtasks", "/Query", "/TN", "\\" + TASK], capture_output=True,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return result.returncode == 0


def wanted():
    try:
        data = automatic.read_json(WANT)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def is_on():
    return wanted().get("on") is True


def status():
    """("off" | "on" | "paused" | "waiting" | "failed" | "damaged" | "starting", game)."""
    try:
        data = automatic.read_json(STATE)
    except (OSError, ValueError):
        data = {}
    state = data.get("state") if isinstance(data, dict) else None
    if is_on() and state in (None, "off"):
        return "starting", ""
    return state or "off", (data.get("note") or "") if isinstance(data, dict) else ""


def describe():
    state, game = status()
    return {"on": tr("работает", "on"), "off": tr("выключен", "off"),
            "paused": tr(f"пауза, пока открыт {game or 'игра'}", f"paused while {game or 'a game'} runs"),
            "waiting": tr("включится с Discord", "starts with Discord"),
            "starting": tr("запускается…", "starting…"),
            "failed": tr("не запустился", "didn't start"),
            "damaged": tr("файлы повреждены, переустанови Яйцегейт", "files are damaged, reinstall Yaytsegate")}.get(state, state)


def set_on(on, *, allow_prompt=True):
    """Switch the fix. The first time this installs it (one administrator prompt)."""
    data = wanted()
    data.update(on=bool(on))
    data.setdefault("with_discord", True)
    automatic.write_json(WANT, data)
    if on and not installed():
        if not allow_prompt:
            raise OSError(tr("Discord Fix ещё не установлен.", "Discord Fix is not installed yet."))
        import firewall
        firewall.elevated(install_code(), tr("Установка Discord Fix", "Installing Discord Fix"))
    elif on:
        import subprocess
        subprocess.run(["schtasks", "/Run", "/TN", "\\" + TASK], capture_output=True,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    deadline = time.monotonic() + 6
    while on and time.monotonic() < deadline and status()[0] == "starting":
        time.sleep(.4)
    return status()


def set_with_discord(value):
    data = wanted()
    data.update(with_discord=bool(value))
    automatic.write_json(WANT, data)


def remove():
    import firewall
    firewall.elevated(remove_code(), tr("Удаление Discord Fix", "Removing Discord Fix"))
    WANT.unlink(missing_ok=True)
    STATE.unlink(missing_ok=True)


def other_fix():
    """A separate Discord Fix / zapret already runs (not ours): two at once break each other. The path of an
    elevated process can't be read from here, so «ours» is told by our own state."""
    import psutil
    running = any((process.info["name"] or "").casefold() == "winws.exe"
                  for process in psutil.process_iter(["name"]))
    return running and status()[0] != "on"
