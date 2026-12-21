"""Windows Firewall rules that keep rule apps from reaching the internet past the gate, and the system-wide
kill switch.

Each app with a rule gets one outbound Block rule for every address except loopback, so it can
only talk to the local gate or proxy. Setup registers an elevated helper task once (one UAC
prompt); afterwards the app asks that task to resync the rules without prompting again.

The system-wide kill switch ("Без VPN — без интернета" for every program) is the firewall's own default:
outbound traffic is blocked for every program, and only the VPN app's executables, Yaytsegate's core,
Windows' DNS and DHCP, the local network and a VPN (TUN) adapter are allowed. It lives in Windows Firewall,
so it works from boot, before any window or the core starts, and it holds when the VPN or Yaytsegate
crashes (it fails closed). The previous default is saved and put back when the switch is turned off.
The helper is the only thing with administrator rights, and it runs one fixed script that only reads two
lists (programs to block, the kill-switch settings) and checks every path against a strict pattern.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import time

import automatic
import gate
from i18n import tr
import integration
import product

GROUP = product.APP_ID + " strict"
HELPER = product.APP_ID + " Firewall"
WANTED = gate.ENV / "firewall-programs.json"
BLOCKED = gate.ENV / "network-blocked.json"  # apps the user cut off from the network
RESULT = gate.ENV / "firewall-result.txt"
KILL = gate.ENV / "kill-switch.json"             # {"on": bool, "allow": [exe, ...], "lan": bool}
KILL_MUTED = gate.ENV / "kill-switch-rules.json"        # other programs' rules turned off while it is on
KILL_PREVIOUS = gate.ENV / "kill-switch-previous.json"  # the firewall defaults before the switch
KILL_GROUP = product.APP_ID + " kill switch"
TUN_PATTERN = "Wintun|WireGuard|TAP-Windows|sing-?box|Hiddify|Clash|Mihomo|xray|v2ray|OpenVPN|tun"
LAN = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fe80::/10", "fc00::/7",
       "224.0.0.0/4", "255.255.255.255")
EXE_PATTERN = r'\A[A-Za-z]:\\(?!\.{1,2}\\)(?!.*\\\.{1,2}\\)[^:*?"<>|\x00-\x1f/%]+\.exe\z'
REMOTE = ("0.0.0.0-126.255.255.255", "128.0.0.0-255.255.255.255",
          "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")


# Rules are applied by difference, never "delete the group, then build it again" (that left the protected
# apps with a direct way out and the VPN without its allows for seconds on every sync). Each rule carries a
# key of its own parameters in its Description: a rule that is already there with the same key stays
# untouched, new ones are added first and only then the ones nobody wants any more are removed. If an
# addition fails, nothing is removed: the last working set stays in force. Only rules of our own groups are
# ever touched.
#
# YgApply is the whole helper: the elevated task runs it with this user's files, and the Start menu recovery
# (recovery.ps1, no window, tray or core needed) runs the very same function.
TUN_GROUP = "YaytsegateTunSwitch"
TUN_PREVIOUS = gate.ENV / "tun-switch-previous.json"   # the profiles before a TUN switch closed the firewall
REQUEST = gate.ENV / "firewall-request.txt"            # the id of the latest request; the result echoes it

SYNC_CONSTANTS = (
    f"$YgApp={integration.literal(product.APP_ID)}; $YgExe={integration.literal(EXE_PATTERN)}; "
    f"$YgTun={integration.literal(TUN_PATTERN)}; "
    "$YgLan=@(" + ",".join(integration.literal(item) for item in LAN) + "); "
    "$YgRemote=@(" + ",".join(integration.literal(item) for item in REMOTE) + "); "
)

SYNC_FUNCTIONS = SYNC_CONSTANTS + r"""
function YgKey($s){
 $parts=foreach($name in ($s.Keys | Sort-Object)){ $name+'='+((@($s[$name]) | ForEach-Object { [string]$_ }) -join ',') };
 $bytes=[Text.Encoding]::UTF8.GetBytes(($parts -join ';'));
 $hash=[Security.Cryptography.SHA256]::Create().ComputeHash($bytes);
 'yg1:'+(($hash[0..11] | ForEach-Object { $_.ToString('x2') }) -join '')
}
function YgSync($g, $specs){
 $have=@{}; foreach($r in @(Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue)){
  if([string]$r.Description -notmatch '^yg1:[a-f0-9]{24}$'){ continue }
  $key=[string]$r.Description
  if(([string]$r.Enabled -eq 'False') -or ($r.Direction -and [string]$r.Direction -ne 'Outbound') -or
     ($r.Profile -and [string]$r.Profile -ne 'Any')){ $key='replace' }
  $have[[string]$r.Name]=$key
 };
 $want=@{}; foreach($s in @($specs)){ $want[(YgKey $s)]=$s };
 $kept=@{}; foreach($name in @($have.Keys)){ $key=$have[$name]; if($want.ContainsKey($key) -and -not $kept.ContainsKey($key)){ $kept[$key]=$name } };
 foreach($key in @($want.Keys)){ if(-not $kept.ContainsKey($key)){ $s=$want[$key];
  try { New-NetFirewallRule @s -Group $g -Description $key -Direction Outbound -Profile Any -ErrorAction Stop | Out-Null; $script:ygchanged++ }
  catch {
   # an adapter Windows lists but won't take in a rule (hidden, gone a moment ago) is skipped; any other
   # failure stops here, before anything is removed
   if($s.ContainsKey('InterfaceAlias') -and $s.Action -eq 'Allow'){ $script:ygskipped++ }
   elseif($s.ContainsKey('InterfaceAlias')){ $s.Remove('InterfaceAlias'); New-NetFirewallRule @s -Group $g -Description (YgKey $s) -Direction Outbound -Profile Any -ErrorAction Stop | Out-Null; $script:ygchanged++; $script:ygskipped++ }
   else { throw }
  } } };
 $keep=@($kept.Values);
 foreach($name in @($have.Keys)){ if($keep -notcontains $name){ Remove-NetFirewallRule -Name $name -ErrorAction Stop; $script:ygchanged++ } }
}
$script:ygchanged=0; $script:ygdamaged=@(); $script:ygskipped=0;
function YgRead($path){
 if(-not (Test-Path -LiteralPath $path)){ return $null }
 try { return (Get-Content -Raw -LiteralPath $path -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop) }
 catch { $script:ygdamaged+=[IO.Path]::GetFileName($path); return $null }
}
function YgProfiles($store){
 @(Get-NetFirewallProfile -PolicyStore $store | ForEach-Object { [ordered]@{name=[string]$_.Name; enabled=[string]$_.Enabled; outbound=[string]$_.DefaultOutboundAction} })
}
function YgBlocked(){ @(Get-NetFirewallProfile -PolicyStore PersistentStore | Where-Object { [string]$_.DefaultOutboundAction -eq 'Block' }).Count -gt 0 }
function YgValidProfiles($items, $withEnabled){
 $ok=@($items | Where-Object { $_ -and ($_.name -in 'Domain','Private','Public') -and ($_.action -in 'Allow','Block','NotConfigured') -and
  ((-not $withEnabled) -or ($_.enabled -in 'True','False','NotConfigured')) });
 if($ok.Count -ge 1 -and $ok.Count -eq @($items | Where-Object { $_ }).Count){ return ,$ok } return $null
}
function YgSavePrevious($prev, $tungroup){
 if(Test-Path -LiteralPath $prev){ return }
 # a Block left by a cut-off TUN switch is not the user's own default: never save it as "previous"
 $tunleft=@(Get-NetFirewallRule -Group $tungroup -ErrorAction SilentlyContinue).Count -gt 0;
 @(Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object { $a=[string]$_.DefaultOutboundAction;
   if($tunleft -and $a -eq 'Block'){ $a='NotConfigured' }; @{name=[string]$_.Name; action=$a} }) | ConvertTo-Json | Set-Content -LiteralPath $prev -Encoding UTF8
}
function YgRestorePrevious($prev){
 if(-not (Test-Path -LiteralPath $prev)){ return 'none' }
 $items=YgValidProfiles @(YgRead $prev) $false;
 if(-not $items){ return 'damaged' }
 # only where our Block still stands: a value Windows, an administrator or another program set since then stays
 foreach($e in $items){ $now=[string](Get-NetFirewallProfile -PolicyStore PersistentStore -Name $e.name).DefaultOutboundAction;
  if($now -eq 'Block'){ Set-NetFirewallProfile -Name $e.name -DefaultOutboundAction $e.action } };
 Remove-Item -LiteralPath $prev -Force -ErrorAction SilentlyContinue; return 'restored'
}
function YgTunLeftover($tunfile, $tungroup, $minAge){
 # the temporary Block of an interrupted "turn on TUN": put back what that switch saved before closing
 $rules=@(Get-NetFirewallRule -Group $tungroup -ErrorAction SilentlyContinue); $has=Test-Path -LiteralPath $tunfile;
 if(-not $rules.Count -and -not $has){ return 'none' }
 if($has -and (((Get-Date)-(Get-Item -LiteralPath $tunfile).LastWriteTime).TotalSeconds -lt $minAge)){ return 'running' }
 if(-not $has){ return 'unknown' }
 $items=YgValidProfiles @(YgRead $tunfile) $true;
 if(-not $items){ return 'damaged' }
 if($rules.Count){
  foreach($e in $items){ Set-NetFirewallProfile -Name $e.name -Enabled $e.enabled -DefaultOutboundAction $e.action -ErrorAction Stop }
 }
 YgCheckProfiles $items
 $rules | Remove-NetFirewallRule -ErrorAction Stop
 if(Get-NetFirewallRule -ErrorAction Stop | Where-Object { $_.Group -eq $tungroup }){ throw 'TUN rules' }
 Remove-Item -LiteralPath $tunfile -Force -ErrorAction Stop; return 'restored'
}
function YgKillSpecs($k){
 $specs=@(); $m=0; $t=0;
 foreach($x in @($k.allow)){ if(($x -is [string]) -and ($x -match $YgExe) -and (Test-Path -LiteralPath $x)){
  $specs+=@{DisplayName=($YgApp+' VPN: '+[IO.Path]::GetFileNameWithoutExtension($x)); Action='Allow'; Program=$x}; $m++ } };
 $specs+=@{DisplayName=($YgApp+': DNS'); Action='Allow'; Service='Dnscache'; Protocol='UDP'; RemotePort='53'};
 $specs+=@{DisplayName=($YgApp+': DNS TCP'); Action='Allow'; Service='Dnscache'; Protocol='TCP'; RemotePort='53'};
 $specs+=@{DisplayName=($YgApp+': DHCP'); Action='Allow'; Service='Dhcp'; Protocol='UDP'; RemotePort='67'};
 $specs+=@{DisplayName=($YgApp+': DHCPv6'); Action='Allow'; Service='Dhcp'; Protocol='UDP'; RemotePort='547'};
 # zapret and GoodbyeDPI (Discord Fix) take packets and send them again from the kernel, as "System". Without
 # this the VPN's own packets were dropped. A closed program's connection is refused before it has packets.
 $tcp=@('80','443','2053','2083','2087','2096','8443'); $udp=@('443','19294-19344','50000-50100');
 foreach($c in @(Get-CimInstance Win32_Process -Filter "Name='winws.exe' OR Name='winws2.exe'" -ErrorAction SilentlyContinue)){
  foreach($w in [regex]::Matches([string]$c.CommandLine, '--wf-(tcp|udp)=([0-9,-]+)')){
   $ports=@($w.Groups[2].Value -split ',' | Where-Object { $_ -match '^\d+(-\d+)?$' });
   if($w.Groups[1].Value -eq 'tcp'){ $tcp+=$ports } else { $udp+=$ports } } };
 $specs+=@{DisplayName=($YgApp+': packet tools TCP'); Action='Allow'; Program='System'; Protocol='TCP'; RemotePort=@($tcp | Sort-Object -Unique)};
 $specs+=@{DisplayName=($YgApp+': packet tools UDP'); Action='Allow'; Program='System'; Protocol='UDP'; RemotePort=@($udp | Sort-Object -Unique)};
 if($k.lan -ne $false){ $specs+=@{DisplayName=($YgApp+': local network'); Action='Allow'; RemoteAddress=$YgLan} };
 foreach($a in @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { ($_.InterfaceDescription -match $YgTun) -or ($_.Name -match $YgTun) })){
  $specs+=@{DisplayName=($YgApp+' VPN adapter: '+$a.Name); Action='Allow'; InterfaceAlias=[string]$a.Name}; $t++ };
 return @{specs=$specs; m=$m; t=$t}
}
function YgConflicts($own){
 # rules of others that let every program out to every address: they beat a Block default, so the block
 # would only look on. Local ones are turned off while the kill switch is on (YgMute); the rest is reported.
 $rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Action Allow -Enabled True -ErrorAction SilentlyContinue |
   Where-Object { $own -notcontains [string]$_.Group });
 if(-not $rules.Count){ return @() }
 $app=@{}; foreach($f in @(Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -ErrorAction SilentlyContinue)){ $app[[string]$f.InstanceID]=$f };
 $svc=@{}; foreach($f in @(Get-NetFirewallServiceFilter -PolicyStore ActiveStore -ErrorAction SilentlyContinue)){ $svc[[string]$f.InstanceID]=[string]$f.Service };
 $adr=@{}; foreach($f in @(Get-NetFirewallAddressFilter -PolicyStore ActiveStore -ErrorAction SilentlyContinue)){ $adr[[string]$f.InstanceID]=(@($f.RemoteAddress) -join ',') };
 return @($rules | Where-Object { $id=[string]$_.InstanceID; $a=$app[$id];
   $a -and ([string]$a.Program -eq 'Any') -and (-not [string]$a.Package) -and (-not [string]$_.Owner) -and
   ($svc[$id] -eq 'Any') -and ($adr[$id] -eq 'Any') -and
   ([string](@(($_ | Get-NetFirewallInterfaceFilter).InterfaceAlias) -join ',') -eq 'Any') })
}
function YgMute($rules, $file){
 # the names are written down before anything is turned off, so a cut-off step can still be put back
 $had=@(YgRead $file | ForEach-Object { $_ } | Where-Object { $_ }); $add=@($rules | ForEach-Object { [string]$_.Name });
 ConvertTo-Json -InputObject @(@($had)+@($add) | Select-Object -Unique) | Set-Content -LiteralPath $file -Encoding UTF8;
 foreach($n in $add){ Disable-NetFirewallRule -Name $n -ErrorAction SilentlyContinue }
}
function YgMutedNames($file){
 @(YgRead $file | ForEach-Object { $_ } | Where-Object { $_ } | ForEach-Object {
  Get-NetFirewallRule -Name ([string]$_) -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.DisplayName } } | Sort-Object -Unique)
}
function YgUnmute($file){
 if(-not $file -or -not (Test-Path -LiteralPath $file)){ return }
 foreach($n in @(YgRead $file | ForEach-Object { $_ } | Where-Object { $_ })){
  Get-NetFirewallRule -Name ([string]$n) -ErrorAction SilentlyContinue |
   Where-Object { ([string]$_.Direction -eq 'Outbound') -and ([string]$_.Action -eq 'Allow') } | Enable-NetFirewallRule -ErrorAction SilentlyContinue };
 Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
}
function YgApply($p, $tunAge){
 # one at a time: the helper task and the Start menu recovery never change the rules together
 $lock=New-Object Threading.Mutex($false, 'Global\Yaytsegate.FirewallApply'); $locked=$false;
 try { $locked=$lock.WaitOne(90000) } catch [Threading.AbandonedMutexException] { $locked=$true }
 try { if(-not $locked){ throw 'Firewall busy' }; return (YgApplyNow $p $tunAge) } finally { if($locked){ $lock.ReleaseMutex() }; $lock.Dispose() }
}
function YgApplyNow($p, $tunAge){
 if($tunAge -eq $null){ $tunAge=180 }
 $step='start';
 $script:ygdamaged=@(); $req=[int64]0;
 try { if(Test-Path -LiteralPath $p.request){ $req=[int64]((Get-Content -Raw -LiteralPath $p.request).Trim()) } } catch { }
 $res=[ordered]@{format=2; id=$req; ok=$false; blocked=0; allowed=0; adapters=0; kill='off'; previous=''; tun=''; vpn='';
                 conflicts=@(); muted=@(); profiles=@(); damaged=@(); error=''};
 try {
  $step='read'
  # Validate the entire array before applying any difference. ConvertFrom-Json alone
  # drops null elements when piped, turning a corrupt list into a request to unblock.
  if(Test-Path -LiteralPath $p.wanted){
   $raw=Get-Content -Raw -LiteralPath $p.wanted -ErrorAction Stop
   if($raw -notmatch '^\s*\['){ throw 'Invalid program list' }
   $list=($raw | ConvertFrom-Json -ErrorAction Stop)
   if($null -eq $list -and $raw -notmatch '^\s*\[\s*\]\s*$'){ throw 'Invalid program list' }
   $bspecs=@()
   foreach($x in $list){
    if(-not (($x -is [string]) -and ($x -match $YgExe))){ throw 'Invalid program path' }
    # Never narrow a deny to today's physical adapters. An arriving NIC or TUN must
    # not escape it. VPN-only clients can still reach the local gateway on loopback.
    $bspecs+=@{DisplayName=($YgApp+': '+[IO.Path]::GetFileNameWithoutExtension($x)); Action='Block'; Program=$x; RemoteAddress=$YgRemote}
   }
   $step='apps'; YgSync $p.group $bspecs; $res.blocked=$bspecs.Count
  }
  $step='tun';
  $vpnAge=$tunAge
  if($p.vpnnow -and (Test-Path -LiteralPath $p.vpnnow)){ $vpnAge=0; Remove-Item -LiteralPath $p.vpnnow -Force -ErrorAction SilentlyContinue }
  # Hold the same lock as setup before touching either half of an interrupted switch.
  $guard=$null
  if($p.vpnrb -and (Test-Path -LiteralPath (Join-Path $p.vpnrb 'pending.json'))){
   try { $guard=[IO.File]::Open((Join-Path $p.vpnrb 'setup.lock'),'OpenOrCreate','ReadWrite','None') }
   catch { $res.vpn='running'; $res.tun='running' }
  }
  if(-not $res.vpn){
   try {
    $res.tun=YgTunLeftover $p.tunfile $p.tungroup $vpnAge
    $step='vpn'
    if($guard){ $res.vpn=YgVpnLeftover $p.vpnrb $p.vpntask $vpnAge $res.tun } else { $res.vpn='none' }
   } finally { if($guard){ $guard.Dispose() } }
  }
  # the user's intent is read now, from both files: an older request computed before "Restore internet"
  # can never put the block back
  $k=YgRead $p.kill; $s=YgRead $p.strict;
  $explicitOff=($k.on -is [bool]) -and (-not $k.on)
  if((-not $explicitOff) -and ($script:ygdamaged.Count -or ((Test-Path -LiteralPath $p.previous) -and
     (($k.on -isnot [bool]) -or ($s.kill_firewall -isnot [bool]))))){ throw 'Cannot confirm kill switch settings' }
  $want=[bool]($k -and ($k.on -eq $true) -and $s -and ($s.kill_firewall -eq $true) -and ($s.kill_mode -ne 'apps'));
  $step='kill';
  if($want){
   YgSavePrevious $p.previous $p.tungroup; $ks=YgKillSpecs $k;
   YgSync $p.kgroup $ks.specs;   # the allows are in force before the default turns to Block
   Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Block;
   $res.allowed=$ks.m; $res.adapters=$ks.t; $res.kill='on';
   $own=@($p.group, $p.kgroup, $p.tungroup); $found=@(YgConflicts $own);
   # Detect conflicts without disabling another application's firewall rules.
   # a rule for ping alone lets no program online: not a hole in the block
   $res.conflicts=@($found | Where-Object { [string]($_ | Get-NetFirewallPortFilter).Protocol -in 'Any','TCP','UDP' } |
     ForEach-Object { [string]$_.DisplayName } | Sort-Object -Unique);
   $res.muted=@(YgMutedNames $p.muted)
  } else {
   # the user's default comes back first, the allows go only after it: never Block without them
   $res.previous=YgRestorePrevious $p.previous; YgUnmute $p.muted;
   if((YgBlocked) -and @(Get-NetFirewallRule -Group $p.kgroup -ErrorAction SilentlyContinue).Count){ $res.kill='stuck' }
   else { YgSync $p.kgroup @() }
  }
  $res.profiles=@(YgProfiles ActiveStore); $res.ok=$true
 } catch {
  $why=[string]$_.Exception.Message; if(-not $why){ $why=[string]$_.FullyQualifiedErrorId }; if(-not $why){ $why='unknown' }
  $res.error=$step+': '+$why }
 $res.skipped=$script:ygskipped;
 $res.damaged=@($script:ygdamaged);
 $res | ConvertTo-Json -Depth 4 -Compress | Set-Content -LiteralPath $p.result -Encoding UTF8;
 return $res
}
"""


import v2rayn_setup as _v2rayn_setup   # noqa: E402  (its rollback is part of the helper's script)
SYNC_FUNCTIONS = SYNC_FUNCTIONS + _v2rayn_setup.ROLLBACK_FUNCTIONS


def helper_paths(env=None):
    """The files YgApply works with, as a PowerShell hashtable. `env` is the data folder as PowerShell code
    (recovery.ps1 finds it at run time); by default the literal folder of this user."""
    files = {"wanted": WANTED, "kill": KILL, "previous": KILL_PREVIOUS, "muted": KILL_MUTED, "result": RESULT, "request": REQUEST,
             "tunfile": TUN_PREVIOUS, "strict": gate.ENV / "strict.json"}
    groups = {"group": GROUP, "kgroup": KILL_GROUP, "tungroup": TUN_GROUP,
              "vpnrb": str(_v2rayn_setup.ROLLBACK), "vpntask": _v2rayn_setup.TASK,
              "vpnnow": str(_v2rayn_setup.BACK_NOW)}
    if env is not None:
        # Standalone recovery is built once but runs under each recipient's profile.
        files["vpnnow"] = Path(groups.pop("vpnnow"))
        groups.pop("vpnrb")
    parts = [f"{key}={integration.literal(value)}" for key, value in groups.items()]
    if env is not None:
        parts.append(r"vpnrb=(Join-Path $env:ProgramData 'Yaytsegate\vpn-rollback')")
    for key, path in files.items():
        parts.append(f"{key}={integration.literal(path)}" if env is None
                     else f"{key}=(Join-Path {env} {integration.literal(Path(path).name)})")
    return "@{" + "; ".join(parts) + "}"


def sync_script():
    """PowerShell run elevated: bring only this app's rule groups in line with the lists, then report what
    Windows really has in force (the active store, so a group policy that overrides us is seen)."""
    import admin_ops
    import policy_sync
    import system_block
    return (
        policy_sync.script() + admin_ops.script() + system_block.script() +
        "$ErrorActionPreference='Stop'; " + SYNC_FUNCTIONS +
        f"$r=YgApply {helper_paths()}; if(-not $r.ok){{ exit 1 }}"
    )


RECOVERY_BODY = Path(__file__).with_name("recovery_body.ps1")


def recovery_script(body=None):
    """recovery.ps1 shipped next to the app (Start menu → Network recovery): the same YgApply as the helper,
    with the data folder found at run time."""
    body = RECOVERY_BODY.read_text(encoding="utf-8") if body is None else body
    marker = "# @@FUNCTIONS@@"
    assert body.count(marker) == 1
    return body.replace(marker, SYNC_FUNCTIONS + "\n$P=" + helper_paths(env="$Data") + "\n")


NO_HOST = "no-headless-host"


def hidden_host():
    """conhost --headless runs PowerShell without the console window that otherwise flashes for a moment."""
    host = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "conhost.exe"
    try:
        build = sys.getwindowsversion().build
    except AttributeError:
        build = 0
    return host if host.is_file() and build >= 18362 else None


SCRIPTS = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / product.APP_ID / "helper"


def stored(code):
    """(file, text) of a task's script. The name follows the contents, so another version is another file."""
    text = code.replace("\r\n", "\n") + "\n"
    return SCRIPTS / f"{hashlib.sha256(text.encode('utf-8')).hexdigest()[:20]}.ps1", text


def launch(code, *, direct=False):
    """(program, arguments) that run this PowerShell code without a window, from a plain file in Program Files:
    only an administrator can change it, so an elevated task may run it.
    The script used to be packed into the task's command line. Microsoft Defender takes packed PowerShell for
    malware and stops it, and the task still reports success; a readable file can be checked by it."""
    arguments = f'-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{stored(code)[0]}"'
    host = None if direct else hidden_host()
    if host:
        return str(host), f'--headless "{integration.PS}" {arguments}'
    return str(integration.PS), arguments


def store_code(code):
    """PowerShell (administrator) that writes the script's file for launch()."""
    path, text = stored(code)
    return (f"New-Item -ItemType Directory -Force -Path {integration.literal(SCRIPTS)} | Out-Null; "
            f"[IO.File]::WriteAllText({integration.literal(path)}, {integration.literal(text)}.Replace([string][char]13, ''), "
            "(New-Object Text.UTF8Encoding $true)); ")


def is_stored(code):
    """The script's file is in place and whole."""
    path, text = stored(code)
    try:
        return path.read_bytes() == text.encode("utf-8-sig")
    except OSError:
        return False


def current_user():
    """DOMAIN\\user of the person at the keyboard. An elevated PowerShell may run as another (admin) account,
    so the name is taken here, before elevation."""
    domain, user = os.environ.get("USERDOMAIN", ""), os.environ.get("USERNAME", "")
    return f"{domain}\\{user}" if domain and user else user


def encoded(code):
    return base64.b64encode(code.encode("utf-16-le")).decode("ascii")


ELEVATED_TIMEOUT = 300   # the v2rayN setup waits up to a minute for TUN and then puts everything back


def elevated(code, stage):
    """Run PowerShell code with administrator rights: one UAC prompt.
    The code is passed as a file: encoded twice it would not fit on a command line. Waits for the step to end
    (up to ELEVATED_TIMEOUT): reading its result while it still works would judge a half-done step."""
    import tempfile
    folder = Path(tempfile.mkdtemp(prefix="yg-admin-"))
    script = folder / "run.ps1"
    script.write_text("$ErrorActionPreference='Stop'; " + code, encoding="utf-8-sig")
    arguments = f'-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "{script}"'
    # Wait for the process doing the work, not the console host which can exit 0 without starting it.
    program = str(integration.PS)
    try:
        integration.ps(
            f"$p=Start-Process -FilePath {integration.literal(program)} -Verb RunAs -Wait -PassThru "
            f"-WindowStyle Hidden -ArgumentList {integration.literal(arguments)}; "
            "if($p.ExitCode){ throw ('exit '+$p.ExitCode) }", stage, timeout=ELEVATED_TIMEOUT)
    finally:
        import shutil
        shutil.rmtree(folder, ignore_errors=True)


def helper_state():
    """"missing", "old" (opens a console window or runs as another account) or "ok"."""
    try:
        output = integration.ps(
            f"$t=Get-ScheduledTask -TaskName {integration.literal(HELPER)} -TaskPath '\\' -ErrorAction SilentlyContinue; "
            "if($t){ $t.Actions[0].Execute + '|' + $t.Principal.UserId + '|' + [string]$t.Settings.MultipleInstances + '|' + $t.Description + '|' + $t.Actions[0].Arguments }",
            tr("Проверка помощника брандмауэра", "Checking the firewall helper")).strip()
    except OSError:
        return "missing"
    if not output:
        return "missing"
    execute, _sep, rest = output.partition("|")
    user, _sep, rest = rest.partition("|")
    instances, _sep, rest = rest.partition("|")
    description, _sep, arguments = rest.partition("|")
    if instances.strip() != "Queue":
        return "old"   # IgnoreNew dropped a request that came while the helper was busy
    # A task that starts PowerShell itself flashes a Terminal window. It is accepted only where the installer
    # found that this Windows can't run a script through the windowless host.
    code = sync_script()
    program, expected = launch(code, direct=description.strip() == NO_HOST)
    if not is_stored(code):
        return "old"
    if arguments.strip() != expected.strip() or Path(execute.strip('"')) != Path(program):
        return "old"
    own = os.environ.get("USERNAME", "").casefold()
    if own and user and user.split("\\")[-1].casefold() != own:
        return "old"
    return "ok"


def helper_installed():
    return helper_state() != "missing"


def install_helper():
    """Register the elevated helper task and apply the current list (asks for admin rights once)."""
    elevated(helper_install_code(), tr("Настройка брандмауэра Windows", "Setting up Windows Firewall"))


# Versions 1.16.0–1.19.1 had their own Discord Fix. It is taken out together with the helper's update, and the
# separate «DiscordFix Watcher» it had replaced is switched on again where it is still installed.
OLD_DISCORD_FIX = (
    "$built=Get-ScheduledTask -TaskPath '\\' -TaskName 'Yaytsegate Discord' -ErrorAction SilentlyContinue; if($built){ "
    "$ran=[regex]::Match([string]$built.Actions[0].Arguments, '-File \"([^\"]+\\\\Yaytsegate\\\\helper\\\\[0-9a-f]+\\.ps1)\"').Groups[1].Value; "
    "Stop-ScheduledTask -TaskPath '\\' -TaskName 'Yaytsegate Discord' -ErrorAction SilentlyContinue; "
    "Unregister-ScheduledTask -TaskPath '\\' -TaskName 'Yaytsegate Discord' -Confirm:$false -ErrorAction SilentlyContinue; "
    "$old='C:\\ProgramData\\Yaytsegate\\zapret'; "
    "Get-Process -Name 'winws' -ErrorAction SilentlyContinue | Where-Object { $_.Path -like ($old+'\\*') } | "
    "Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 1; "
    "if(-not (Get-Process -Name 'winws' -ErrorAction SilentlyContinue)){ sc.exe stop WinDivert | Out-Null; Start-Sleep -Seconds 1 }; "
    "if($ran){ Remove-Item -LiteralPath $ran -Force -ErrorAction SilentlyContinue }; "
    "Remove-Item -LiteralPath $old -Recurse -Force -ErrorAction SilentlyContinue; "
    "$own=Get-ScheduledTask -TaskPath '\\' -TaskName 'DiscordFix Watcher' -ErrorAction SilentlyContinue; "
    "if($own){ $own | Enable-ScheduledTask -ErrorAction SilentlyContinue | Out-Null; "
    "$own | Start-ScheduledTask -ErrorAction SilentlyContinue } }; "
)


def helper_install_code(user=None):
    """PowerShell (run as administrator) that registers the helper task. Queue: a start while it runs waits
    its turn instead of being dropped.
    The task runs through conhost --headless: no window at all. That host exits with 0 even when the script did
    not start, so it is tried first with a script that leaves a file; without the file the task starts
    PowerShell directly and says so in its description."""
    script = sync_script()
    program, arguments = launch(script)
    plain, plain_arguments = launch(script, direct=True)
    code = (
        OLD_DISCORD_FIX + store_code(script) +
        f"$task={integration.literal(HELPER)}; "
        f"$user={integration.literal(user or current_user())}; "
        f"$run={integration.literal(program)}; $with={integration.literal(arguments)}; $about=''; "
        + ("" if program == plain else
           "$probe=Join-Path $env:SystemRoot ('Temp\\yg-host-'+[Guid]::NewGuid().ToString('N')); "
           "try{ Start-Process -FilePath $run -WindowStyle Hidden -ArgumentList "
           f"('--headless \"{integration.PS}\" -NoProfile -NonInteractive -Command Set-Content -LiteralPath '+$probe+' -Value 1') "
           "}catch{}; "
           "foreach($i in 1..60){ if(Test-Path -LiteralPath $probe){break}; Start-Sleep -Milliseconds 200 }; "
           "if(Test-Path -LiteralPath $probe){ Start-Sleep -Milliseconds 200; "
           "Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue }else{ "
           f"$run={integration.literal(plain)}; $with={integration.literal(plain_arguments)}; "
           f"$about={integration.literal(NO_HOST)} }}; ") +
        "$a=New-ScheduledTaskAction -Execute $run -Argument $with; "
        "$p=New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest; "
        "$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
        "-MultipleInstances Queue -ExecutionTimeLimit (New-TimeSpan -Minutes 2); "
        "$more=@{}; if($about){ $more.Description=$about }; "
        "Register-ScheduledTask -TaskPath '\\' -TaskName $task -Action $a -Principal $p -Settings $s @more -Force | Out-Null; "
        "Start-ScheduledTask -TaskPath '\\' -TaskName $task"
    )
    return code


def wanted():
    """Keep protections during an in-place update and across adapter changes."""
    import routing_rules
    import strict_gate
    try:
        state = automatic.read_json(strict_gate.STATE)
        if not isinstance(state, dict):
            raise ValueError("Invalid strict.json")
    except FileNotFoundError:
        state = {}
    programs = []
    for rule in (routing_rules.load() if state.get("enabled") is True else []):
        if rule.kind == "app" and rule.route != "direct":
            programs.append(rule.target)
    programs += blocked()
    if strict_gate.kill_mode(state) == "apps":
        programs += [item["exe"] for item in strict_gate.kill_apps(state)]
    return sorted({os.path.normcase(path): path for path in programs}.values(), key=str.casefold)


def blocked():
    """Programs the user took the network from (Privacy > Apps). Same firewall rule as strict mode."""
    try:
        data = automatic.read_json(BLOCKED)
    except FileNotFoundError:
        if BLOCKED.exists():
            raise
        return []
    if not isinstance(data, list) or not all(isinstance(item, str) and Path(item).is_absolute()
                                             and Path(item).suffix.lower() == ".exe" for item in data):
        raise ValueError(tr("Список сетевых запретов повреждён.", "Invalid network block list."))
    return data


def set_blocked(exe, on):
    """Add or remove one program; the caller then runs sync(). Returns the new list."""
    import routing_rules
    exe = routing_rules.executable(str(exe), must_exist=False)
    with routing_rules.write_guard():
        return _change_block(exe, on)


def _change_block(exe, on):
    items = [item for item in blocked() if os.path.normcase(item) != os.path.normcase(exe)]
    if on:
        items.append(exe)
    automatic.write_json(BLOCKED, sorted(items, key=str.casefold))
    return items


def is_blocked(exe):
    return any(os.path.normcase(item) == os.path.normcase(str(exe)) for item in blocked())


def current():
    output = integration.ps(
        f"Get-NetFirewallRule -PolicyStore ActiveStore -Group {integration.literal(GROUP)} -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Block' -and $_.Direction -eq 'Outbound' "
        "-and $_.Profile -eq 'Any' -and $_.Description -match '^yg1:[a-f0-9]{24}$' } | "
        "Get-NetFirewallApplicationFilter | ForEach-Object { $_.Program }",
        tr("Проверяю брандмауэр Windows", "Checking Windows Firewall"))
    return sorted({line.strip() for line in output.splitlines() if line.strip()}, key=str.casefold)


def in_sync(programs=None):
    programs = wanted() if programs is None else programs
    return {os.path.normcase(item) for item in current()} == {os.path.normcase(item) for item in programs}


def sync(programs=None, *, allow_prompt=True):
    """Bring the firewall in line with the rules and the kill switch. Returns the number of blocked apps; the full
    answer of Windows is in last_state()."""
    programs = wanted() if programs is None else programs
    import diagnostics
    kill = kill_wanted()
    if kill_requested() and not kill["on"]:
        raise OSError(tr("Клиент VPN не найден. Прежние правила брандмауэра сохранены.",
                         "VPN client not found. The previous firewall rules were retained."))
    automatic.write_json(WANTED, programs)
    automatic.write_json(KILL, kill)
    automatic.write_json(STATE, {"at": time.time(), "ok": False})
    state = helper_state()
    diagnostics.log("firewall", f"sync start: {len(programs)} apps, helper {state}, prompt {allow_prompt}")
    if state == "ok":
        start = start_helper
    elif allow_prompt:
        start = install_helper   # registers the task and starts it once
    else:
        raise OSError(tr("Яйцегейт ещё не может менять брандмауэр. Нажмите «Настроить» на главной.", "Yaytsegate can't change the firewall yet. Press Set "
                                                                "up on Home."))
    data = run_request(start, start_helper)
    diagnostics.log("firewall", f"sync result: ok={data.get('ok')} kill={data.get('kill')} prev={data.get('previous')} "
                                f"tun={data.get('tun')} conflicts={len(data.get('conflicts') or [])}")
    if not data.get("ok"):
        raise OSError(data.get("error") or tr("Брандмауэр Windows не принял правила. Попробуйте ещё раз.", "Windows Firewall didn't accept the "
                                                                                 "rules. Try again."))
    count = data["blocked"]
    if data.get("damaged") or data.get("skipped"):
        raise OSError(tr("Windows применила не все правила. Проверьте сетевые адаптеры и повторите настройку.",
                         "Windows did not apply all rules. Check the network adapters and retry."))
    if count != len(programs) or not in_sync(programs):
        raise OSError(tr(f"Закрыто программ: {count} из {len(programs)}. Остальные могут выйти мимо VPN. Отправьте "
                         f"отчёт: «Помощь» → «Диагностика».",
                         f"Programs held: {count} of {len(programs)}. The others may go around the VPN. Send a "
                         f"report: Help → Diagnostics."))
    automatic.write_json(STATE, {"at": time.time(), **data, "apps_verified": bool(programs)})
    return count


def tun_up():
    """A VPN TUN adapter is up (v2rayN TUN, Hiddify, WireGuard…): every program goes through the VPN anyway."""
    import re
    import psutil
    try:
        names = [name for name, stats in psutil.net_if_stats().items() if stats.isup]
    except OSError:
        return False
    return any(re.search(TUN_PATTERN, name, re.IGNORECASE) for name in names)


def network_signature():
    """Which adapters are up: the app blocks follow them (only the real ones while a VPN TUN is up)."""
    import psutil
    try:
        return tuple(sorted(name for name, stats in psutil.net_if_stats().items() if stats.isup))
    except OSError:
        return ()


def follow_network(state):
    """Background: when adapters come or go (the TUN starts, another Wi-Fi), the app blocks are applied again
    without a prompt. `state` is the caller's dict that keeps the last signature."""
    now = time.monotonic()
    if now - state.get("at", 0.0) < 10:
        return
    state["at"] = now
    signature = network_signature()
    if signature == state.get("signature"):
        return
    first = "signature" not in state
    state["signature"] = signature
    if first or state.get("busy") or helper_state() != "ok" or not wanted():
        return
    import threading

    def work():
        state["busy"] = True
        try:
            sync(allow_prompt=False)
        except OSError:
            pass
        finally:
            state["busy"] = False
    threading.Thread(target=work, daemon=True).start()


def start_helper():
    integration.ps(f"Start-ScheduledTask -TaskPath '\\' -TaskName {integration.literal(HELPER)}",
                   tr("Обновление брандмауэра", "Updating the firewall"))


def new_request():
    """A fresh request id (milliseconds): the helper echoes the id it read, so an answer to an older request
    is never taken for this one."""
    number = int(time.time() * 1000)
    try:
        number = max(number, int(REQUEST.read_text(encoding="utf-8").strip()) + 1)
    except (OSError, ValueError):
        pass
    REQUEST.write_text(str(number), encoding="utf-8")
    return number


def answered(path):
    """The helper has written its answer: an empty file is one it has only opened."""
    try:
        return path.stat().st_size > 3      # more than the byte order mark
    except OSError:
        return False


def read_result():
    """The helper's answer, or None while there is none: the file may be caught empty or half-written."""
    try:
        text = RESULT.read_text(encoding="utf-8-sig").strip()
        if text.startswith("{"):
            json.loads(text)
        elif not text.startswith(("ok", "error")):
            return None
        return parse_result(text)
    except (OSError, ValueError):
        return None


def run_request(start, again, timeout=45.0, every=10.0):
    """Ask the helper and wait for ITS answer. A start that comes while the helper is busy is queued (and, with
    an old task that drops new starts, repeated), so the request is never lost."""
    number = new_request()
    asked = time.time()
    start()
    deadline = time.monotonic() + timeout
    next_try = time.monotonic() + every
    while time.monotonic() < deadline:
        data = read_result()
        if data is not None:
            answered = data.get("id")
            if answered is not None and answered >= number:
                return data
            try:
                legacy = answered is None and RESULT.stat().st_mtime >= asked   # a helper from before ids
            except OSError:
                legacy = False
            if legacy:
                return data
        if time.monotonic() >= next_try:
            next_try = time.monotonic() + every
            try:
                again()
            except OSError:
                pass
        time.sleep(.3)
    raise OSError(tr("Брандмауэр Windows не ответил. Попробуйте ещё раз.", "Windows Firewall didn't answer. Try again."))


def remove_all():
    """Delete this app's firewall rules and helper task, and put the firewall's own default back (one UAC prompt)."""
    restore = (f"$prev={integration.literal(KILL_PREVIOUS)}; if(Test-Path -LiteralPath $prev){{ "
               "foreach($e in @(Get-Content -Raw -LiteralPath $prev | ConvertFrom-Json)){ "
               "if(($e.name -in 'Domain','Private','Public') -and ($e.action -in 'Allow','Block','NotConfigured')){ "
               "if([string](Get-NetFirewallProfile -Name $e.name -PolicyStore PersistentStore).DefaultOutboundAction -eq 'Block'){ "
               "Set-NetFirewallProfile -Name $e.name -DefaultOutboundAction $e.action -ErrorAction Stop } } }; "
               "Remove-Item -LiteralPath $prev -Force }; "
               f"$muted={integration.literal(KILL_MUTED)}; if(Test-Path -LiteralPath $muted){{ "
               "foreach($n in @(Get-Content -Raw -LiteralPath $muted | ConvertFrom-Json | ForEach-Object { $_ })){ "
               "Get-NetFirewallRule -Name ([string]$n) -ErrorAction SilentlyContinue | "
               "Where-Object { ([string]$_.Direction -eq 'Outbound') -and ([string]$_.Action -eq 'Allow') } | "
               "Enable-NetFirewallRule -ErrorAction SilentlyContinue }; "
               "Remove-Item -LiteralPath $muted -Force }; ")
    owned = "Where-Object { $_.Description -match '^yg1:[a-f0-9]{24}$' } | Remove-NetFirewallRule -ErrorAction Stop; "
    elevated(restore + f"Get-NetFirewallRule -Group {integration.literal(KILL_GROUP)} -ErrorAction SilentlyContinue | " + owned +
             f"Get-NetFirewallRule -Group {integration.literal(GROUP)} -ErrorAction SilentlyContinue | " + owned +
             f"Unregister-ScheduledTask -TaskName {integration.literal(HELPER)} -TaskPath '\\' -Confirm:$false -ErrorAction SilentlyContinue; "
             f"Remove-Item -LiteralPath {integration.literal(stored(sync_script())[0])} -Force -ErrorAction SilentlyContinue",
             tr("Убираю правила из брандмауэра Windows", "Removing the rules from Windows Firewall"))
    WANTED.unlink(missing_ok=True)
    KILL.unlink(missing_ok=True)


# ------------------------------------------------------------------ the system-wide kill switch

STATE = gate.ENV / "firewall-state.json"


def kill_requested():
    """The user asked for the kill switch for all programs."""
    import strict_gate
    return strict_gate.kill_mode() == "all"


PROBES = (("http://www.gstatic.com/generate_204", (204, b"")),
          ("http://www.msftconnecttest.com/connecttest.txt", (200, b"Microsoft Connect Test")))


def online():
    """Does anything open through the VPN right now? Its proxy first, then the TUN adapter. Only a real answer of a
    site counts: TUN accepts every connection itself, even when nothing behind it works. Plain http on purpose:
    nothing private is sent, and a computer with its own certificates answers the same."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    from http.client import HTTPException
    from urllib.request import ProxyHandler, build_opener
    import updates
    port = updates.vpn_port()
    ways = [{"http": f"http://127.0.0.1:{port}"}] if port else []
    if tun_up():
        ways.append({})

    def ask(way, address, wanted_answer):
        try:
            with build_opener(ProxyHandler(way)).open(address, timeout=4) as answer:
                return answer.status == wanted_answer[0] and answer.read(200).strip() == wanted_answer[1]
        except (OSError, ValueError, HTTPException):
            return False
    if not ways:
        return False
    pool = ThreadPoolExecutor(max_workers=4)     # all at once: a dead VPN is seen in 4 seconds, not in 20
    try:
        return any(item.result() for item in as_completed(
            [pool.submit(ask, way, *probe) for way in ways for probe in PROBES]))
    finally:
        pool.shutdown(wait=False)


def set_kill(mode, apps=None):
    """Turn the kill switch "off", on for "all" programs or only for the chosen "apps". When the VPN worked before
    and nothing opens through it afterwards, everything is put back: the switch never costs a working internet.
    Returns kill_status(); raises OSError with a plain reason, then the choice is what it was."""
    import strict_gate
    before = strict_gate.settings()
    keep = {name: before.get(name) for name in ("kill_firewall", "kill_mode", "kill_apps", "kill_all")}
    if mode == "all" and not vpn_programs():
        raise OSError(tr("Программа VPN не найдена. Без неё интернет закроется совсем. Запустите VPN и включите ещё раз.",
                         "No VPN app found. Without it the internet would close completely. Start the VPN and try again."))
    worked = mode == "all" and online()
    changes = {"kill_firewall": mode != "off", "kill_all": False}
    if mode != "off":
        changes["kill_mode"] = mode
    elif "kill_mode" not in before:
        changes["kill_mode"] = "all"
    if apps is not None:
        changes["kill_apps"] = apps
    strict_gate.update(**changes)

    def put_back():
        data = strict_gate.settings()
        for name, value in keep.items():
            data.pop(name, None) if value is None else data.update({name: value})
        automatic.write_json(strict_gate.STATE, data)
        automatic.write_json(KILL, kill_wanted())
        automatic.write_json(WANTED, wanted())
    try:
        sync(allow_prompt=True)
    except OSError:
        put_back()
        try:
            if helper_state() == "ok":
                sync(allow_prompt=False)
        except OSError:
            pass
        raise
    if worked:
        deadline = time.monotonic() + 10       # nobody has internet meanwhile: don't keep the person waiting
        working = online()
        while not working and time.monotonic() < deadline:
            time.sleep(1)
            working = online()
        if not working:
            put_back()
            sync(allow_prompt=False)
            raise OSError(tr("С блокировкой перестал работать и сам VPN. Яйцегейт вернул всё как было. Отправьте отчёт: "
                             "«Помощь» → «Диагностика».",
                             "With the block on, the VPN stopped working too. Yaytsegate put everything back. Send the "
                             "report: Help → Diagnostics."))
    return kill_status()


def vpn_programs():
    """Executables of the VPN apps found on this computer: the app and its cores (xray, sing-box…), so the VPN can
    still reach its server when everything else is closed. Paths already allowed before are kept, so a VPN app
    that is not running at this moment does not lose its way out."""
    import clients
    found = set()
    binaries = set(clients.BY_PROCESS) | {name.casefold() + ".exe" for name in _v2rayn_setup.CORES}
    binaries.add(gate.V2RAY_NAME.casefold())
    try:
        detected = clients.scan()
    except (OSError, ValueError, RuntimeError) as error:    # what was allowed before stays below
        import diagnostics
        diagnostics.log("firewall", f"VPN apps were not read: {error!r}")
        detected = []
    managed_bins = set()
    for exe in (getattr(item, "exe", None) for item in detected):
        if not exe:
            continue
        try:
            root = Path(exe).parent
            found.add(str(Path(exe)))
            if Path(exe).name.casefold() == gate.V2RAY_NAME.casefold():
                managed_bins.update(d / "bin" for d in gate.stores(root))
                found.update(map(str, gate.core_files(root)))
                continue
            for index, path in enumerate(root.rglob("*.exe")):
                if index > 400:
                    break
                if path.name.casefold() in binaries and len(path.relative_to(root).parts) <= 4:
                    found.add(str(path))
        except OSError:     # a folder that can't be read: the app itself is on the list already
            continue
    try:
        before = automatic.read_json(KILL).get("allow", [])
    except (OSError, ValueError, AttributeError):
        before = []
    found |= {item for item in before if isinstance(item, str) and Path(item).name.casefold() in binaries
              and Path(item).is_file() and not any(Path(item).is_relative_to(d) for d in managed_bins)}
    return sorted(found, key=str.casefold)


def own_programs():
    """Yaytsegate's core: it carries the "without VPN" rules the user chose and talks to the VPN app's port."""
    if getattr(sys, "frozen", False):
        core = Path(sys.executable).with_name("yaytsegate-core.exe")
        return [str(core)] if core.is_file() else []
    return []


def kill_wanted():
    on = kill_requested()
    vpn = vpn_programs() if on else []
    if not vpn:   # without a VPN program to let out, the block would close the internet completely
        return {"on": False, "allow": [], "lan": True}
    allow = vpn + own_programs()
    return {"on": True, "allow": sorted(dict.fromkeys(allow), key=str.casefold), "lan": True}


def parse_result(text):
    """The helper's answer: JSON with the request id (format 2), or the older text
    "ok 3 kill 5 tun 1 Domain:True:Block,…". Profiles are what Windows has in force."""
    if text.startswith("{"):
        try:
            raw = json.loads(text)
        except ValueError:
            return {"ok": False, "error": "damaged answer", "profiles": {}}
        profiles = {}
        for item in raw.get("profiles") or []:
            if isinstance(item, dict) and item.get("name"):
                profiles[item["name"]] = {"enabled": item.get("enabled") == "True", "outbound": item.get("outbound", "")}
        return {"ok": raw.get("ok") is True, "id": raw.get("id"), "error": raw.get("error") or "",
                "skipped": int(raw.get("skipped") or 0),
                "blocked": int(raw.get("blocked") or 0), "allowed": int(raw.get("allowed") or 0),
                "adapters": int(raw.get("adapters") or 0), "kill": raw.get("kill") or "off",
                "previous": raw.get("previous") or "", "tun": raw.get("tun") or "",
                "conflicts": [str(item) for item in raw.get("conflicts") or []],
                "muted": [str(item) for item in raw.get("muted") or []],
                "damaged": [str(item) for item in raw.get("damaged") or []], "profiles": profiles}
    parts = text.split()
    data = {"ok": text.startswith("ok"), "blocked": 0, "allowed": 0, "adapters": 0, "profiles": {},
            "error": text.removeprefix("error ").strip() if text.startswith("error") else ""}
    try:
        data["blocked"] = int(parts[1])
        if len(parts) >= 6 and parts[2] == "kill" and parts[4] == "tun":
            data["allowed"], data["adapters"] = int(parts[3]), int(parts[5])
            for item in " ".join(parts[6:]).split(","):
                name, _sep, rest = item.strip().partition(":")
                enabled, _sep, action = rest.partition(":")
                if name:
                    data["profiles"][name] = {"enabled": enabled == "True", "outbound": action}
    except (IndexError, ValueError):
        pass
    return data


def last_state():
    try:
        data = automatic.read_json(STATE)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def live_state(programs):
    """Recheck the active store in the snapshot worker, including changes made outside our helper."""
    data = last_state()
    if not data.get("ok"):
        return data
    data["apps_verified"] = bool(programs) and in_sync(programs)
    code = ("$ErrorActionPreference='Stop'; Get-NetFirewallProfile -PolicyStore ActiveStore | "
            "ForEach-Object { [string]$_.Name+':'+[string]$_.Enabled+':'+[string]$_.DefaultOutboundAction }")
    profiles = integration.ps(code, tr("Проверка брандмауэра", "Firewall check"))
    data["profiles"] = parse_result("ok 0 kill 0 tun 0 " + ",".join(profiles.splitlines()))["profiles"]
    return data


def kill_status(state=None):
    """What Windows really has in force, never what the switch says:
    "off", "on" (every enabled profile blocks by default), "firewall-off" (a profile is disabled, e.g. another
    firewall took over), "overridden" (a group policy keeps outbound allowed), "conflict" (Block is set, but a
    rule of another program lets every program out), "unknown" (not applied yet)."""
    state = last_state() if state is None else state
    profiles = state.get("profiles") or {}
    if (not state.get("ok") or state.get("damaged") or state.get("skipped")
            or not {"Domain", "Private", "Public"}.issubset(profiles)):
        return "unknown"
    if not kill_requested():
        return "off"
    if state.get("kill", "on") != "on":
        return "unknown"
    if any(not item["enabled"] for item in profiles.values()):
        return "firewall-off"
    if all(item["outbound"] == "Block" for item in profiles.values()):
        return "conflict" if state.get("conflicts") else "on"
    return "overridden"


def kill_active():
    """The block is (or may be) in Windows now: it was applied and not yet lifted."""
    try:
        return bool(automatic.read_json(KILL).get("on")) or KILL_PREVIOUS.exists()
    except (OSError, ValueError, AttributeError):
        return KILL_PREVIOUS.exists()


def lift_kill(allow_prompt=True):
    """Give the internet back: the system-wide block is removed and the firewall's own default restored. Used by
    every way of turning protection off, so turning Yaytsegate off never leaves the computer offline."""
    import strict_gate
    asked = strict_gate.kill_mode() != "off"
    if not asked and not kill_active():
        return False
    if asked:
        strict_gate.update(kill_firewall=False)
    automatic.write_json(KILL, {"on": False, "allow": [], "lan": True})
    sync(allow_prompt=allow_prompt)
    return True


def probe_direct(host="1.1.1.1", port=443, timeout=3.0):
    """A real test: can this process (not a VPN program) open a direct connection? Returns "blocked", "open"
    or "vpn" (it went out, but through a VPN adapter, which is fine)."""
    import socket
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            local = sock.getsockname()[0]
    except OSError:
        return "blocked"
    try:
        import psutil
        import re
        for name, addresses in psutil.net_if_addrs().items():
            if re.search(TUN_PATTERN, name, re.IGNORECASE) and any(item.address == local for item in addresses):
                return "vpn"
    except Exception:
        pass
    return "open"

