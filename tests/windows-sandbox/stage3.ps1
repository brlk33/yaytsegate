# Stage 3 in Windows Sandbox: "Restore internet" (yaytsegate-core.exe --restore-internet, the tray's own code)
# and the Start menu recovery, both from the installed build, with Yaytsegate itself never started.
# Real Windows Firewall and Task Scheduler; copies of curl stand in for apps.
param([switch]$Offline)
$ErrorActionPreference = 'Continue'
$Out = if ($Offline) { 'C:\sbx\out-offline' } else { 'C:\sbx\out-stage3' }
New-Item $Out -ItemType Directory -Force | Out-Null
Start-Transcript "$Out\transcript.txt" | Out-Null
function Log($s) { Add-Content "$Out\results.txt" ([string]$s) -Encoding UTF8; [string]$s }
$D = Join-Path $env:LOCALAPPDATA 'Yaytsegate'
New-Item $D -ItemType Directory -Force | Out-Null
$T = 'C:\t'; New-Item $T -ItemType Directory -Force | Out-Null
foreach ($n in 'vpn', 'other') { Copy-Item "$env:windir\System32\curl.exe" "$T\$n.exe" -Force }
$url = 'http://www.msftconnecttest.com/connecttest.txt'
function Probe($n) { & "$T\$n.exe" -s -o NUL -w '%{http_code}' --max-time 4 $url }
function Utf8($path, $text) { [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding($false))) }
function Profiles { (Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object { $_.Name + ':' + $_.DefaultOutboundAction }) -join ',' }
function KillRules { @(Get-NetFirewallRule -Group 'Yaytsegate kill switch' -ErrorAction SilentlyContinue).Count }
function Req { $n = [DateTimeOffset]::Now.ToUnixTimeMilliseconds(); try { $last = [int64](Get-Content "$D\firewall-request.txt"); if ($n -le $last) { $n = $last + 1 } } catch { }; Utf8 "$D\firewall-request.txt" "$n"; $n }
function WaitResult($n) {
    $deadline = (Get-Date).AddSeconds(90)
    while ((Get-Date) -lt $deadline) {
        try { $res = Get-Content -Raw "$D\firewall-result.txt" -ErrorAction Stop | ConvertFrom-Json; if ([int64]$res.id -ge $n) { return $res } } catch { }
        Start-Sleep -Milliseconds 300
    }
    return $null
}
function Helper { $n = Req; Start-ScheduledTask -TaskName 'Yaytsegate Firewall'; WaitResult $n }
function KillOn {
    Utf8 "$D\strict.json" '{"enabled": true, "kill_all": true, "kill_firewall": true}'
    Utf8 "$D\kill-switch.json" '{"on": true, "allow": ["C:\\t\\vpn.exe"], "lan": true}'
    $res = Helper
    "kill=" + $res.kill + " profiles=" + (Profiles) + " vpn=" + (Probe vpn) + " other=" + (Probe other)
}
function Reset {
    foreach ($g in 'Yaytsegate kill switch', 'Yaytsegate strict', 'YaytsegateTunSwitch') { Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
    Set-NetFirewallProfile -Profile Domain, Private, Public -DefaultOutboundAction NotConfigured
    Get-ChildItem $D -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'firewall-request.txt' } | Remove-Item -Force
}
function Core { $file = "$Out\core-" + [guid]::NewGuid().ToString('n') + '.txt'
    $p = Start-Process "$App\yaytsegate-core.exe" -ArgumentList '--restore-internet' -PassThru -RedirectStandardOutput $file -WindowStyle Hidden
    $null = $p.Handle   # keeps the exit code readable after the process ends
    return @{p = $p; file = $file} }
function CoreResult($c) { $c.p.WaitForExit(); $c.p.Refresh(); 'exit=' + $c.p.ExitCode + ' ' + ((Get-Content $c.file -ErrorAction SilentlyContinue) -join ' ') }
function Recovery([string[]]$extra) {
    $file = "$Out\recovery-" + [guid]::NewGuid().ToString('n') + '.txt'
    $args2 = $RecoveryArgs + @('-NoPause') + $extra
    # through cmd with code page 65001, so the Russian text reaches the log file as it is
    $line = 'chcp 65001 >nul & "' + $RecoveryExe + '" ' + ($args2 -join ' ') + ' > "' + $file + '"'
    $p = Start-Process 'cmd.exe' -ArgumentList '/c', $line -PassThru -WindowStyle Hidden
    $null = $p.Handle; $p.WaitForExit()
    $text = (Get-Content $file -Encoding UTF8 -ErrorAction SilentlyContinue | Where-Object { $_ }) -join ' / '
    'exit=' + $p.ExitCode + ' | ' + $text
}

Log ("start " + (Get-Date -Format s) + " build " + [Environment]::OSVersion.Version + " offline=" + $Offline)
# the sandbox's own "Container: allow outbound" rule lets every program out and would defeat any Block (stage 2)
Get-NetFirewallRule -DisplayName 'Container: allow outbound' -ErrorAction SilentlyContinue | Disable-NetFirewallRule

# ---------- install the build the way the installer does (install() + Start menu shortcuts), app never started
$setup = Start-Process 'C:\sbx\YaytsegateSetup.exe' -ArgumentList '--verify', 'C:\yg' -PassThru -Wait
Log ("installer --verify exit=" + $setup.ExitCode)
$App = (Get-ChildItem 'C:\yg' -Directory -Filter 'app-*' | Select-Object -First 1).FullName
$lnk = @(Get-ChildItem 'C:\yg' -Recurse -Filter '*.lnk' | ForEach-Object { $_.FullName })
# the installer's --verify already compared this shortcut with the command below (setup_launcher.recovery_command)
$RecoveryExe = Join-Path $PSHOME 'powershell.exe'
$RecoveryArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + (Join-Path $App 'recovery.ps1') + '"'))
Log ("start menu: " + (($lnk | ForEach-Object { Split-Path $_ -Leaf }) -join ', ') + " | recovery.ps1 present=" + (Test-Path (Join-Path $App 'recovery.ps1')))
Log ("yaytsegate processes running: " + @(Get-Process -Name 'Yaytsegate', 'yaytsegate-core' -ErrorAction SilentlyContinue).Count)

# ---------- the helper task, registered exactly like the app does (Queue)
& powershell -NoProfile -ExecutionPolicy Bypass -File 'C:\sbx\helper-install.ps1'
Log ("helper task: " + (Get-ScheduledTask -TaskName 'Yaytsegate Firewall').Settings.MultipleInstances)
Log ("baseline vpn=" + (Probe vpn) + " other=" + (Probe other) + " profiles=" + (Profiles))

if ($Offline) {
    # no network at all: both ways lift the block and say the control connection failed
    Log ("kill on: " + (KillOn))
    Log ("restore (core) offline: " + (CoreResult (Core)) + " profiles=" + (Profiles))
    Log ("kill on again: " + (KillOn))
    Log ("recovery normal offline: " + (Recovery @('-Action', 'normal', '-Confirmed', '-Answer', 'no')) + " | profiles=" + (Profiles))
    Log ("end " + (Get-Date -Format s)); Stop-Transcript | Out-Null; New-Item "$Out\done" -ItemType File -Force | Out-Null; shutdown /s /t 5; exit
}

# ---------- 1. the defect of the old helper: IgnoreNew drops a "restore" that comes during a sync
Set-ScheduledTask -TaskName 'Yaytsegate Firewall' -Settings (New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 2)) | Out-Null
foreach ($delay in 500, 1500, 2500, 3500) {
    Log ("1 kill on: " + (KillOn))
    $t0 = Get-Date; Start-ScheduledTask -TaskName 'Yaytsegate Firewall'      # a sync is running…
    Start-Sleep -Milliseconds $delay
    Utf8 "$D\strict.json" '{"enabled": true, "kill_all": true, "kill_firewall": false}'   # …the old tray lifts:
    Utf8 "$D\kill-switch.json" '{"on": false, "allow": [], "lan": true}'
    Start-ScheduledTask -TaskName 'Yaytsegate Firewall'                       # one start, "success" = it started
    $state = (Get-ScheduledTask -TaskName 'Yaytsegate Firewall').State
    while ((Get-ScheduledTask -TaskName 'Yaytsegate Firewall').State -eq 'Running') { Start-Sleep -Milliseconds 200 }
    Log ("1 old IgnoreNew, lift after ${delay} ms while '$state' (run took " + [int]((Get-Date) - $t0).TotalMilliseconds + " ms): profiles=" + (Profiles) + " other=" + (Probe other))
}
& powershell -NoProfile -ExecutionPolicy Bypass -File 'C:\sbx\helper-install.ps1'   # back to the shipped registration (Queue)

Reset
# ---------- 2. busy helper + "Restore internet" (core): the request waits its turn and is answered
Log ("2 kill on: " + (KillOn))
foreach ($i in 1..3) {
    $n = Req; Start-ScheduledTask -TaskName 'Yaytsegate Firewall'     # the app's sync is running
    Start-Sleep -Milliseconds (200 * $i)
    $c = Core
    Log ("2.$i restore during a busy helper: " + (CoreResult $c) + " profiles=" + (Profiles) + " other=" + (Probe other) + " killrules=" + (KillRules))
    Log ("2.$i kill on again: " + (KillOn))
}

# ---------- 3. repeated clicks and a stale request
$a = Core; Start-Sleep -Milliseconds 200; $b = Core
Log ("3 two clicks at once: first " + (CoreResult $a) + " / second " + (CoreResult $b))
Log ("3 after: profiles=" + (Profiles) + " other=" + (Probe other))
Utf8 "$D\kill-switch.json" '{"on": true, "allow": ["C:\\t\\vpn.exe"], "lan": true}'   # an older sync's view arrives late
$res = Helper
Log ("3 stale request after restore: kill=" + $res.kill + " profiles=" + (Profiles) + " other=" + (Probe other))

Reset
# ---------- 4. helper failure: the saved original setting is damaged
Log ("4 kill on: " + (KillOn))
Utf8 "$D\kill-switch-previous.json" '{bad json'
Log ("4 restore (core) with damaged saved setting: " + (CoreResult (Core)) + " profiles=" + (Profiles) + " vpn=" + (Probe vpn) + " other=" + (Probe other))
Log ("4 recovery normal, limitation answered 'no': " + (Recovery @('-Action', 'normal', '-Confirmed', '-Answer', 'no')) + " | profiles=" + (Profiles) + " vpn=" + (Probe vpn))
Log ("4 recovery normal, limitation answered 'yes': " + (Recovery @('-Action', 'normal', '-Confirmed', '-Answer', 'yes')) + " | profiles=" + (Profiles) + " other=" + (Probe other) + " killrules=" + (KillRules))
Log ("4 recovery normal again (safe to repeat): " + (Recovery @('-Action', 'normal', '-Confirmed', '-Answer', 'no')) + " | profiles=" + (Profiles))

Reset
# ---------- 5. a third-party "allow every program" rule while the block is on
New-NetFirewallRule -DisplayName 'Test: other app allows everything' -Direction Outbound -Action Allow -Profile Any | Out-Null
Log ("5 kill on: " + (KillOn))
$res = Get-Content -Raw "$D\firewall-result.txt" | ConvertFrom-Json
Log ("5 helper sees conflicts: " + (@($res.conflicts) -join ', ') + " | other (control request)=" + (Probe other))
Log ("5 recovery status: " + (Recovery @('-Action', 'status')))
Log ("5 recovery normal: " + (Recovery @('-Action', 'normal', '-Confirmed', '-Answer', 'no')) + " | third-party rule kept=" + @(Get-NetFirewallRule -DisplayName 'Test: other app allows everything' -ErrorAction SilentlyContinue).Count)
Remove-NetFirewallRule -DisplayName 'Test: other app allows everything'

Reset
# ---------- 6. the temporary Block of an interrupted "turn on TUN"
function TunCut($withFile) {
    $saved = Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultOutboundAction
    if ($withFile) {   # the same saving as v2rayn_tun.script
        @($saved | ForEach-Object { @{name = [string]$_.Name; enabled = [string]$_.Enabled; action = [string]$_.DefaultOutboundAction} }) | ConvertTo-Json | Set-Content -LiteralPath "$D\tun-switch-previous.json" -Encoding UTF8
        (Get-Item "$D\tun-switch-previous.json").LastWriteTime = (Get-Date).AddMinutes(-5)
    }
    New-NetFirewallRule -DisplayName 'Yaytsegate: v2rayN while TUN starts' -Group 'YaytsegateTunSwitch' -Direction Outbound -Action Allow -Program 'C:\t\vpn.exe' | Out-Null
    Set-NetFirewallProfile -All -Enabled True -DefaultOutboundAction Block
    # …and here the switch was cut off: no `finally`
}
TunCut $true
Log ("6a cut TUN switch (new version, data saved): profiles=" + (Profiles) + " other=" + (Probe other))
Log ("6a restore (core): " + (CoreResult (Core)) + " profiles=" + (Profiles) + " other=" + (Probe other) + " tunrules=" + @(Get-NetFirewallRule -Group 'YaytsegateTunSwitch' -ErrorAction SilentlyContinue).Count)
TunCut $false
Log ("6b cut TUN switch (old version, nothing saved): profiles=" + (Profiles) + " other=" + (Probe other))
Log ("6b restore (core): " + (CoreResult (Core)) + " profiles=" + (Profiles))
Log ("6b recovery normal: " + (Recovery @('-Action', 'normal', '-Confirmed', '-Answer', 'yes')) + " | profiles=" + (Profiles) + " other=" + (Probe other))

Reset
# ---------- 7. recovery "protected access": VPN at a new path, its local proxy, direct exit stays closed
Log ("7 kill on: " + (KillOn))
Log ("7 recovery protected, no VPN running: " + (Recovery @('-Action', 'protected')) + " | profiles=" + (Profiles) + " other=" + (Probe other))
New-Item "$T\vpnapp" -ItemType Directory -Force | Out-Null
Copy-Item "$PSHOME\powershell.exe" "$T\vpnapp\xray.exe" -Force
$vpnProc = Start-Process "$T\vpnapp\xray.exe" -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'C:\sbx\proxy.ps1' -PassThru -WindowStyle Hidden
Start-Sleep 3
Log ("7 recovery protected, VPN at a path not yet allowed: " + (Recovery @('-Action', 'protected')) + " | other=" + (Probe other) + " vpn allowed=" + ((Get-Content -Raw "$D\kill-switch.json") -match 'vpnapp'))
Stop-Process $vpnProc -Force
Log ("7 recovery normal: " + (Recovery @('-Action', 'normal', '-Confirmed', '-Answer', 'no')) + " | profiles=" + (Profiles) + " other=" + (Probe other))

Reset
# ---------- 8. damaged app state
Utf8 "$D\strict.json" '{not json'
Utf8 "$D\kill-switch.json" 'garbage'
Log ("8 recovery status with damaged files: " + (Recovery @('-Action', 'status')))
Log ("8 restore (core) with damaged files: " + (CoreResult (Core)) + " profiles=" + (Profiles))
Log ("8 recovery protected with damaged files: " + (Recovery @('-Action', 'protected')) + " | profiles=" + (Profiles))

Log ("end " + (Get-Date -Format s))
Stop-Transcript | Out-Null
New-Item "$Out\done" -ItemType File -Force | Out-Null
shutdown /s /t 5
