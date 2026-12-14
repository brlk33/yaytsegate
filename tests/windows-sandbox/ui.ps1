# The new interface in Windows Sandbox: «Настроить» and «Усиленная защита» driven in the real window of the installed
# build (Yaytsegate.exe --ui-check, see ui_check.py), with a stand-in v2rayN (a copy of powershell named v2rayN.exe
# serving proxy.ps1 on 10808). Real Windows Firewall, Task Scheduler and autostart; copies of curl stand in for apps.
$ErrorActionPreference = 'Continue'
$Out = 'C:\sbx\out-ui'
New-Item $Out -ItemType Directory -Force | Out-Null
Start-Transcript "$Out\transcript.txt" | Out-Null
function Log($s) { Add-Content "$Out\results.txt" ([string]$s) -Encoding UTF8; [string]$s }
$T = 'C:\t'; New-Item $T -ItemType Directory -Force | Out-Null
Copy-Item "$env:windir\System32\curl.exe" "$T\other.exe" -Force
Copy-Item "$env:windir\System32\curl.exe" "$T\plain.exe" -Force
$url = 'http://www.msftconnecttest.com/connecttest.txt'
function Direct($n) { & "$T\$n.exe" -s -o NUL -w '%{http_code}' --noproxy '*' --max-time 5 $url }
function ViaVpn($n) { & "$T\$n.exe" -s -o NUL -w '%{http_code}' -x 'http://127.0.0.1:10808' --max-time 8 $url }
$Tun = Test-Path 'C:\sbx\tun.json'
function SysProxy { $r = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; if ($r.ProxyEnable -eq 1) { [string]$r.ProxyServer } else { '' } }
function Browser { $s = SysProxy; if ($s) { & "$T\plain.exe" -s -o NUL -w '%{http_code}' -x "http://$s" --max-time 10 'https://www.example.com/' } else { & "$T\plain.exe" -s -o NUL -w '%{http_code}' --max-time 10 'https://www.example.com/' } }
function Probes { "other direct=" + (Direct other) + " other via VPN=" + (ViaVpn other) + " plain direct=" + (Direct plain) + " https via VPN=" + (& "$T\plain.exe" -s -o NUL -w '%{http_code}' -x 'http://127.0.0.1:10808' --max-time 10 'https://ipwho.is/') + " browser(sysproxy " + (SysProxy) + ")=" + (Browser) + " tun=" + [bool](Get-NetAdapter -Name 'singbox_tun' -ErrorAction SilentlyContinue | Where-Object Status -eq Up) }
function Rules { (@(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Group -like 'Yaytsegate*' }) | ForEach-Object { $_.Group + ':' + $_.DisplayName + ':' + $_.Action }) -join ' | ' }

Log ("start " + (Get-Date -Format s) + " build " + [Environment]::OSVersion.Version)
Get-NetFirewallRule -DisplayName 'Container: allow outbound' -ErrorAction SilentlyContinue | Disable-NetFirewallRule

# ---- the stand-in v2rayN
$V = 'C:\v2rayN'; New-Item "$V\guiConfigs" -ItemType Directory -Force | Out-Null
Copy-Item "$PSHOME\powershell.exe" "$V\v2rayN.exe" -Force
Copy-Item 'C:\sbx\guiNDB.db' "$V\guiConfigs\guiNDB.db" -Force
Copy-Item 'C:\sbx\guiNConfig.json' "$V\guiConfigs\guiNConfig.json" -Force
New-Item "$V\bin\sing_box" -ItemType Directory -Force | Out-Null
if ($Tun) { Copy-Item 'C:\sbx\sing-box.exe' "$V\bin\sing_box\sing-box.exe" -Force }
function StartVpn {
    Start-Process "$V\v2rayN.exe" -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'C:\sbx\proxy.ps1', '-Port', '10808' -WindowStyle Hidden; Start-Sleep 3
    # v2rayN turns the system proxy on as well (as on the person's computer)
    Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' ProxyEnable 1
    Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' ProxyServer '127.0.0.1:10808'
    if ($Tun) { Start-Process "$V\bin\sing_box\sing-box.exe" -ArgumentList 'run', '-c', 'C:\sbx\tun.json' -WindowStyle Hidden; Start-Sleep 6 }
}
StartVpn
$D = Join-Path $env:LOCALAPPDATA 'Yaytsegate'; New-Item $D -ItemType Directory -Force | Out-Null
[IO.File]::WriteAllText("$D\v2ray-path.txt", $V)
Log ("baseline: " + (Probes))

# ---- install the build (files and Start menu, like the installer), then the phases in the real window
$setup = Start-Process 'C:\sbx\YaytsegateSetup.exe' -ArgumentList '--verify', 'C:\yg' -PassThru -Wait
Log ("installer --verify exit=" + $setup.ExitCode)
$App = (Get-ChildItem 'C:\yg' -Directory -Filter 'app-*' | Select-Object -First 1).FullName
$env:YG_UI_CHECK = '1'; $env:YG_UI_APP = "$T\other.exe"
function Phase($name) {
    $p = Start-Process "$App\Yaytsegate.exe" -ArgumentList '--ui-check', $Out, $name -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit(300000)) { $p.Kill(); Log "$name : killed after 5 min" }
    Log ("== $name exit=" + $p.ExitCode)
    $j = Get-Content "$Out\$name.json" -Raw -ErrorAction SilentlyContinue
    if ($j) { $o = $j | ConvertFrom-Json; Log ("   egg=" + $o.egg + " title=" + $o.hero_title + " | " + $o.hero_text); Log ("   strict=" + $o.strict + " switch=" + $o.steel_switch + " installed=" + $o.installed + " check=" + ($o.home_check | ConvertTo-Json -Compress -Depth 4)); Log ("   steel_check=" + ($o.steel_check | ConvertTo-Json -Compress) + " firewall=" + ($o.firewall_now | ConvertTo-Json -Compress -Depth 4)); Log ("   events: " + ($o.events -join ' ; ')); Log ("   exit_info: " + ($o.exit_info | ConvertTo-Json -Compress)) }
    Log ("   firewall rules: " + (Rules))
    Log ("   " + (Probes))
    Log ("   autostart: " + ((Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object { $_.Name -like '*aytsegate*' } | ForEach-Object { $_.Name }) + " tasks: " + ((Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like '*aytsegate*' } | ForEach-Object { $_.TaskName + '=' + $_.State }) -join ','))
}
Phase 'setup'
Phase 'steel'
Phase 'off'
Get-Process -Name 'v2rayN', 'sing-box' -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 2
Phase 'novpn'
Phase 'steel2'
StartVpn
Phase 'setup2'
Phase 'steel3'
if (Test-Path 'C:\sbx\discord.ps1') { & 'C:\sbx\discord.ps1' }
Log ("done " + (Get-Date -Format s))
Copy-Item "$D\*.log" $Out -ErrorAction SilentlyContinue
Get-ChildItem $D -Filter '*.log' -Recurse -ErrorAction SilentlyContinue | Copy-Item -Destination $Out -ErrorAction SilentlyContinue
Stop-Transcript | Out-Null
New-Item "$Out\finished.txt" -ItemType File -Force | Out-Null
