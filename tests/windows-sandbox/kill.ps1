# Runs inside Windows Sandbox. Real Windows Firewall, real connections; copies of curl stand in for apps.
$ErrorActionPreference = 'Continue'
$R = 'C:\sbx\out5'
New-Item $R -ItemType Directory -Force | Out-Null
Start-Transcript "$R\transcript.txt" | Out-Null
function Log($s) { Add-Content "$R\results.txt" $s; $s }
. C:\sbx\defs.ps1
$ErrorActionPreference = 'Continue'

Log ("start " + (Get-Date -Format s) + " build " + [Environment]::OSVersion.Version)
Log ("admin " + ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators'))
Log ("mpssvc " + (Get-Service mpssvc).Status + " profiles " + ((Get-NetFirewallProfile | ForEach-Object { $_.Name + ':' + $_.Enabled + ':' + $_.DefaultOutboundAction }) -join ','))
New-Item $T -ItemType Directory -Force | Out-Null
foreach ($n in 'protected', 'allowed', 'vpn', 'other') { Copy-Item "$env:windir\System32\curl.exe" "$T\$n.exe" -Force }
$url = 'http://www.msftconnecttest.com/connecttest.txt'
function Probe($n) { & "$T\$n.exe" -s -o NUL -w '%{http_code}' --max-time 3 $url }

function StartProbe($n, $tag) {
    $file = "$R\probe-$tag-$n.txt"
    Start-Job -ArgumentList "$T\$n.exe", $url, $file, "$R\stop-$tag" -ScriptBlock {
        param($exe, $url, $file, $stop)
        while (-not (Test-Path $stop)) {
            $c = & $exe -s -o NUL -w '%{http_code}' --max-time 2 $url
            Add-Content $file ((Get-Date).ToString('HH:mm:ss.fff') + ' ' + $c)
            Start-Sleep -Milliseconds 40
        }
    }
}
function StopProbes($tag, $jobs) {
    Start-Sleep 2
    New-Item "$R\stop-$tag" -ItemType File -Force | Out-Null
    $jobs | Wait-Job -Timeout 20 | Out-Null
    $jobs | Remove-Job -Force
}
function Count($tag, $n) {
    $l = @(Get-Content "$R\probe-$tag-$n.txt" -ErrorAction SilentlyContinue)
    $ok = @($l | Where-Object { $_ -match ' 200$' }).Count
    "$tag $n probes=$($l.Count) passed=$ok refused=$($l.Count - $ok)"
}
function Clean { foreach ($g in $G, $KG) { Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue | Remove-NetFirewallRule } }

Log ("baseline protected=" + (Probe protected) + " allowed=" + (Probe allowed) + " vpn=" + (Probe vpn))

# the sandbox's own 'allow any program out' rule (absent on regular Windows) would defeat the Block default
Get-NetFirewallRule -DisplayName 'Container: allow outbound' -ErrorAction SilentlyContinue | Disable-NetFirewallRule
Log ("container allow rule enabled: " + ((Get-NetFirewallRule -DisplayName 'Container: allow outbound' -ErrorAction SilentlyContinue).Enabled -join ','))
Clean
# ---------- D: kill switch (DefaultOutboundAction Block + allows)
$previous = @(Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object { @{name = [string]$_.Name; action = [string]$_.DefaultOutboundAction} })
YgSync $KG (KSpecs $false)
Set-NetFirewallProfile -Profile Domain, Private, Public -DefaultOutboundAction Block
Start-Sleep 1
Log ("D on: vpn=" + (Probe vpn) + " other=" + (Probe other))

$jobs = @((StartProbe vpn D1), (StartProbe other D1)); Start-Sleep 4
for ($i = 0; $i -lt 20; $i++) {
    Get-NetFirewallRule -Group $KG -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    foreach ($s in (KSpecs ($i % 2 -eq 0))) { New-NetFirewallRule @s -Group $KG -Direction Outbound -Profile Any | Out-Null }
}
StopProbes D1 $jobs; Log ("D old method: " + (Count D1 vpn)); Log ("D old method: " + (Count D1 other))

Get-NetFirewallRule -Group $KG -ErrorAction SilentlyContinue | Remove-NetFirewallRule
YgSync $KG (KSpecs $false)
$jobs = @((StartProbe vpn D2), (StartProbe other D2)); Start-Sleep 4
for ($i = 0; $i -lt 20; $i++) { YgSync $KG (KSpecs ($i % 2 -eq 0)) }
StopProbes D2 $jobs; Log ("D new method: " + (Count D2 vpn)); Log ("D new method: " + (Count D2 other))

# turning off in the new order: the default first, then the allows
foreach ($e in $previous) { Set-NetFirewallProfile -Name $e.name -DefaultOutboundAction $e.action }
YgSync $KG @()
Start-Sleep 1
Log ("D off: vpn=" + (Probe vpn) + " other=" + (Probe other) + " rules=" + @(Get-NetFirewallRule -Group $KG -ErrorAction SilentlyContinue).Count)

Log ("end " + (Get-Date -Format s))
Stop-Transcript | Out-Null
New-Item "$R\done" -ItemType File -Force | Out-Null
shutdown /s /t 5
