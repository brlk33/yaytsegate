# Runs inside Windows Sandbox. Real Windows Firewall, real connections; copies of curl stand in for apps.
$ErrorActionPreference = 'Continue'
$R = 'C:\sbx\out'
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

# ---------- A: per-app block, OLD method (delete the group, then build it again)
Clean
YgSync $G (BSpecs $false)
Log ("A setup: protected=" + (Probe protected) + " allowed=" + (Probe allowed))
$jobs = @((StartProbe protected A), (StartProbe allowed A)); Start-Sleep 4
$t0 = Get-Date
for ($i = 0; $i -lt 25; $i++) {
    Get-NetFirewallRule -Group $G -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    foreach ($s in (BSpecs ($i % 2 -eq 0))) { New-NetFirewallRule @s -Group $G -Direction Outbound -Profile Any | Out-Null }
}
Log ("A old method: 25 syncs in " + [int]((Get-Date) - $t0).TotalSeconds + " s")
StopProbes A $jobs; Log (Count A protected); Log (Count A allowed)

# ---------- B: per-app block, NEW method (YgSync, every rule replaced on each sync: worst case)
Clean
YgSync $G (BSpecs $false)
$script:ygchanged = 0; YgSync $G (BSpecs $false); Log ("B unchanged resync: changes=" + $script:ygchanged)
$jobs = @((StartProbe protected B), (StartProbe allowed B)); Start-Sleep 4
$script:ygchanged = 0; $t0 = Get-Date
for ($i = 0; $i -lt 25; $i++) { YgSync $G (BSpecs ($i % 2 -eq 0)) }
Log ("B new method: 25 syncs in " + [int]((Get-Date) - $t0).TotalSeconds + " s, changes=" + $script:ygchanged)
StopProbes B $jobs; Log (Count B protected); Log (Count B allowed)
Log ("B rules after: " + @(Get-NetFirewallRule -Group $G).Count)

# ---------- C: helper killed at random moments during a sync (new method)
$jobs = @((StartProbe protected C), (StartProbe allowed C)); Start-Sleep 4
for ($i = 0; $i -lt 20; $i++) {
    $p = Start-Process powershell -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'C:\sbx\one.ps1', ($i % 2)
    Start-Sleep -Milliseconds (Get-Random -Minimum 400 -Maximum 3000)
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    $p.WaitForExit()
}
StopProbes C $jobs; Log (Count C protected); Log (Count C allowed)
$left = @(Get-NetFirewallRule -Group $G)
Log ("C rules left after kills: " + $left.Count + ", protected rules: " + @($left | Where-Object { ($_ | Get-NetFirewallApplicationFilter).Program -eq "$T\protected.exe" }).Count)
$script:ygchanged = 0; YgSync $G (BSpecs $false); Log ("C next full sync cleans up: rules=" + @(Get-NetFirewallRule -Group $G).Count)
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
