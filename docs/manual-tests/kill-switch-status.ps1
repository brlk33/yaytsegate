# Яйцегейт: what the kill switch looks like right now. Reads only, changes nothing.
# Run in an ordinary PowerShell window (no administrator needed):
#   powershell -ExecutionPolicy Bypass -File kill-switch-status.ps1
$ErrorActionPreference = 'Continue'
$data = Join-Path $env:LOCALAPPDATA 'Yaytsegate'

Write-Host "`n== Windows Firewall profiles (what is in force) ==" -ForegroundColor Cyan
Get-NetFirewallProfile -PolicyStore ActiveStore | Format-Table Name, Enabled, DefaultOutboundAction -AutoSize

Write-Host "== Yaytsegate kill switch rules ==" -ForegroundColor Cyan
$rules = @(Get-NetFirewallRule -Group 'Yaytsegate kill switch' -ErrorAction SilentlyContinue)
if ($rules.Count -eq 0) { Write-Host 'none (the switch is off)' }
else { $rules | Format-Table DisplayName, Action, Enabled -AutoSize }

Write-Host "== Helper task ==" -ForegroundColor Cyan
schtasks /Query /TN 'Yaytsegate Firewall' /FO LIST 2>$null | Select-String 'Status|Last Run|Last Result'

Write-Host "`n== Last answer of the helper ==" -ForegroundColor Cyan
$result = Join-Path $data 'firewall-result.txt'
if (Test-Path $result) { Get-Content $result } else { Write-Host 'no answer yet' }
Write-Host ("Saved previous defaults: " + (Test-Path (Join-Path $data 'kill-switch-previous.json')))

Write-Host "`n== Direct connection test (should FAIL when the switch is on and this is not the VPN) ==" -ForegroundColor Cyan
try {
    $client = New-Object Net.Sockets.TcpClient
    $task = $client.ConnectAsync('1.1.1.1', 443)
    if ($task.Wait(4000) -and $client.Connected) {
        Write-Host ("CONNECTED from " + $client.Client.LocalEndPoint) -ForegroundColor Yellow
        Write-Host 'If that local address belongs to a VPN (TUN) adapter, it is fine; otherwise the block is NOT in force.'
    } else { Write-Host 'blocked (good when the switch is on)' -ForegroundColor Green }
    $client.Close()
} catch { Write-Host 'blocked (good when the switch is on)' -ForegroundColor Green }

Write-Host "`n== Adapters ==" -ForegroundColor Cyan
Get-NetAdapter | Format-Table Name, InterfaceDescription, Status -AutoSize
