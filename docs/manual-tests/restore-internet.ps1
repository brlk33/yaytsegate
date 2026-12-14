# Яйцегейт: EMERGENCY. Takes the "For all programs" block off without Yaytsegate. Run as administrator:
#   right click PowerShell -> Run as administrator, then
#   powershell -ExecutionPolicy Bypass -File restore-internet.ps1
# It removes only Yaytsegate's kill switch rules and puts the firewall's outbound default back
# (the saved one, or "Allow", which is the Windows default).
$data = Join-Path $env:LOCALAPPDATA 'Yaytsegate'
$prev = Join-Path $data 'kill-switch-previous.json'
$restored = $false
if (Test-Path $prev) {
    foreach ($e in @(Get-Content -Raw $prev | ConvertFrom-Json)) {
        if (($e.name -in 'Domain','Private','Public') -and ($e.action -in 'Allow','Block','NotConfigured')) {
            Set-NetFirewallProfile -Name $e.name -DefaultOutboundAction $e.action; $restored = $true }
    }
    Remove-Item $prev -Force
}
if (-not $restored) { Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Allow }
Get-NetFirewallRule -Group 'Yaytsegate kill switch' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
$kill = Join-Path $data 'kill-switch.json'
if (Test-Path $kill) { '{"on": false, "allow": [], "lan": true}' | Set-Content $kill -Encoding UTF8 }
$strict = Join-Path $data 'strict.json'
if (Test-Path $strict) {
    $s = Get-Content -Raw $strict | ConvertFrom-Json
    $s | Add-Member -NotePropertyName kill_firewall -NotePropertyValue $false -Force
    $s | ConvertTo-Json -Depth 20 | Set-Content $strict -Encoding UTF8
}
Get-NetFirewallProfile | Format-Table Name, DefaultOutboundAction -AutoSize
Write-Host 'Internet restored. "For all programs" is off.' -ForegroundColor Green
