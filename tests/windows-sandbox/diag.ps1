$ErrorActionPreference = 'Continue'
$R = 'C:\sbx\out4'
New-Item $R -ItemType Directory -Force | Out-Null
Start-Transcript "$R\transcript.txt" | Out-Null
trap { Add-Content "$R\results.txt" ("ERROR " + $_.Exception.Message + " at " + $_.InvocationInfo.ScriptLineNumber); continue }
function Log($s) { Add-Content "$R\results.txt" ([string]$s) }
. C:\sbx\defs.ps1
$ErrorActionPreference = 'Continue'
New-Item $T -ItemType Directory -Force | Out-Null
foreach ($n in 'vpn', 'other') { Copy-Item "$env:windir\System32\curl.exe" "$T\$n.exe" -Force }
$url = 'http://www.msftconnecttest.com/connecttest.txt'
function Probe($n) { & "$T\$n.exe" -s -o NUL -w '%{http_code}' --max-time 3 $url }

Log ("persistent " + ((Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object { $_.Name + ':' + $_.DefaultOutboundAction }) -join ','))
Log ("active " + ((Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { $_.Name + ':' + $_.Enabled + ':' + $_.DefaultOutboundAction }) -join ','))
Log ("connection profile " + ((Get-NetConnectionProfile | ForEach-Object { $_.InterfaceAlias + ':' + $_.NetworkCategory }) -join ','))
$any = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Action Allow -Enabled True | Where-Object {
    $app = $_ | Get-NetFirewallApplicationFilter; $svc = $_ | Get-NetFirewallServiceFilter
    ($app.Program -eq 'Any') -and ($svc.Service -eq 'Any') -and (-not $_.Owner) })
Log ("outbound allow rules for any program: " + $any.Count)
foreach ($rule in $any) {
    Log ("  name=" + $rule.DisplayName + " | id=" + $rule.Name + " | group=" + $rule.Group + " | source=" + $rule.PolicyStoreSourceType + " | profile=" + $rule.Profile)
    try { $a = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop; Log ("  remote=" + ($a.RemoteAddress -join ',')) } catch { Log ("  addr error " + $_.Exception.Message) }
    try { $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop; Log ("  proto=" + $pf.Protocol + " port=" + ($pf.RemotePort -join ',')) } catch { Log ("  port error " + $_.Exception.Message) }
    try { $if = Get-NetFirewallInterfaceTypeFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop; Log ("  iftype=" + $if.InterfaceType) } catch { }
}
YgSync $KG (KSpecs $false)
Set-NetFirewallProfile -Profile Domain, Private, Public -DefaultOutboundAction Block
Start-Sleep 2
Log ("after Set (persistent): active " + ((Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { $_.Name + ':' + $_.DefaultOutboundAction }) -join ','))
Log ("probe vpn=" + (Probe vpn) + " other=" + (Probe other))
Log ("netsh: " + ((netsh advfirewall show currentprofile | Select-String 'Firewall Policy') -join ' '))

# without our local-network allow (the sandbox gateway is a private address: does that rule open it?)
Get-NetFirewallRule -Group $KG | Where-Object DisplayName -eq 'Yaytsegate: local network' | Remove-NetFirewallRule
Start-Sleep 1
Log ("without LAN rule: vpn=" + (Probe vpn) + " other=" + (Probe other))
$ip = (Resolve-DnsName www.msftconnecttest.com -Type A -ErrorAction SilentlyContinue | Where-Object IPAddress | Select-Object -First 1).IPAddress
Log ("target resolves to private? " + ($ip -match '^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)'))
Log ("route " + ((Get-NetRoute -DestinationPrefix 0.0.0.0/0 | ForEach-Object { $_.InterfaceAlias + ' via ' + $_.NextHop }) -join ','))
Log ("proxy " + (netsh winhttp show proxy | Select-String 'Direct|Proxy Server'))
Log ("env proxy " + $env:HTTP_PROXY + ' ' + $env:http_proxy)
Log ("curl verbose: " + ((& "$T\other.exe" -sv -o NUL --max-time 3 $url 2>&1 | Select-String 'Connected to|Trying') -join ' '))

Set-NetFirewallProfile -Profile Domain, Private, Public -DefaultOutboundAction NotConfigured
New-Item "$R\done" -ItemType File -Force | Out-Null
shutdown /s /t 5
