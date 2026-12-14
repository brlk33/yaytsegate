. C:\sbx\common.ps1
$T = 'C:\t'
$G = 'Yaytsegate'
$KG = 'Yaytsegate kill switch'
function BSpec($p, $v) {
    $ra = if ($v) { $REMOTE } else { $REMOTE[0..1] }
    @{DisplayName = 'Yaytsegate: ' + [IO.Path]::GetFileNameWithoutExtension($p); Action = 'Block'; Program = $p; RemoteAddress = $ra}
}
function BSpecs($v) {
    $list = @()
    foreach ($f in 1..4) { $list += BSpec "$T\f$f.exe" $v }
    $list += BSpec "$T\protected.exe" $v
    $list
}
function KSpecs($v) {
    $vpn = @{DisplayName = 'Yaytsegate VPN: vpn'; Action = 'Allow'; Program = "$T\vpn.exe"}
    if ($v) { $vpn.RemoteAddress = $REMOTE }
    @($vpn,
      @{DisplayName = 'Yaytsegate: DNS'; Action = 'Allow'; Service = 'Dnscache'; Protocol = 'UDP'; RemotePort = '53'},
      @{DisplayName = 'Yaytsegate: DNS TCP'; Action = 'Allow'; Service = 'Dnscache'; Protocol = 'TCP'; RemotePort = '53'},
      @{DisplayName = 'Yaytsegate: DHCP'; Action = 'Allow'; Service = 'Dhcp'; Protocol = 'UDP'; RemotePort = '67'},
      @{DisplayName = 'Yaytsegate: local network'; Action = 'Allow'; RemoteAddress = $LAN})
}
