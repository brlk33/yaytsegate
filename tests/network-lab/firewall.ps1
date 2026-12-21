# Disposable Windows Sandbox, elevated. Generate defs.ps1 from firewall.SYNC_FUNCTIONS.
$ErrorActionPreference = 'Stop'
if (-not (Test-Path C:\Evidence) -or @(Get-NetAdapter | Where-Object Status -eq Up).Count) { throw 'Offline VM required' }
. "$PSScriptRoot\defs.ps1"
$group = 'YG-Lab-' + [guid]::NewGuid()
$base = Join-Path $env:TEMP $group
New-Item -ItemType Directory -Path "$base\a","$base\b" | Out-Null
$a = "$base\a\probe.exe"
$b = "$base\b\probe.exe"
foreach ($path in $a,$b) { Copy-Item "$env:SystemRoot\System32\curl.exe" -Destination $path }
$p = @{group=$group; kgroup="$group-kill"; tungroup="$group-tun"; wanted="$base\wanted"; request="$base\req";
       result="$base\res"; kill="$base\kill"; strict="$base\strict"; previous="$base\prev"; muted="$base\muted"; tunfile="$base\tun"}
function Check-State($expected) {
    $items = @(Get-NetFirewallRule -Group $group -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
    $managed = @($items | Where-Object { $_.Description -like 'yg1:*' })
    if ($items.Count -ne ($managed.Count + 1)) { throw 'foreign rule lost' }
    if ($expected) {
        if ($managed.Count -ne 1 -or $managed[0].Enabled -ne 'True' -or $managed[0].Action -ne 'Block' -or
            ($managed[0] | Get-NetFirewallApplicationFilter).Program -ne $expected -or
            ($managed[0] | Get-NetFirewallInterfaceFilter).InterfaceAlias -ne 'Any') { throw 'unexpected filter' }
    } elseif ($managed.Count) { throw 'stale filter' }
}
try {
    New-NetFirewallRule -DisplayName 'Unrelated lab rule' -Description manual -Group $group -Direction Outbound -Action Block -Program "$base\unrelated.exe" | Out-Null
    foreach ($n in 1..3) {
        foreach ($target in $a,$b) {
            ConvertTo-Json -InputObject @($target) | Set-Content -LiteralPath $p.wanted -Encoding UTF8
            $s=YgApplyNow $p 0
            if (-not $s.ok) { throw $s.error }
            Check-State $target
            '{' | Set-Content -LiteralPath $p.wanted
            $s=YgApplyNow $p 0
            if ($s.ok) { throw 'corrupt accepted' }
            Check-State $target
        }
        '[]' | Set-Content -LiteralPath $p.wanted
        $s=YgApplyNow $p 0
        if (-not $s.ok) { throw $s.error }
        Check-State $null
        "pass $n exact EXE, all interfaces, corrupt input retained, removal, unrelated rule intact"
    }
} finally {
    Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    foreach ($path in $a,$b) { Remove-Item -LiteralPath $path }
}
