$ErrorActionPreference = 'Stop'
$out = Join-Path $PSScriptRoot '..\..\.build\dual-stack'
foreach ($name in 'A','B') {
    $folder = Join-Path $out $name
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    $exe = Join-Path $folder 'probe.exe'
    & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:exe "/out:$exe" (Join-Path $PSScriptRoot 'Probe.cs')
    if ($LASTEXITCODE -ne 0) { throw 'Probe compilation failed' }
}
