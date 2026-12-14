param($v)
$ErrorActionPreference = 'Stop'
. C:\sbx\defs.ps1
YgSync $G (BSpecs ($v -eq '1'))
