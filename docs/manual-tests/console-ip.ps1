# Яйцегейт: which address each console program goes out with. Each line sends one request to api.ipify.org,
# which sees only the address it came from. Compare every line with the VPN address shown in v2rayN.
# With "For all programs" on, the programs that go around the VPN should say "no connection".
$ErrorActionPreference = 'SilentlyContinue'
$url = 'https://api.ipify.org'
function Show($name, $value) { if ($value) { Write-Host ("{0,-12} {1}" -f $name, $value) } else { Write-Host ("{0,-12} no connection" -f $name) -ForegroundColor Green } }
Show 'curl' (& "$env:SystemRoot\System32\curl.exe" -s -m 10 $url)
Show 'PowerShell' ((Invoke-WebRequest -UseBasicParsing -TimeoutSec 10 $url).Content)
if (Get-Command python -ErrorAction SilentlyContinue) { Show 'Python' (python -I -c "import urllib.request as u;print(u.urlopen('$url',timeout=10).read().decode())" 2>$null) }
if (Get-Command node -ErrorAction SilentlyContinue) { Show 'Node.js' (node -e "require('https').get('$url',r=>{let d='';r.on('data',c=>d+=c);r.on('end',()=>console.log(d))}).on('error',()=>{})" 2>$null) }
if (Get-Command git -ErrorAction SilentlyContinue) { Write-Host ("{0,-12} proxy: {1}" -f 'Git', ((git config --global --get http.proxy) -as [string])) }
if ((wsl.exe -l -q 2>$null) -replace "`0", '') { Show 'WSL' (wsl.exe -e sh -c "curl -s -m 10 $url || wget -qO- -T 10 $url") }
