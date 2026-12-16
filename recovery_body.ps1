param(
    [string]$Data = '',
    [ValidateSet('', 'status', 'protected', 'normal')][string]$Action = '',
    [string]$Answer = '',
    [switch]$Confirmed,
    [switch]$NoPause,
    [switch]$Elevated
)
# Яйцегейт: восстановление сети. Works when the app does not open, the VPN is down and there is no internet:
# no window, no tray, no core, nothing from the internet. Changes only what Yaytsegate owns: its own rule
# groups, the firewall default it saved itself, the temporary block of its TUN switch. Other rules are never
# touched. Safe to run again.
# Exit codes: 0 done, 2 cancelled, 3 left as is (VPN not running / a block that is not ours), 4 changed but the
# check did not pass, 5 no administrator permission, 6 error.
$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
if (-not $Data) { $Data = Join-Path $env:LOCALAPPDATA 'Yaytsegate' }
# @@FUNCTIONS@@

function Say($text) { Write-Host $text }
function WriteJson($value, $path) {
    # without a BOM, like the app writes its own files
    [IO.File]::WriteAllText($path, ($value | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding($false)))
}
function Ask($question) {
    if ($Answer) { Say "$question $Answer"; return ($Answer -match '^(y|yes|д|да)$') }
    $reply = Read-Host "$question (да/нет)"
    return ($reply -match '^\s*(д|да|y|yes)\s*$')
}
function Finish($code) {
    if (-not $NoPause) { [void](Read-Host 'Нажмите Enter, чтобы закрыть окно') }
    exit $code
}
function IsAdmin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}
$VpnNames = 'v2rayN', 'xray', 'v2ray', 'sing-box', 'mihomo', 'clash', 'clash-verge', 'verge-mihomo', 'hiddify',
            'HiddifyCli', 'nekoray', 'nekobox', 'wireguard', 'openvpn', 'openvpn-gui', 'AmneziaVPN', 'Outline'
function VpnProcesses { @(Get-Process -Name $VpnNames -ErrorAction SilentlyContinue) }
function TunUp { @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and (($_.InterfaceDescription -match $YgTun) -or ($_.Name -match $YgTun)) }) }
function Reach($target, $port) {
    $client = New-Object Net.Sockets.TcpClient
    try { return $client.ConnectAsync($target, $port).Wait(5000) -and $client.Connected } catch { return $false } finally { $client.Dispose() }
}
function Online { (Reach 'www.msftconnecttest.com' 80) -or (Reach '1.1.1.1' 443) }
function ProxyPorts {
    $ports = @(10808, 10809, 7890, 7897, 2080, 1080)
    $strict = YgRead $P.strict
    if ($strict -and $strict.upstream) { $ports = @([int]$strict.upstream) + $ports }
    $listening = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -in '127.0.0.1', '0.0.0.0', '::', '::1' } | ForEach-Object { $_.LocalPort })
    @($ports | Select-Object -Unique | Where-Object { $listening -contains $_ -and $_ -ne 10850 })
}
function ThroughProxy($port) {
    try {
        $r = Invoke-WebRequest -Uri 'http://www.msftconnecttest.com/connecttest.txt' -Proxy "http://127.0.0.1:$port" -TimeoutSec 8 -UseBasicParsing
        return $r.StatusCode -eq 200
    } catch { return $false }
}
function Ours { (@(Get-NetFirewallRule -Group $P.kgroup -ErrorAction SilentlyContinue).Count -gt 0) -or (Test-Path -LiteralPath $P.previous) }
function TunLeft { (@(Get-NetFirewallRule -Group $P.tungroup -ErrorAction SilentlyContinue).Count -gt 0) -or (Test-Path -LiteralPath $P.tunfile) }
function PerApp { @(Get-NetFirewallRule -Group $P.group -ErrorAction SilentlyContinue).Count }

function ShowStatus {
    Say ''
    Say 'Яйцегейт — восстановление сети'
    Say '------------------------------'
    $blocked = YgBlocked
    if ($blocked -and (TunLeft)) { Say 'Интернет закрыт: осталась временная блокировка от прерванного включения TUN.' }
    elseif ($blocked -and (Ours)) { Say 'Интернет закрыт для всех программ, кроме VPN: это блокировка Яйцегейта.' }
    elseif ($blocked) { Say 'Исходящие соединения закрыты, но не Яйцегейтом (администратор, политика или другая программа).' }
    else { Say 'Общей блокировки нет.' }
    $vpn = VpnProcesses
    if ($vpn.Count) { Say ('VPN запущен: ' + (($vpn | ForEach-Object { $_.ProcessName } | Select-Object -Unique) -join ', ') + '.') }
    else { Say 'VPN не запущен.' }
    $tun = TunUp
    if ($tun.Count) { Say ('VPN-адаптер работает: ' + (($tun | ForEach-Object { $_.Name }) -join ', ') + '.') }
    $count = PerApp
    if ($count) { Say "Программ с правилом «только через VPN»: $count." }
    if ($blocked) {
        $conflicts = @(YgConflicts @($P.group, $P.kgroup, $P.tungroup))
        if ($conflicts.Count) { Say ('ВНИМАНИЕ: правило другой программы разрешает выход всем: ' + ($conflicts -join ', ') + '. Блокировка из-за него не действует.') }
    }
    Say ''
}

function WriteIntent($killOn) {
    # the user's choice goes into Yaytsegate's own files, so nothing puts the block back by itself
    $k = YgRead $P.kill
    if ($k) { $k | Add-Member -NotePropertyName on -NotePropertyValue $killOn -Force }
    else { $k = [pscustomobject]@{on = $killOn; allow = @(); lan = $true} }
    WriteJson $k $P.kill
    if (-not $killOn) {
        $s = YgRead $P.strict
        if ($s) {
            $s | Add-Member -NotePropertyName kill_firewall -NotePropertyValue $false -Force
            WriteJson $s $P.strict
        } elseif (Test-Path -LiteralPath $P.strict) {
            Say 'Файл настроек Яйцегейта повреждён: блокировку снимаю всё равно. Открыв Яйцегейт, проверьте «Защиту».'
        }
    }
}

function Protected {
    $vpn = VpnProcesses
    $s = YgRead $P.strict
    # its own switch since 1.19; settings saved before that needed three of them
    $wantKill = [bool]($s -and $s.kill_firewall -eq $true -and (($s.kill_mode -eq 'all') -or ((-not $s.kill_mode) -and $s.enabled -eq $true -and $s.kill_all -eq $true)))
    if ($vpn.Count) {
        # let the VPN that runs now out (its path may have changed since the block was set)
        $paths = @($vpn | ForEach-Object { $_.Path } | Where-Object { $_ })
        $more = @(); foreach ($path in $paths) {
            $more += @(Get-ChildItem -LiteralPath (Split-Path $path) -Recurse -Depth 3 -Filter *.exe -ErrorAction SilentlyContinue | Select-Object -First 400 | ForEach-Object { $_.FullName })
        }
        $k = YgRead $P.kill
        $allow = @(); if ($k -and $k.allow) { $allow = @($k.allow | Where-Object { $_ -is [string] }) }
        $allow = @($allow + $paths + $more | Where-Object { $_ -match $YgExe } | Sort-Object -Unique)
        $on = if ($k) { [bool]($k.on -eq $true) } else { $wantKill }
        WriteJson ([pscustomobject]@{on = $on; allow = $allow; lan = $true}) $P.kill
    }
    $r = YgApply $P 45
    if (-not $r.ok) { Say ('Не удалось применить правила: ' + $r.error); return 6 }
    if ($r.damaged.Count) { Say ('Повреждённые файлы Яйцегейта пропущены: ' + ($r.damaged -join ', ') + '.') }
    if ($r.vpn -and $r.vpn -ne 'none' -and $r.vpn -notlike 'restored:*') {
        Say 'Восстановление v2rayN не завершено. Повторите попытку после завершения настройки.'
        return 6
    }
    if ([string]$r.vpn -like 'restored*') {
        Say 'Прерванная настройка v2rayN отменена: возвращены прежние настройки v2rayN и его автозапуск.'
        # v2rayN was started again by the way back: its proxy opens a few seconds later
        $until = (Get-Date).AddSeconds(25)
        do { Start-Sleep -Seconds 1; $vpn = VpnProcesses
             $open = @(ProxyPorts | Where-Object { Get-NetTCPConnection -State Listen -LocalPort $_ -ErrorAction SilentlyContinue }).Count
        } until (($vpn.Count -and $open) -or (Get-Date) -gt $until)
    }
    if ($r.kill -eq 'on') { Say "Прямой выход закрыт, VPN разрешено программ: $($r.allowed), VPN-адаптеров: $($r.adapters)." }
    elseif ($wantKill) { Say 'Общая блокировка не включена: не найдено ни одной программы VPN.' }
    if ($r.conflicts.Count) { Say ('ВНИМАНИЕ: правило другой программы разрешает выход всем: ' + ($r.conflicts -join ', ') + '. Его Яйцегейт не трогает; отключить его может администратор в «Брандмауэре Windows → Дополнительные параметры».') }
    if (-not $vpn.Count) {
        Say 'VPN не запущен. Запустите свою программу VPN (например, v2rayN) и выберите это действие снова.'
        if ($r.kill -eq 'on') { Say 'До этого прямого выхода в интернет нет — так и задумано.' }
        return 3
    }
    $route = ''
    $tun = TunUp
    if ($tun.Count) {
        $via = (Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction SilentlyContinue | Select-Object -First 1).InterfaceAlias
        if ($via -and ($tun.Name -contains $via) -and (Reach '1.1.1.1' 443)) { $route = "через VPN-адаптер $via" }
    }
    if (-not $route) { foreach ($port in ProxyPorts) { if (ThroughProxy $port) { $route = "через прокси VPN-программы (порт $port)"; break } } }
    if ($route) { Say "Защищённый маршрут работает: $route."; return 0 }
    Say 'VPN запущен, но защищённый маршрут не подтвердился: ни VPN-адаптер, ни прокси VPN-программы не пропустили контрольный запрос. Проверьте сервер в VPN-программе.'
    return 4
}

function Normal {
    WriteIntent $false
    $r = YgApply $P 45
    if (-not $r.ok) { Say ('Не удалось применить правила: ' + $r.error); return 6 }
    if ($r.vpn -and $r.vpn -ne 'none' -and $r.vpn -notlike 'restored:*') {
        Say 'Восстановление v2rayN не завершено. Повторите попытку после завершения настройки.'
        return 6
    }
    if ([string]$r.vpn -like 'restored*') { Say 'Прерванная настройка v2rayN отменена: возвращены прежние настройки v2rayN и его автозапуск.' }
    if (YgBlocked) {
        $ownTrace = (Ours) -or (TunLeft)
        if (-not $ownTrace) {
            Say 'Исходящие соединения закрывает не Яйцегейт (администратор, политика или другая программа). Эту настройку я не меняю.'
            return 3
        }
        Say 'Не нашёл достоверную исходную настройку брандмауэра (старая версия Яйцегейта, прерванное включение TUN или повреждённый файл).'
        Say 'В Windows по умолчанию исходящие соединения разрешены (значение «не задано»).'
        if (-not (Ask 'Поставить значение Windows по умолчанию там, где сейчас стоит блокировка?')) {
            Say 'Блокировку оставил. Настройки Яйцегейта уже переключены на «без общей блокировки».'
            return 2
        }
        # (a loop variable must never be called like the paths variable: PowerShell names ignore case)
        foreach ($profileItem in @(Get-NetFirewallProfile -PolicyStore PersistentStore | Where-Object { [string]$_.DefaultOutboundAction -eq 'Block' })) {
            Set-NetFirewallProfile -Name $profileItem.Name -DefaultOutboundAction NotConfigured
        }
        Get-NetFirewallRule -Group $P.tungroup -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        foreach ($f in $P.previous, $P.tunfile) { if (Test-Path -LiteralPath $f) { Move-Item -LiteralPath $f -Destination ($f + '.damaged') -Force } }
        YgSync $P.kgroup @()
    }
    if (YgBlocked) { Say 'Windows всё ещё блокирует исходящие соединения (групповая политика?). Обратитесь к администратору.'; return 4 }
    $count = PerApp
    if ($count) { Say "У программ с правилом «только через VPN» ($count) прямого выхода по-прежнему нет: это их собственное правило." }
    if (Online) { Say 'Блокировка Яйцегейта снята. Контрольное подключение прошло: обычный интернет работает.'; return 0 }
    Say 'Блокировка Яйцегейта снята, но контрольное подключение не прошло: похоже, нет сети. Проверьте Wi-Fi или кабель.'
    return 4
}

# ------------------------------------------------------------------ main
if (-not $Action) {
    ShowStatus
    Say '1 — Восстановить защищённый доступ: проверить VPN и вернуть защищённый маршрут, прямой выход останется закрытым.'
    Say '2 — Вернуть обычный интернет: снять блокировку Яйцегейта.'
    Say '0 — Выход'
    $choice = if ($Answer -match '^[012]$') { $Answer } else { Read-Host 'Выберите 1, 2 или 0' }
    switch ($choice.Trim()) { '1' { $Action = 'protected' } '2' { $Action = 'normal' } default { Finish 0 } }
}
if ($Action -eq 'status') { ShowStatus; Finish 0 }
if ($Action -eq 'normal' -and -not $Confirmed) {
    Say ''
    Say 'Если вернуть обычный интернет, программы смогут выходить в интернет напрямую, мимо VPN: сайты и сервисы увидят ваш настоящий адрес, а провайдер — куда вы ходите.'
    if (-not (Ask 'Вернуть обычный интернет?')) { Say 'Ничего не изменено.'; Finish 2 }
    $Confirmed = $true
}
if (-not (IsAdmin)) {
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'), '-Data', ('"' + $Data + '"'), '-Action', $Action, '-Elevated')
    if ($Confirmed) { $arguments += '-Confirmed' }
    if ($Answer) { $arguments += @('-Answer', $Answer) }
    if ($NoPause) { $arguments += '-NoPause' }
    try {
        $child = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $arguments -Verb RunAs -Wait -PassThru -ErrorAction Stop
        exit $child.ExitCode
    } catch {
        Say 'Без разрешения администратора ничего не изменено. Запустите восстановление снова и нажмите «Да» в запросе Windows.'
        Finish 5
    }
}
try {
    $code = if ($Action -eq 'protected') { Protected } else { Normal }
} catch {
    Say ('Ошибка: ' + $_.Exception.Message)
    $code = 6
}
Finish $code
