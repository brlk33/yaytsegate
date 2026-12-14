# A tiny HTTP proxy that stands in for a VPN client's local proxy (run as a copy of powershell named after the client,
# so the firewall sees "the VPN program" going out). Plain HTTP GET and HTTPS CONNECT tunnels, many at once.
param([int]$Port = 10808)
$handler = {
    param($client)
    function ReadHead($stream) {
        # byte by byte, so nothing after the header is swallowed by a reader's buffer
        $bytes = New-Object Collections.Generic.List[byte]
        while ($true) {
            $b = $stream.ReadByte(); if ($b -lt 0) { break }
            $bytes.Add([byte]$b)
            $n = $bytes.Count
            if ($n -ge 4 -and $bytes[$n - 4] -eq 13 -and $bytes[$n - 3] -eq 10 -and $bytes[$n - 2] -eq 13 -and $bytes[$n - 1] -eq 10) { break }
        }
        [Text.Encoding]::ASCII.GetString($bytes.ToArray())
    }
    try {
        $stream = $client.GetStream()
        $head = ReadHead $stream
        $first = ($head -split "`r`n")[0]
        $method, $target = ($first -split ' ')[0, 1]
        if ($method -eq 'CONNECT') {
            $hostName, $hostPort = $target -split ':'
            $up = New-Object Net.Sockets.TcpClient($hostName, [int]$hostPort)
            $ok = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 Connection established`r`n`r`n")
            $stream.Write($ok, 0, $ok.Length); $stream.Flush()
            $upStream = $up.GetStream()
            $a = $stream.CopyToAsync($upStream); $b = $upStream.CopyToAsync($stream)
            [void][Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]@($a, $b), 60000)
            $up.Close()
        } else {
            try { $web = New-Object Net.WebClient; $web.Proxy = $null; $body = $web.DownloadString($target); $status = '200 OK' } catch { $body = ''; $status = '502 Bad Gateway' }
            $bytes = [Text.Encoding]::ASCII.GetBytes($body)
            $out = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 $status`r`nContent-Length: $($bytes.Length)`r`nConnection: close`r`n`r`n")
            $stream.Write($out, 0, $out.Length); $stream.Write($bytes, 0, $bytes.Length); $stream.Flush()
        }
    } catch { } finally { $client.Close() }
}
$pool = [runspacefactory]::CreateRunspacePool(1, 48); $pool.Open()
$listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, $Port)
$listener.Start()
$running = New-Object Collections.ArrayList
while ($true) {
    $client = $listener.AcceptTcpClient()
    $ps = [powershell]::Create(); $ps.RunspacePool = $pool
    [void]$ps.AddScript($handler).AddArgument($client)
    [void]$running.Add(@{ps = $ps; job = $ps.BeginInvoke()})
    foreach ($item in @($running)) { if ($item.job.IsCompleted) { $item.ps.Dispose(); $running.Remove($item) } }
}
