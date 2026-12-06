$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'
$targetHost = '__TARGET__'
$targetPort = __PORT__
$proxyIp = '__PROXY_IP__'
$proxyPort = __PROXY_PORT__
$scheme = '__SCHEME__'

function Clip([string]$text, [int]$max) {
    $text = ($text -replace '[^/\s;=]+@', '[redacted]@' -replace '\?[^ \r\n;]*', '?[redacted]').Trim()
    if ($text.Length -gt $max) { return $text.Substring(0, $max) + ' [clipped]' }
    return $text
}
function RegistryProxy([string]$path) {
    try {
        if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { return @{ state = 'not-configured' } }
        $r = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
        return @{ state = 'read'; enabled = [string]$r.ProxyEnable; server = (Clip $r.ProxyServer 180);
            pac = (Clip $r.AutoConfigURL 180); bypass = (Clip $r.ProxyOverride 180) }
    } catch { return @{ state = 'error'; error = (Clip $_.Exception.Message 180) } }
}
function WinHttp([string]$exe) {
    try {
        $result = (& $exe winhttp show proxy | Out-String)
        return @{ text = (Clip $result 280); exit = $LASTEXITCODE }
    } catch { return @{ error = (Clip $_.Exception.Message 180) } }
}
function CurlProbe([bool]$useProxy) {
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = "$env:SystemRoot\System32\curl.exe"
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.CreateNoWindow = $true
    $info.Arguments = '-q -sS -v --head --output NUL --max-time 15 --write-out "%{http_code}|%{http_connect}|%{ssl_verify_result}|%{remote_ip}|%{local_ip}|%{time_appconnect}|%{time_connect}" '
    if ($useProxy) {
        $address = if ($proxyIp.Contains(':')) { "[$proxyIp]" } else { $proxyIp }
        $info.Arguments += "--noproxy `"`" --proxy http://${address}:$proxyPort "
    } else { $info.Arguments += '--noproxy "*" ' }
    $info.Arguments += "${scheme}://${targetHost}:$targetPort/"
    try {
        $proc = [Diagnostics.Process]::Start($info)
        try {
            $out = $proc.StandardOutput.ReadToEndAsync()
            $err = $proc.StandardError.ReadToEndAsync()
            $proc.WaitForExit()
            $fields = $out.GetAwaiter().GetResult().Split('|')
            if ($fields.Count -ne 7) { return @{ error = 'curl write-out fields missing'; exit = $proc.ExitCode } }
            $trace = @($err.GetAwaiter().GetResult() -split '\r?\n' |
                Where-Object { $_ -match '^(curl:|\* (schannel:|SSL connection using|CONNECT tunnel failed|Recv failure))' } |
                Select-Object -Last 3)
            return @{ exit = $proc.ExitCode; http = $fields[0]; connect = $fields[1]; verify = $fields[2];
                remote = $fields[3]; local = $fields[4]; tlsTime = $fields[5]; connectTime = $fields[6];
                trace = (Clip ($trace -join ' / ') 380) }
        } finally { $proc.Dispose() }
    } catch { return @{ error = (Clip $_.Exception.Message 200) } }
}

$started = [DateTimeOffset]::UtcNow
$result = [ordered]@{ started = $started.ToString('o'); identity = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
try {
    $resolved = @(Resolve-DnsName -Name "$targetHost." -DnsOnly -ErrorAction Stop)
    $result.dns = @{ ips = @($resolved | Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress } | Sort-Object -Unique) }
} catch { $result.dns = @{ ips = @(); error = (Clip $_.Exception.Message 200) } }
$result.winHttp = WinHttp "$env:SystemRoot\System32\netsh.exe"
$result.winHttp32 = WinHttp "$env:SystemRoot\SysWOW64\netsh.exe"
$result.machine = RegistryProxy 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$result.defaultUser = RegistryProxy 'Registry::HKEY_USERS\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
try {
    $policyPath = 'HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
    if (Test-Path -LiteralPath $policyPath -ErrorAction Stop) {
        $result.machine.perUser = [string](Get-ItemProperty -LiteralPath $policyPath -ErrorAction Stop).ProxySettingsPerUser
    }
} catch { $result.machine.policyError = (Clip $_.Exception.Message 180) }
try {
    $result.proxyTcp = @{ ok = [bool](Test-NetConnection -ComputerName $proxyIp -Port $proxyPort -InformationLevel Quiet -WarningAction SilentlyContinue) }
} catch { $result.proxyTcp = @{ error = (Clip $_.Exception.Message 200) } }
$result.direct = CurlProbe $false
$result.proxy = CurlProbe $true
$result.ended = [DateTimeOffset]::UtcNow.ToString('o')
$json = $result | ConvertTo-Json -Depth 5 -Compress
$memory = New-Object IO.MemoryStream
try {
    $gzip = New-Object IO.Compression.GZipStream($memory, [IO.Compression.CompressionMode]::Compress, $true)
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $gzip.Write($bytes, 0, $bytes.Length)
    } finally { $gzip.Dispose() }
    $packet = [Convert]::ToBase64String($memory.ToArray())
    if ($packet.Length -gt 3500) { throw 'NETPATH evidence exceeds the single-call output budget.' }
    [Console]::WriteLine("NETPATH1 $packet")
} finally { $memory.Dispose() }
exit 0
