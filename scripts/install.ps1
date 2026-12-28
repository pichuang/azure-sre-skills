<#
.SYNOPSIS
Install, upgrade, or uninstall azops on Windows without administrator rights.

.DESCRIPTION
Downloads the azops release for this CPU (win-x64 or win-arm64) from GitHub Releases, checks its SHA256,
and installs it in %LOCALAPPDATA%\Programs\azops. Run it again to upgrade. It writes only to the install
folder and never changes PATH. scripts/install.sh does the same on macOS and Linux with the same options,
messages, and exit codes: 1 failed, 2 invalid option, 3 unsupported platform, 4 release asset missing,
5 checksum. Works in Windows PowerShell 5.1 and PowerShell 7.

Run as a file, a failure ends the process with that exit code. Run through "irm | iex" or a script block,
a failure is thrown so that the caller's shell stays open, and $LASTEXITCODE holds the code.

.EXAMPLE
irm https://raw.githubusercontent.com/pichuang/azure-sre-skills/main/scripts/install.ps1 | iex

.EXAMPLE
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/pichuang/azure-sre-skills/main/scripts/install.ps1))) -Version 0.4.0

.EXAMPLE
powershell -ExecutionPolicy Bypass -File install.ps1 -Uninstall
#>
# No param block: the options are read from $args, so a missing value or an unknown option gets the
# same message and exit code as install.sh.

$script:AzOpsInstallUsage = @'
Usage: install.ps1 [options]

Installs the azops release for this OS and CPU, or upgrades it if it's already installed.

Options:
  -Version <x.y.z|latest>  Release to install. Default: latest.
  -InstallDir <dir>        Where to put azops. Default: %LOCALAPPDATA%\Programs\azops.
  -WithPlugin              Also install or update the azure-sre plugin with GitHub Copilot CLI.
  -Uninstall               Remove azops.
  -Help                    Show this help.

Environment: AZOPS_VERSION, AZOPS_INSTALL_DIR, AZOPS_REPO, AZOPS_RELEASE_BASE_URL,
AZOPS_DOWNLOAD_TIMEOUT (seconds for each download, default 600).
'@

function Install-AzOps {
    param([object[]]$Arguments)

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $marker = '.azops-install'

    function Fail([int]$Code, [string]$Message) {
        $script:AzOpsInstallExitCode = $Code
        throw (New-Object System.Exception "azops-install: error: $Message")
    }
    function Say([string]$Text) { Write-Host $Text }
    function Warn([string]$Text) { [Console]::Error.WriteLine("azops-install: warning: $Text") }

    $Version = ''
    $InstallDir = ''
    $WithPlugin = $false
    $Uninstall = $false
    $list = @()
    if ($null -ne $Arguments) { $list = @($Arguments) }
    for ($n = 0; $n -lt $list.Count; $n++) {
        $name = [string]$list[$n]
        switch ($name) {
            '-Version' { if ($n + 1 -ge $list.Count) { Fail 2 '-Version needs a value' }; $n++; $Version = [string]$list[$n] }
            '-InstallDir' { if ($n + 1 -ge $list.Count) { Fail 2 '-InstallDir needs a value' }; $n++; $InstallDir = [string]$list[$n] }
            '-WithPlugin' { $WithPlugin = $true }
            '-Uninstall' { $Uninstall = $true }
            '-Help' { Say $script:AzOpsInstallUsage; return }
            default { Fail 2 "unknown option: $name. Run with -Help to list the options." }
        }
    }

    function Get-Setting([string]$Value, [string]$Name, [string]$Default) {
        if ($Value) { return $Value }
        $fromEnv = [Environment]::GetEnvironmentVariable($Name)
        if ($fromEnv) { return $fromEnv }
        return $Default
    }
    function Test-PathEntry([string]$PathValue, [string]$Dir) {
        foreach ($entry in ($PathValue -split ';')) {
            if ($entry -and ([Environment]::ExpandEnvironmentVariables($entry).TrimEnd('\', '/') -ieq $Dir.TrimEnd('\', '/'))) { return $true }
        }
        return $false
    }

    $repo = Get-Setting '' 'AZOPS_REPO' 'pichuang/azure-sre-skills'
    $Version = Get-Setting $Version 'AZOPS_VERSION' 'latest'
    $defaultDir = ''
    if ($env:LOCALAPPDATA) { $defaultDir = Join-Path $env:LOCALAPPDATA 'Programs\azops' }
    $InstallDir = Get-Setting $InstallDir 'AZOPS_INSTALL_DIR' $defaultDir
    if (-not $InstallDir) { Fail 2 'LOCALAPPDATA is not set; pass -InstallDir' }
    # Resolve a relative folder against PowerShell's location, which can differ from the process directory.
    if (-not [System.IO.Path]::IsPathRooted($InstallDir)) { $InstallDir = Join-Path (Get-Location).Path $InstallDir }
    $InstallDir = [System.IO.Path]::GetFullPath($InstallDir).TrimEnd('\', '/')
    $baseUrl = (Get-Setting '' 'AZOPS_RELEASE_BASE_URL' "https://github.com/$repo/releases").TrimEnd('/')

    # A version, in the marker or in an archive's VERSION file: letters, digits, dots, plus signs, and
    # hyphens, starting with a letter or a digit.
    $versionRule = '[0-9A-Za-z][0-9A-Za-z.+-]*'

    # This installer created the folder only if the marker in it is a regular file, not a link or a folder,
    # with the three lines the installer writes. If that can't be confirmed, the folder isn't touched.
    $owned = $false
    try {
        $markerItem = Get-Item -LiteralPath (Join-Path $InstallDir $marker) -Force -ErrorAction Stop
        if (-not $markerItem.PSIsContainer -and -not ($markerItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            $markerLines = @(Get-Content -LiteralPath $markerItem.FullName -ErrorAction Stop)
            $owned = $markerLines.Count -eq 3 -and $markerLines[0] -cmatch "\Aversion=$versionRule\z" -and
                $markerLines[1] -cmatch '^rid=.' -and $markerLines[2] -cmatch '^source=.'
        }
    } catch { $owned = $false }

    # Refuse to replace or delete a directory that this script didn't create.
    function Assert-Owned {
        if ($owned -or -not (Test-Path -LiteralPath $InstallDir)) { return }
        $empty = $false
        try {
            $folder = Get-Item -LiteralPath $InstallDir -Force -ErrorAction Stop
            $empty = $folder.PSIsContainer -and -not ($folder.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -and
                @(Get-ChildItem -LiteralPath $InstallDir -Force -ErrorAction Stop).Count -eq 0
        } catch { $empty = $false }
        if (-not $empty) {
            Fail 1 "$InstallDir exists but wasn't created by this installer. Choose another -InstallDir or remove it yourself."
        }
    }

    if ($Uninstall) {
        Assert-Owned
        if ($owned) {
            Remove-Item -LiteralPath $InstallDir -Recurse -Force
            Say "Removed $InstallDir"
        } else {
            Say "azops isn't installed in $InstallDir"
        }
        Say 'The installer never changes PATH. If you added azops to PATH, remove that entry yourself.'
        Say 'To remove the plugin too, run: copilot plugin uninstall azure-sre@pichuang'
        return
    }

    # A release to install: x.y.z, then a prerelease part, then build metadata. The whole value is checked, with
    # upper and lower case told apart: \z, unlike $, doesn't match before a line break at the end.
    if ($Version -ceq 'latest') {
        $tag = 'latest'
    } else {
        $plain = $Version -creplace '\Av', ''
        if ($plain -cnotmatch '\A[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?\z') { Fail 2 "invalid -Version $Version; use x.y.z or latest" }
        $tag = "v$plain"
    }

    # Seconds allowed for each download, redirects included.
    $timeoutText = Get-Setting '' 'AZOPS_DOWNLOAD_TIMEOUT' '600'
    $timeout = 0
    if ($timeoutText -cnotmatch '\A[1-9][0-9]{0,5}\z' -or -not [int]::TryParse($timeoutText, [ref]$timeout)) {
        Fail 2 'AZOPS_DOWNLOAD_TIMEOUT must be a whole number of seconds, 1 or more'
    }

    # Downloads and their redirects use HTTPS. Plain HTTP is accepted only from this machine, for tests, and
    # then without redirects: the host is exactly 127.0.0.1 or localhost, with an optional numeric port.
    $https = $baseUrl -cmatch '^https://'
    if (-not $https) {
        $local = $null
        $isLocal = $baseUrl -cmatch '\Ahttp://(127\.0\.0\.1|localhost)(:[0-9]+)?(/[A-Za-z0-9._~/:-]*)?\z' -and
            [Uri]::TryCreate($baseUrl, [UriKind]::Absolute, [ref]$local) -and $local.Scheme -eq 'http' -and
            ($local.Host -eq '127.0.0.1' -or $local.Host -eq 'localhost') -and -not $local.UserInfo
        if (-not $isLocal) { Fail 2 'AZOPS_RELEASE_BASE_URL must start with https://' }
    }

    $os = $env:AZOPS_INSTALL_OS
    if (-not $os) {
        if ($PSVersionTable.PSVersion.Major -lt 6 -or $IsWindows) { $os = 'Windows' }
        elseif ($IsMacOS) { $os = 'Darwin' }
        else { $os = 'Linux' }
    }
    if ($os -eq 'Darwin' -or $os -eq 'Linux') {
        Fail 3 "on macOS and Linux, use install.sh: see https://github.com/$repo#quick-start"
    }
    if ($os -ne 'Windows') { Fail 3 "unsupported OS: $os. azops releases support macOS, Linux, and Windows." }
    $archName = $env:AZOPS_INSTALL_ARCH
    if (-not $archName) {
        # The machine-wide value names the native CPU even when PowerShell runs under x64 emulation on Arm.
        try {
            $archName = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name PROCESSOR_ARCHITECTURE -ErrorAction Stop).PROCESSOR_ARCHITECTURE
        } catch { $archName = $null }
        if (-not $archName) { $archName = $env:PROCESSOR_ARCHITEW6432 }
        if (-not $archName) { $archName = $env:PROCESSOR_ARCHITECTURE }
        if (-not $archName) { $archName = 'unknown' }
    }
    switch -regex ($archName) {
        '^(amd64|x86_64|x64)$' { $arch = 'x64'; break }
        '^(arm64|aarch64)$' { $arch = 'arm64'; break }
        default { Fail 3 "unsupported CPU architecture: $archName. azops releases support x64 and arm64." }
    }
    $rid = "win-$arch"
    $asset = "azops-$rid.zip"
    if ($tag -eq 'latest') { $url = "$baseUrl/latest/download/$asset" } else { $url = "$baseUrl/download/$tag/$asset" }

    # Download one file. A redirect is followed only from HTTPS to HTTPS, one step at a time and at most
    # 10 times. Invoke-WebRequest isn't used, because Windows PowerShell lets it follow a redirect to HTTP.
    # The whole download, redirects and content together, must finish within the time limit.
    function Get-Download([string]$Url, [string]$OutFile, [string]$Name) {
        $status = 0
        $current = [Uri]$Url
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            for ($hop = 0; $hop -le 10 -and $status -ne 200; $hop++) {
                $request = [System.Net.WebRequest]::Create($current)
                $request.AllowAutoRedirect = $false
                $request.UserAgent = 'azops-install'
                $request.Timeout = [Math]::Max(1, $timeout * 1000 - $clock.ElapsedMilliseconds)
                $response = $request.GetResponse()
                try {
                    $status = [int]$response.StatusCode
                    $location = [string]$response.Headers['Location']
                    if ($status -eq 200) {
                        $file = [System.IO.File]::Create($OutFile)
                        try {
                            $stream = $response.GetResponseStream()
                            $buffer = New-Object byte[] 81920
                            while ($true) {
                                # A read that doesn't return in the time left ends the download.
                                $read = $stream.ReadAsync($buffer, 0, $buffer.Length)
                                if (-not $read.Wait([int][Math]::Max(1, $timeout * 1000 - $clock.ElapsedMilliseconds))) {
                                    $request.Abort()
                                    throw 'the download timed out'
                                }
                                if ($read.Result -le 0) { break }
                                $file.Write($buffer, 0, $read.Result)
                            }
                        } finally { $file.Dispose() }
                    } elseif ($https -and $status -ge 300 -and $status -lt 400 -and $location) {
                        $next = New-Object System.Uri($current, $location)
                        if ($next.Scheme -ne 'https') { break }
                        $current = $next
                    } else { break }
                } finally { $response.Close() }
            }
        } catch {
            $status = 0
            $web = $_.Exception
            while ($web -and $web -isnot [System.Net.WebException]) { $web = $web.InnerException }
            if ($web -and $web.Response) { $status = [int]$web.Response.StatusCode }
        }
        if ($status -eq 200) { return }
        Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
        if ($status -eq 404) {
            if ($tag -eq 'latest') {
                Fail 4 "the latest release has no $Name ($Url). azops binaries may not be published yet. Check https://github.com/$repo/releases, pass -Version for a release that has them, or build from source."
            }
            Fail 4 "release $tag has no $Name ($Url). Check that the version exists at https://github.com/$repo/releases and that it includes azops binaries."
        }
        if ($status -gt 0) { Fail 1 "downloading $Url returned HTTP $status" }
        Fail 1 "couldn't download $Url. Check the network, proxy, and AZOPS_RELEASE_BASE_URL."
    }

    # The CRC-32 and the length of a stream. gzip ends with both, and .NET has no public CRC-32 in Windows
    # PowerShell, so compress the stream and read the last eight bytes.
    function Get-Crc32([System.IO.Stream]$Content) {
        $packed = New-Object System.IO.MemoryStream
        try {
            $gzip = New-Object System.IO.Compression.GZipStream($packed, [System.IO.Compression.CompressionLevel]::Fastest, $true)
            try { $Content.CopyTo($gzip) } finally { $gzip.Dispose() }
            # Windows PowerShell writes nothing at all for an empty stream.
            if ($packed.Length -lt 8) { [uint32]0; [uint32]0; return }
            $packed.Position = $packed.Length - 8
            $reader = New-Object System.IO.BinaryReader($packed)
            $reader.ReadUInt32()
            $reader.ReadUInt32()
        } finally { $packed.Dispose() }
    }
    # The CRC-32 and the length that a ZIP file's directory records for each entry, in the order of the entries.
    # .NET shows the recorded CRC-32 only in PowerShell 7, so read the directory at the end of the file.
    function Get-ZipRecords([string]$Path) {
        $file = [System.IO.File]::OpenRead($Path)
        try {
            $reader = New-Object System.IO.BinaryReader($file)
            # The directory's end record is the last thing in the file, before a comment of at most 65535 bytes.
            $end = -1
            for ($at = $file.Length - 22; $at -ge 0 -and $at -ge $file.Length - 65557 -and $end -lt 0; $at--) {
                $file.Position = $at
                if ($reader.ReadUInt32() -eq 0x06054b50) { $end = $at }
            }
            if ($end -lt 0) { throw 'not a ZIP file' }
            $file.Position = $end + 10
            $count = $reader.ReadUInt16()
            $file.Position = $end + 16
            $start = $reader.ReadUInt32()
            # These values mean a ZIP64 archive, which a release asset never is.
            if ($count -eq [uint16]::MaxValue -or $start -eq [uint32]::MaxValue) { throw 'a ZIP64 archive' }
            $file.Position = $start
            for ($n = 0; $n -lt $count; $n++) {
                if ($reader.ReadUInt32() -ne 0x02014b50) { throw 'not a ZIP directory entry' }
                $file.Position += 12
                $reader.ReadUInt32()
                $file.Position += 4
                $reader.ReadUInt32()
                # The lengths of the name, the extra field, and the comment, which follow 12 more bytes.
                $rest = [int]$reader.ReadUInt16() + [int]$reader.ReadUInt16() + [int]$reader.ReadUInt16()
                $file.Position += 12 + $rest
            }
        } finally { $file.Dispose() }
    }

    if ($PSVersionTable.PSVersion.Major -lt 6) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Add-Type -AssemblyName System.IO.Compression.FileSystem
    }

    Assert-Owned
    $parent = Split-Path -Parent $InstallDir
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('azops-install-' + [guid]::NewGuid().ToString('N'))
    $stage = Join-Path $parent ('.azops-stage-' + [guid]::NewGuid().ToString('N'))
    $backup = ''
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
        Say "Downloading $asset ($tag)"
        $zip = Join-Path $tmp $asset
        Get-Download $url $zip $asset
        Get-Download "$url.sha256" "$zip.sha256" "$asset.sha256"
        $expected = ''
        $line = @(Get-Content -LiteralPath "$zip.sha256" -TotalCount 1)
        if ($line.Count -gt 0) { $expected = ([string]$line[0]).Trim().Split(' ')[0].ToLowerInvariant() }
        if ($expected -notmatch '^[0-9a-f]{64}$') { Fail 5 "$asset.sha256 doesn't contain a SHA256 hash; not installing" }
        # .NET computes the hash and extracts the archive. Get-FileHash and Expand-Archive are loaded from modules,
        # and Windows PowerShell can't load them when it inherits PSModulePath from PowerShell 7.
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        try {
            $content = [System.IO.File]::OpenRead($zip)
            try { $actual = ([System.BitConverter]::ToString($sha256.ComputeHash($content)) -replace '-', '').ToLowerInvariant() }
            finally { $content.Dispose() }
        } finally { $sha256.Dispose() }
        if ($expected -ne $actual) { Fail 5 "SHA256 mismatch for ${asset}: expected $expected, got $actual. Not installing." }
        Say "Verified SHA256 $actual"

        # The archive may hold only files and folders inside the install folder. An entry that climbs out
        # of it, or a marker of its own, could make the installer write somewhere else.
        # Every entry is also read to its end first: .NET extracts an entry without comparing it with the CRC-32
        # and the length the archive records, so a damaged archive would install.
        $names = @()
        try {
            $recorded = @(Get-ZipRecords $zip)
            $archive = [System.IO.Compression.ZipFile]::OpenRead($zip)
            try {
                $entries = @($archive.Entries)
                if ($entries.Count * 2 -ne $recorded.Count) { throw 'the archive lists a different number of entries' }
                for ($n = 0; $n -lt $entries.Count; $n++) {
                    $content = $entries[$n].Open()
                    try { $read = @(Get-Crc32 $content) } finally { $content.Dispose() }
                    if ($read[0] -ne $recorded[2 * $n] -or $read[1] -ne $recorded[2 * $n + 1]) { throw "$($entries[$n].FullName) is damaged" }
                    $names += $entries[$n].FullName
                }
            } finally { $archive.Dispose() }
        } catch { Fail 1 "couldn't extract $asset" }
        foreach ($entry in $names) {
            if ($entry -match '(^|[\\/])\.\.([\\/]|$)' -or $entry -match '^[\\/]' -or $entry -match ':') {
                Fail 1 "$asset has an entry that isn't a regular file or folder; not installing"
            }
            if ($entry -eq $marker) { Fail 1 "$asset has an unexpected entry: $marker; not installing" }
        }
        try { [System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $stage) }
        catch { Fail 1 "couldn't extract $asset" }
        if (@(Get-ChildItem -LiteralPath $stage -Recurse -Force | Where-Object { $_.Attributes -band [System.IO.FileAttributes]::ReparsePoint }).Count -gt 0) {
            Fail 1 "$asset has an entry that isn't a regular file or folder; not installing"
        }
        if (-not (Test-Path -LiteralPath (Join-Path $stage 'azops.exe') -PathType Leaf)) { Fail 1 "$asset doesn't contain azops.exe" }
        # The version comes from the archive's VERSION file, or from the tag when that file is missing or
        # its first line is blank. It goes into the marker, so it must be a version the marker check accepts.
        $newVersion = ''
        $versionFile = Join-Path $stage 'VERSION'
        if (Test-Path -LiteralPath $versionFile -PathType Leaf) { $newVersion = "$(Get-Content -LiteralPath $versionFile -TotalCount 1)".Trim() }
        if (-not $newVersion) { $newVersion = $tag }
        if ($newVersion -cnotmatch "\A$versionRule\z") { Fail 1 "$asset has a VERSION file that isn't a version; not installing" }
        Set-Content -LiteralPath (Join-Path $stage $marker) -Value @("version=$newVersion", "rid=$rid", "source=$url")
        if ($env:OS -eq 'Windows_NT') { Get-ChildItem -LiteralPath $stage -Recurse -File | Unblock-File }

        $oldVersion = ''
        if ($owned) {
            $info = Get-Content -LiteralPath (Join-Path $InstallDir $marker) | Where-Object { $_ -like 'version=*' } | Select-Object -First 1
            if ($info) { $oldVersion = $info.Substring(8) }
        }
        if (Test-Path -LiteralPath $InstallDir) {
            # Keep the previous version in a new folder of its own until the new one is in place.
            $backup = Join-Path $parent ('.azops-old-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $backup | Out-Null
            try { Move-Item -LiteralPath $InstallDir -Destination (Join-Path $backup 'azops') }
            catch { Fail 1 "couldn't replace $InstallDir. Close any running azops and try again." }
            try { Move-Item -LiteralPath $stage -Destination $InstallDir }
            catch { Fail 1 "couldn't replace $InstallDir. Close any running azops and try again." }
        } else {
            Move-Item -LiteralPath $stage -Destination $InstallDir
        }
    } finally {
        # Put the previous version back if the new one isn't in place, then remove the work folders.
        if ($backup) {
            $kept = Join-Path $backup 'azops'
            if ((Test-Path -LiteralPath $kept) -and -not (Test-Path -LiteralPath $InstallDir)) {
                try { Move-Item -LiteralPath $kept -Destination $InstallDir }
                catch { Warn "the previous version is in $kept; move it back to $InstallDir" }
            }
            if (Test-Path -LiteralPath $InstallDir) { Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction SilentlyContinue }
        }
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
    }

    if ($oldVersion) { Say "Upgraded azops $oldVersion -> $newVersion ($rid) in $InstallDir" }
    else { Say "Installed azops $newVersion ($rid) in $InstallDir" }

    if (Test-PathEntry $env:Path $InstallDir) {
        $found = Get-Command azops -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found -and ($found.Source -ine (Join-Path $InstallDir 'azops.exe'))) { Warn "another azops comes first on PATH: $($found.Source)" }
    } elseif ($InstallDir.Contains(';')) {
        # Windows splits PATH at every semicolon, so this folder can't be one entry.
        Say "$InstallDir contains a semicolon, so it can't be added to PATH. Run $(Join-Path $InstallDir 'azops.exe') directly, or install into another folder with -InstallDir."
    } else {
        # PATH belongs to the user, so print the command instead of changing it. PowerShell reads curly
        # quotes as quotes too, so let it escape the folder name.
        $quoted = "'" + [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($InstallDir) + "'"
        Say "$InstallDir isn't on PATH. To use azops in new terminals, run this command:"
        Say "  [Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ';' + $quoted, 'User')"
        Say 'Then open a new terminal.'
    }

    $pluginOk = $false
    if ($WithPlugin) {
        if (Get-Command copilot -ErrorAction SilentlyContinue) {
            # Windows PowerShell 5.1 turns redirected native stderr into errors, which Stop would make fatal.
            $ErrorActionPreference = 'Continue'
            if ((& copilot plugin list 2>$null | Out-String) -match 'azure-sre@pichuang') {
                & copilot plugin update azure-sre@pichuang
                $pluginOk = ($LASTEXITCODE -eq 0)
            } else {
                if ((& copilot plugin marketplace list 2>$null | Out-String) -notmatch 'pichuang/azure-sre-skills') {
                    & copilot plugin marketplace add pichuang/azure-sre-skills
                    if ($LASTEXITCODE -ne 0) { Warn "couldn't add the plugin marketplace" }
                }
                & copilot plugin install azure-sre@pichuang
                $pluginOk = ($LASTEXITCODE -eq 0)
            }
            $ErrorActionPreference = 'Stop'
            if (-not $pluginOk) { Warn 'the plugin step failed; run the plugin commands below yourself' }
        } else {
            Warn "GitHub Copilot CLI (copilot) isn't on PATH, so the plugin wasn't installed"
        }
    }

    Say ''
    Say 'Next steps:'
    Say "  az login --tenant '<tenant-id>'"
    Say "  azops whoami --subscription '<subscription-id>'"
    if (-not $pluginOk) {
        Say 'Install the skills for GitHub Copilot CLI:'
        Say '  copilot plugin marketplace add pichuang/azure-sre-skills'
        Say '  copilot plugin install azure-sre@pichuang'
    }
}

$script:AzOpsInstallExitCode = 0
try {
    Install-AzOps -Arguments $args
    $global:LASTEXITCODE = 0
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    if (-not $script:AzOpsInstallExitCode) { $script:AzOpsInstallExitCode = 1 }
    # Run as a file, end the process with the code. Under "irm | iex" or a script block there's no
    # script to exit from, and exit would close the caller's shell, so throw instead.
    if ($PSCommandPath) { exit $script:AzOpsInstallExitCode }
    $global:LASTEXITCODE = $script:AzOpsInstallExitCode
    throw "azops-install failed with exit code $($script:AzOpsInstallExitCode)"
}
