using System.Text;

namespace AzOps;

internal static class FullRunCommandScripts
{
    private const int SourceLineBytes = 2048;
    private const string WindowsRoot = @"C:\Windows\Temp\azops";
    private const string LinuxRoot = "/tmp/azops";

    public static string PacketPath(ScriptKind kind, string id) => kind == ScriptKind.PowerShell
        ? $@"{WindowsRoot}\{id}.b64" : $"{LinuxRoot}/{id}.b64";

    public static string Capture(string script, ScriptKind kind, string id)
    {
        var limit = FullRunCommand.ChunkSize;
        var begin = FullRunCommand.Begin(id);
        var end = FullRunCommand.End(id);
        var sourceLines = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            kind == ScriptKind.Shell ? script.ReplaceLineEndings("\n") : script))
            .Chunk(SourceLineBytes).Select(part => new string(part));
        var encoded = string.Join('\n', sourceLines);
        return kind == ScriptKind.PowerShell
            ? WindowsPaths(id, create: true) + $$"""
                $encoded = @'
                {{encoded}}
                '@
                $source = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encoded))
                if ($PSVersionTable.PSEdition -eq 'Desktop') {
                    $tokens = $null
                    $parseErrors = $null
                    $ast = [System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$parseErrors)
                    if ($parseErrors.Count -eq 0) {
                        # Set UTF-8 after using/param declarations while retaining direct -File exit semantics.
                        foreach ($block in @($ast.DynamicParamBlock, $ast.BeginBlock, $ast.ProcessBlock, $ast.EndBlock)) {
                            if ($null -ne $block -and $block.Statements.Count -gt 0) {
                                $source = $source.Insert($block.Statements[0].Extent.StartOffset, ('[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); $OutputEncoding = [Console]::OutputEncoding' + "`r`n"))
                                break
                            }
                        }
                    }
                }
                $utf8 = [Text.UTF8Encoding]::new($false)
                try {
                    [IO.File]::WriteAllText($userScript, $source, [Text.UTF8Encoding]::new($true))
                    $start = [Diagnostics.ProcessStartInfo]::new()
                    $start.FileName = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' } else { 'pwsh.exe' })
                    $start.Arguments = '-NoLogo -ExecutionPolicy Bypass -NoProfile -NonInteractive -File "' + $userScript + '"'
                    $start.UseShellExecute = $false
                    $start.RedirectStandardOutput = $true
                    $start.RedirectStandardError = $true
                    $start.RedirectStandardInput = $true
                    $start.StandardOutputEncoding = $utf8
                    $start.StandardErrorEncoding = $utf8
                    $process = [Diagnostics.Process]::Start($start)
                    try {
                        $process.StandardInput.Close()
                        $stdout = $process.StandardOutput.ReadToEndAsync()
                        $stderr = $process.StandardError.ReadToEndAsync()
                        $process.WaitForExit()
                        $code = $process.ExitCode
                        $outText = $stdout.GetAwaiter().GetResult()
                        $errText = $stderr.GetAwaiter().GetResult()
                    } finally {
                        $process.Dispose()
                    }
                } finally {
                    [IO.File]::Delete($userScript)
                }
                $header = [string]::Format([Globalization.CultureInfo]::InvariantCulture, "{0}`n{1}`n", $code, $utf8.GetByteCount($outText))
                $packet = $utf8.GetBytes($header + $outText + $errText)
                $sha = [Security.Cryptography.SHA256]::Create()
                try { $hash = [BitConverter]::ToString($sha.ComputeHash($packet)).Replace('-', '').ToLowerInvariant() }
                finally { $sha.Dispose() }
                $buffer = [IO.MemoryStream]::new()
                try {
                    $gzip = [IO.Compression.GZipStream]::new($buffer, [IO.Compression.CompressionMode]::Compress, $true)
                    try { $gzip.Write($packet, 0, $packet.Length) } finally { $gzip.Dispose() }
                    $payload = [Convert]::ToBase64String($buffer.ToArray())
                } finally { $buffer.Dispose() }
                $length = $payload.Length
                $chunks = [int][Math]::Ceiling($length / {{limit}})
                if ($chunks -gt 1) {
                    [IO.File]::WriteAllText($packetPath, $payload, [Text.Encoding]::ASCII)
                }
                [Console]::WriteLine('{{begin}}')
                if ($chunks -eq 1) {
                    [Console]::WriteLine("INLINE $length $chunks $hash")
                    [Console]::WriteLine($payload)
                } else {
                    [Console]::WriteLine("CHUNKS $length $chunks $hash")
                }
                [Console]::WriteLine('{{end}}')
                """
            : LinuxPaths(id, create: true) + $$"""
                mkdir -- "$work"
                trap remove_work EXIT
                base64 -d > "$work/script.sh" <<'AZOPS_SCRIPT'
                {{encoded}}
                AZOPS_SCRIPT
                code=0
                (umask "$original_umask"; exec /bin/bash "$work/script.sh") \
                    </dev/null > "$work/stdout" 2> "$work/stderr" || code=$?
                stdout_bytes=$(stat -c '%s' -- "$work/stdout")
                { printf '%s\n%s\n' "$code" "$stdout_bytes"; cat -- "$work/stdout" "$work/stderr"; } > "$work/packet"
                digest=$(sha256sum < "$work/packet")
                hash=${digest%% *}
                gzip -c -- "$work/packet" | base64 -w 0 > "$work/payload"
                length=$(stat -c '%s' -- "$work/payload")
                chunks=$(( (length + {{limit}} - 1) / {{limit}} ))
                if (( chunks > 1 )); then
                    mv -- "$work/payload" "$packet_path"
                else
                    payload=$(cat -- "$work/payload")
                fi
                remove_work
                trap - EXIT
                printf '%s\n' '{{begin}}'
                if (( chunks == 1 )); then
                    printf 'INLINE %s %s %s\n' "$length" "$chunks" "$hash"
                    printf '%s\n' "$payload"
                else
                    printf 'CHUNKS %s %s %s\n' "$length" "$chunks" "$hash"
                fi
                printf '%s\n' '{{end}}'
                """;
    }

    public static string Read(ScriptKind kind, string id, int index, int chunks, int length)
    {
        return kind == ScriptKind.PowerShell
            ? WindowsPaths(id) + $$"""
                $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($packetPath))
                try {
                {{EmitChunk(index, stderr: false)}}
                {{(index < chunks ? EmitChunk(index + 1, stderr: true) : "")}}
                } finally { $reader.Dispose() }
                """
            : LinuxPaths(id) + EmitChunk(index, stderr: false) +
                (index < chunks ? "\n" + EmitChunk(index + 1, stderr: true) : "");

        string EmitChunk(int number, bool stderr)
        {
            var begin = FullRunCommand.Begin(id);
            var end = FullRunCommand.End(id);
            var header = FullRunCommand.ChunkHeader(number, chunks, stderr);
            var offset = (number - 1) * FullRunCommand.ChunkSize;
            var count = FullRunCommand.ChunkLength(length, number);
            var stream = stderr ? "Error" : "Out";
            return kind == ScriptKind.PowerShell
                ? FormattableString.Invariant($$"""
                    [void]$reader.BaseStream.Seek({{offset}}, [IO.SeekOrigin]::Begin)
                    $payload = [Text.Encoding]::ASCII.GetString($reader.ReadBytes({{count}}))
                    [Console]::{{stream}}.WriteLine('{{begin}}')
                    [Console]::{{stream}}.WriteLine('{{header}}')
                    [Console]::{{stream}}.WriteLine($payload)
                    [Console]::{{stream}}.WriteLine('{{end}}')
                    """)
                : FormattableString.Invariant($$"""
                    payload=$(dd if="$packet_path" iflag=skip_bytes,count_bytes skip={{offset}} count={{count}} status=none)
                    printf '%s\n' '{{begin}}' '{{header}}' "$payload" '{{end}}'{{(stderr ? " >&2" : "")}}
                    """);
        }
    }

    public static string Remove(ScriptKind kind, string id)
    {
        var begin = FullRunCommand.Begin(id);
        var end = FullRunCommand.End(id);
        return kind == ScriptKind.PowerShell
            ? WindowsPaths(id, allowAbsent: true) + $$"""
                if ($present) {
                    [IO.File]::Delete($packetPath)
                    [IO.File]::Delete($userScript)
                }
                [Console]::WriteLine('{{begin}}')
                [Console]::WriteLine('CLEANED')
                [Console]::WriteLine('{{end}}')
                """
            : LinuxPaths(id, allowAbsent: true) + $$"""
                if (( present )); then
                    rm -f -- "$packet_path"
                    remove_work
                fi
                printf '%s\n' '{{begin}}' 'CLEANED' '{{end}}'
                """;
    }

    private static string WindowsPaths(string id, bool create = false, bool allowAbsent = false) => $$"""
        $ErrorActionPreference = 'Stop'
        $root = '{{WindowsRoot}}'
        $packetPath = '{{PacketPath(ScriptKind.PowerShell, id)}}'
        $userScript = Join-Path $root '{{id}}.ps1'
        $trusted = @(
            [Security.Principal.WindowsIdentity]::GetCurrent().User
            [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
            [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
        )
        {{(create ? """
        if (-not [IO.Directory]::Exists($root)) {
            $acl = [Security.AccessControl.DirectorySecurity]::new()
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($sid in $trusted) {
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
            }
            if ($PSVersionTable.PSEdition -eq 'Desktop') { [void][IO.Directory]::CreateDirectory($root, $acl) }
            else { [void][IO.FileSystemAclExtensions]::CreateDirectory([IO.DirectoryInfo]::new($root), $acl) }
        }
        """ : "")}}
        $present = $true
        try { $directory = Get-Item -LiteralPath $root -Force } catch [Management.Automation.ItemNotFoundException] {
            {{(allowAbsent ? "$present = $false" : "throw")}}
        }
        if ($present) {
            if (-not $directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "Unsafe azops temporary path: $root"
            }
            $acl = Get-Acl -LiteralPath $root
            $sidType = [Security.Principal.SecurityIdentifier]
            if ($acl.GetOwner($sidType) -notin $trusted) { throw "Unsafe azops temporary directory owner: $root" }
            foreach ($rule in $acl.GetAccessRules($true, $true, $sidType)) {
                if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference -notin $trusted) {
                    throw "Unsafe azops temporary directory permissions: $root"
                }
            }
        }

        """;

    private static string LinuxPaths(string id, bool create = false, bool allowAbsent = false) => $$"""
        #!/bin/bash
        if [ -z "${BASH_VERSION:-}" ]; then exec /bin/bash "$0" "$@"; fi
        set -euo pipefail
        {{(create ? "original_umask=$(umask)" : "")}}
        umask 077
        root='{{LinuxRoot}}'
        packet_path='{{PacketPath(ScriptKind.Shell, id)}}'
        {{(create || allowAbsent ? $$"""
        work="$root/{{id}}.work"
        remove_work() {
            if [[ -d "$work" ]]; then
                rm -f -- "$work/script.sh" "$work/stdout" "$work/stderr" "$work/packet" "$work/payload"
                rmdir -- "$work"
            fi
        }
        """ : "")}}
        {{(create ? """
        if [[ ! -e "$root" && ! -L "$root" ]]; then mkdir -m 700 -- "$root" || [[ -d "$root" ]]; fi
        """ : "")}}
        {{(allowAbsent ? """
        if [[ -e "$root" || -L "$root" ]]; then present=1; else present=0; fi
        """ : "")}}
        if {{(allowAbsent ? "(( present )) && " : "")}}[[ -L "$root" || ! -d "$root" || ! -O "$root" || $(stat -c '%a' -- "$root") != 700 ]]; then
            printf 'Unsafe or inaccessible azops temporary directory: %s\n' "$root" >&2
            exit 1
        fi

        """;
}
