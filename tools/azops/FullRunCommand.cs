using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace AzOps;

internal static class FullRunCommand
{
    internal const int ChunkSize = 3500;
    private static readonly UTF8Encoding Utf8 = new(false, throwOnInvalidBytes: true);

    internal static string Begin(string id) => $"AZOPS-FULL-BEGIN {id}";
    internal static string End(string id) => $"AZOPS-FULL-END {id}";
    internal static string ChunkHeader(int index, int chunks, bool stderr) =>
        FormattableString.Invariant($"[{(stderr ? "stderr" : "stdout")} chunk {index}/{chunks}]");
    internal static int ChunkLength(int length, int index) => Math.Min(ChunkSize, length - (index - 1) * ChunkSize);
    internal static TimeSpan DefaultTimeout(TimeSpan captureTimeout, int chunks) =>
        TimeSpan.FromSeconds(Math.Min(TimeSpan.FromDays(1).TotalSeconds,
            captureTimeout.TotalSeconds + (chunks > 1 ? 90L * ((chunks + 1L) / 2) : 0)));

    public static async Task<RunResult> RunAsync(string target, string vmId, string script, Cli cli, Stopwatch watch,
        Func<string, CancellationToken, Task<RunResult>> captureOutput,
        Func<string, CancellationToken, Task<RunResult>> invokeAction, Action<string> progress, CancellationToken ct,
        Action<int>? extendDeadline = null)
    {
        var id = Guid.NewGuid().ToString("N");
        var kind = cli.ScriptKind!.Value;
        RunResult? capture = null, current = null;
        RunResult result;
        var needsCleanup = false;
        var fetching = false;
        int? chunks = null;
        string? stderr = null;
        string? cleanupWarning = null;

        try
        {
            ct.ThrowIfCancellationRequested();
            // Submission can succeed without a readable reply. The path is known even in that case.
            needsCleanup = true;
            current = capture = await captureOutput(FullRunCommandScripts.Capture(script, kind, id), ct);
            stderr = capture.Stderr;
            CheckStatus(capture, "capture");
            var manifest = ReadManifest(capture.Stdout, id);
            chunks = manifest.Chunks;
            var payload = manifest.Inline;
            needsCleanup = payload is null;
            if (manifest.Chunks > cli.FullMaxChunks)
                throw new OperationException($"Full output requires {manifest.Chunks} chunks, exceeding --full-max-chunks " +
                    $"{cli.FullMaxChunks}. Reduce output (for example with Select-Object, Out-String -Width, or head), " +
                    "or explicitly raise --full-max-chunks.");
            if (payload is null)
            {
                ct.ThrowIfCancellationRequested();
                if (cli.AutoFullTimeout)
                    extendDeadline?.Invoke(manifest.Chunks);
                var assembly = new StringBuilder();
                for (var index = 1; index <= manifest.Chunks; index += 2)
                {
                    current = null;
                    stderr = null;
                    fetching = true;
                    current = await invokeAction(FullRunCommandScripts.Read(kind, id, index, manifest.Chunks, manifest.Length), ct);
                    fetching = false;
                    var last = Math.Min(index + 1, manifest.Chunks);
                    stderr = last > index ? ChunkDiagnostics(current.Stderr, id) : current.Stderr;
                    CheckStatus(current, $"chunk retrieval {index} to {last}/{manifest.Chunks}");
                    assembly.Append(ReadChunk(current.Stdout, id, index, manifest, stderr: false));
                    if (last > index)
                        assembly.Append(ReadChunk(current.Stderr, id, last, manifest, stderr: true));
                    if (!string.IsNullOrWhiteSpace(stderr))
                        throw new OperationException($"Full output chunk retrieval {index} to {last}/{manifest.Chunks} returned unexpected stderr.");
                    progress($"[full] Retrieved chunk {index}/{manifest.Chunks} ({Output.SafeText(target)})");
                    if (last > index)
                        progress($"[full] Retrieved chunk {last}/{manifest.Chunks} ({Output.SafeText(target)})");
                }
                payload = assembly.ToString();
            }
            // An inline packet is already local; deletion may have outlasted the script deadline.
            var decoded = await DecodeAsync(payload, manifest.Hash, manifest.Inline is null ? ct : CancellationToken.None);
            result = new(target, vmId, "complete", decoded.ExitCode, 0, decoded.Stdout, decoded.Stderr, "complete",
                decoded.ExitCode == 0 ? null : "The script returned a nonzero exit code.");
        }
        catch (Exception ex) when (Errors.Expected(ex))
        {
            var failure = AzureOperations.RunFailure(target, vmId, watch, cli, ex, ct);
            if (fetching && cli.Managed && ct.IsCancellationRequested)
                failure = failure with { Error = failure.Error + " A submitted chunk retrieval may still be running on the VM." };
            var incomplete = !ct.IsCancellationRequested && ex is OperationException && current?.Status == "succeeded";
            result = failure with
            {
                Status = incomplete ? "output-incomplete" :
                    current?.Status is "timed-out" or "cancelled" or "conflict" ? current.Status : failure.Status,
                Stderr = stderr ?? "",
                OutputState = incomplete ? "unverified" : failure.OutputState
            };
        }
        finally
        {
            if (needsCleanup)
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromMinutes(2));
                var path = FullRunCommandScripts.PacketPath(kind, id);
                RunResult? step = null;
                try
                {
                    step = await invokeAction(FullRunCommandScripts.Remove(kind, id), cleanup.Token);
                    cleanupWarning = step.Warning;
                    CheckStatus(step, "cleanup");
                    if (ReadFrame(step.Stdout, id) is not ["CLEANED"])
                        throw new OperationException("The VM did not acknowledge cleanup.");
                }
                catch (Exception ex) when (Errors.Expected(ex))
                {
                    var message = $"Could not confirm VM cleanup for {path}. {Errors.Describe(ex, cli.Auth, cleanup.Token)}";
                    if (step?.Stderr.Trim() is { Length: > 0 } diagnostics)
                        message += $" VM stderr: {diagnostics}";
                    cleanupWarning = cleanupWarning is null ? message : $"{message} {cleanupWarning}";
                }
            }
        }
        return result with
        {
            ElapsedSeconds = AzureOperations.Seconds(watch),
            Chunks = chunks,
            ExecutionStartTime = capture?.ExecutionStartTime,
            ExecutionEndTime = capture?.ExecutionEndTime,
            Warning = capture?.Warning,
            CleanupWarning = cleanupWarning
        };
    }

    private static void CheckStatus(RunResult step, string phase)
    {
        if (step.Status != "succeeded")
            throw new OperationException($"Full output {phase} failed ({step.Status}). {step.Error}");
    }

    private sealed record Manifest(int Length, int Chunks, string Hash, string? Inline);

    private static Manifest ReadManifest(string text, string id)
    {
        var lines = ReadFrame(text, id);
        var fields = lines.FirstOrDefault()?.Split(' ');
        if (fields is not [var mode, var total, var count, var hash] ||
            !int.TryParse(total, NumberStyles.None, CultureInfo.InvariantCulture, out var length) || length <= 0 ||
            !int.TryParse(count, NumberStyles.None, CultureInfo.InvariantCulture, out var chunks) ||
            chunks != 1 + (length - 1) / ChunkSize || length % 4 != 0 ||
            hash.Length != 64 || !hash.All(char.IsAsciiHexDigit))
            throw new OperationException("Invalid full output metadata.");
        if (mode == "INLINE" && chunks == 1 && lines.Length == 2 && ValidPayload(lines[1], length))
            return new(length, chunks, hash, lines[1]);
        if (mode == "CHUNKS" && chunks > 1 && lines.Length == 1)
            return new(length, chunks, hash, null);
        throw new OperationException("Full output metadata and frame length disagree.");
    }

    private static string ReadChunk(string text, string id, int index, Manifest manifest, bool stderr)
    {
        var lines = ReadFrame(text, id);
        var size = ChunkLength(manifest.Length, index);
        if (lines is not [var header, var payload] ||
            header != ChunkHeader(index, manifest.Chunks, stderr) || !ValidPayload(payload, size))
            throw new OperationException($"Invalid full output chunk {index}: wrong stream, index, length, or content (expected {size} bytes).");
        return payload;
    }

    private static string ChunkDiagnostics(string text, string id)
    {
        var lines = text.ReplaceLineEndings("\n").Split('\n');
        var (start, end) = FrameBounds(lines, id);
        if (start < 0)
        {
            end = Array.IndexOf(lines, End(id));
            return end < 0 ? text : string.Join('\n', lines[(end + 1)..]);
        }
        return string.Join('\n', end < 0 ? lines[..start] : lines[..start].Concat(lines[(end + 1)..]));
    }

    private static bool ValidPayload(string payload, int size) =>
        payload.Length == size && payload.All(c => char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '=');

    private static string[] ReadFrame(string text, string id)
    {
        var lines = text.ReplaceLineEndings("\n").Split('\n');
        var (start, end) = FrameBounds(lines, id);
        if (end <= start)
            throw new OperationException($"Missing full output frame boundaries for {id}; Azure may have truncated the response, or the wrapper failed.");
        return lines[(start + 1)..end];
    }

    private static (int Start, int End) FrameBounds(string[] lines, string id)
    {
        var start = Array.IndexOf(lines, Begin(id));
        return (start, start < 0 ? -1 : Array.IndexOf(lines, End(id), start + 1));
    }

    internal sealed record Packet(int ExitCode, string Stdout, string Stderr);

    internal static async Task<Packet> DecodeAsync(string payload, string expectedHash, CancellationToken ct = default)
    {
        try
        {
            using var compressed = new MemoryStream(Convert.FromBase64String(payload));
            using var gzip = new GZipStream(compressed, CompressionMode.Decompress);
            using var output = new MemoryStream();
            await gzip.CopyToAsync(output, ct);
            return DecodePacket(output.ToArray(), expectedHash);
        }
        catch (Exception ex) when (ex is FormatException or InvalidDataException or DecoderFallbackException)
        {
            throw new OperationException($"Invalid full output packet (expected SHA-256 {expectedHash}): {ex.Message}");
        }
    }

    // The two ASCII header lines delimit the UTF-8 streams without escaping or losing trailing newlines.
    private static Packet DecodePacket(ReadOnlySpan<byte> packet, string expectedHash)
    {
        var actualHash = Convert.ToHexStringLower(SHA256.HashData(packet));
        if (!actualHash.Equals(expectedHash, StringComparison.OrdinalIgnoreCase))
            throw new OperationException($"Full output SHA-256 mismatch: expected {expectedHash}, actual {actualHash}.");
        var first = packet.IndexOf((byte)'\n');
        var second = first < 0 ? -1 : packet[(first + 1)..].IndexOf((byte)'\n');
        if (first < 0 || second < 0 ||
            !int.TryParse(packet[..first], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var code) ||
            !int.TryParse(packet.Slice(first + 1, second), NumberStyles.None, CultureInfo.InvariantCulture, out var stdoutLength) ||
            stdoutLength > packet.Length - first - second - 2)
            throw new OperationException("Invalid full output packet header.");
        var streams = packet[(first + second + 2)..];
        return new(code, Utf8.GetString(streams[..stdoutLength]), Utf8.GetString(streams[stdoutLength..]));
    }
}
