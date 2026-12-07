using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzOps.Tests;

public class FullRunCommandTests
{
    private const string Target = "vm1";
    private const string TestId = "12345678901234567890123456789012";

    [Theory]
    [InlineData(true, "exit 3", @"C:\Windows\Temp\azops\", "-NoProfile -NonInteractive -File", "$process.ExitCode")]
    [InlineData(false, "exit 7", "/tmp/azops/", "exec /bin/bash", "|| code=$?")]
    public void GuestScriptsUseTheSamePathAndFrameAcrossSteps(bool windows, string script, string directory,
        string launcher, string exitCapture)
    {
        var kind = windows ? ScriptKind.PowerShell : ScriptKind.Shell;
        var capture = FullRunCommandScripts.Capture(script, kind, TestId);
        var read = FullRunCommandScripts.Read(kind, TestId, 1, 2, 3504);
        var remove = FullRunCommandScripts.Remove(kind, TestId);
        foreach (var step in new[] { capture, read, remove })
        {
            Assert.Contains(directory + TestId + ".b64", step);
            Assert.Contains($"AZOPS-FULL-BEGIN {TestId}", step);
            Assert.Contains($"AZOPS-FULL-END {TestId}", step);
        }
        Assert.Contains(launcher, capture);
        Assert.Contains(exitCapture, capture);
        Assert.Contains(Convert.ToBase64String(Encoding.UTF8.GetBytes(script)), capture);
        Assert.Contains("[stdout chunk 1/2]", read);
        Assert.Contains("[stderr chunk 2/2]", read);
        Assert.Contains(windows ? "[Console]::Error.WriteLine(" : ">&2", read);
        Assert.Contains("3500", read);
        Assert.Contains("CLEANED", remove);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void EncodedUserScriptIsNotPassedAsOneOversizedCommandLine(bool windows)
    {
        var kind = windows ? ScriptKind.PowerShell : ScriptKind.Shell;
        var script = new string('x', 200_000);
        var wrapper = FullRunCommandScripts.Capture(script, kind, TestId);

        var lines = wrapper.Split('\n');
        var start = Array.FindIndex(lines, line => line.EndsWith(windows ? "= @'" : "<<'AZOPS_SCRIPT'", StringComparison.Ordinal));
        var end = Array.IndexOf(lines, windows ? "'@" : "AZOPS_SCRIPT");
        Assert.True(start >= 0 && end > start);
        var encoded = string.Concat(lines[(start + 1)..end]);
        Assert.Equal(script, Encoding.UTF8.GetString(Convert.FromBase64String(encoded)));
        Assert.All(lines, line => Assert.True(line.Length < 4096));
    }

    [Fact]
    public async Task DecodePreservesUtf8AndTrailingNewlinesAndRejectsTampering()
    {
        const string stdout = "First line (20\u00B0C)\r\nSecond line (2 \u00B5s)\n\n";
        const string stderr = "Error message\nDetails\n";
        var (payload, hash) = Pack(stdout, stderr, 3);
        var decoded = await FullRunCommand.DecodeAsync(payload, hash.ToUpperInvariant());
        Assert.Equal(new(3, stdout, stderr), decoded);

        var (modified, modifiedHash) = Pack(stdout, "Different error message\n", 3);
        var ex = await Assert.ThrowsAsync<OperationException>(() => FullRunCommand.DecodeAsync(modified, hash));
        Assert.Contains($"expected {hash}, actual {modifiedHash}", ex.Message);
    }

    [Theory]
    [InlineData(3500, 1)]
    [InlineData(3504, 2)]
    [InlineData(8320, 3)]
    public async Task RetrievesAtTheExactBoundaryAndReportsEachChunkInOrder(int length, int chunks)
    {
        var (stdout, payload, hash) = SizedPacket(length);
        var fake = new FakeTransport(payload, hash);

        var result = await RunAsync(fake);

        string[] expected = chunks == 1 ? ["capture"] :
            ["capture", .. Enumerable.Range(1, (chunks + 1) / 2).Select(i => $"read {2 * i - 1}"), "remove"];
        Assert.Equal(expected, fake.Steps);
        Assert.Equal(chunks == 1 ? [] : [chunks], fake.DeadlineExtensions);
        Assert.Equal("complete", result.Status);
        Assert.Equal("complete", result.OutputState);
        Assert.Equal(chunks, result.Chunks);
        Assert.Equal(stdout, result.Stdout);
        Assert.Equal("Error\n", result.Stderr);
        Assert.Equal(3, result.ExitCode);
        Assert.Equal(ExitCode.Failure, Program.RunExit([result]));
        Assert.Equal(fake.Start, result.ExecutionStartTime);
        Assert.Equal(fake.Start.AddSeconds(1), result.ExecutionEndTime);
        Assert.Equal(chunks == 1 ? [] : Enumerable.Range(1, chunks).Select(i => $"[full] Retrieved chunk {i}/{chunks} ({Target})"),
            fake.Progress);

        using var json = new StringWriter();
        Output.Json(json, result);
        using var doc = JsonDocument.Parse(json.ToString());
        Assert.Equal(chunks, doc.RootElement.GetProperty("chunks").GetInt32());
        Assert.Equal(stdout, doc.RootElement.GetProperty("stdout").GetString());
        Assert.Equal("Error\n", doc.RootElement.GetProperty("stderr").GetString());
        Assert.Equal(3, doc.RootElement.GetProperty("exitCode").GetInt32());
        Assert.Equal(result.ElapsedSeconds, doc.RootElement.GetProperty("elapsedSeconds").GetDouble());
    }

    [Theory]
    [InlineData("wrong-index", "index")]
    [InlineData("missing", "frame boundaries")]
    [InlineData("short", "expected 4 bytes")]
    [InlineData("wrong-stream", "wrong stream")]
    [InlineData("diagnostic", "unexpected stderr")]
    [InlineData("hash", "SHA-256 mismatch")]
    public async Task InvalidChunkOrHashFailsAndStillCleansUp(string fault, string error)
    {
        var (_, payload, hash) = SizedPacket(3504);
        var fake = new FakeTransport(payload, fault == "hash" ? new string('0', 64) : hash) { ChunkFault = fault };

        var result = await RunAsync(fake);

        Assert.Equal(["capture", "read 1", "remove"], fake.Steps);
        Assert.Equal("output-incomplete", result.Status);
        Assert.Equal("unverified", result.OutputState);
        Assert.Null(result.ExitCode);
        Assert.Contains(error, result.Error);
        if (fault == "diagnostic")
            Assert.Equal("guest read error", result.Stderr.Trim());
        if (fault is "short" or "wrong-stream")
            Assert.Empty(result.Stderr.Trim());
        Assert.Equal(ExitCode.Failure, Program.RunExit([result]));
        if (fault == "hash")
        {
            using var table = new StringWriter();
            Output.Runs(table, [result], managed: false, full: true);
            Assert.Contains(new string('0', 64), table.ToString());
            Assert.Contains(hash, table.ToString());
        }
    }

    [Fact]
    public async Task ChunkLimitRejectsBeforeAnyReadsAndExplainsHowToReduceOutput()
    {
        var (_, payload, hash) = SizedPacket(3504);
        var fake = new FakeTransport(payload, hash);

        var result = await RunAsync(fake, maxChunks: 1);

        Assert.Equal(["capture", "remove"], fake.Steps);
        Assert.Empty(fake.Progress);
        Assert.Empty(fake.DeadlineExtensions);
        Assert.Equal("output-incomplete", result.Status);
        Assert.Equal(2, result.Chunks);
        Assert.Contains("exceeding --full-max-chunks 1", result.Error);
        Assert.Contains("Select-Object", result.Error);
    }

    [Fact]
    public async Task CleanupWarningDoesNotReplaceTheDecodedResult()
    {
        var (stdout, payload, hash) = SizedPacket(3504, exitCode: 0);
        var fake = new FakeTransport(payload, hash) { FailCleanup = true };

        var result = await RunAsync(fake);

        Assert.Equal("complete", result.Status);
        Assert.Equal(0, result.ExitCode);
        Assert.Equal(stdout, result.Stdout);
        Assert.Null(result.Error);
        Assert.Null(result.Warning);
        Assert.Contains("Could not confirm VM cleanup for /tmp/azops/", result.CleanupWarning);
        Assert.Equal(ExitCode.Success, Program.RunExit([result]));
    }

    [Fact]
    public async Task InlinePacketSurvivesManagedCleanupOutlastingTheMainDeadline()
    {
        using var main = new CancellationTokenSource();
        var (stdout, payload, hash) = SizedPacket(3500, exitCode: 0);
        var fake = new FakeTransport(payload, hash) { AfterCapture = main.Cancel, CaptureWarning = "Deletion confirmation timed out." };

        var result = await RunAsync(fake, ct: main.Token);

        Assert.Equal(["capture"], fake.Steps);
        Assert.Equal(stdout, result.Stdout);
        Assert.Equal(fake.CaptureWarning, result.Warning);
        Assert.Equal(ExitCode.Success, Program.RunExit([result]));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CancellationDuringCaptureOrReadStillUsesAnIndependentCleanupToken(bool duringCapture)
    {
        using var cancel = new CancellationTokenSource();
        var (_, payload, hash) = SizedPacket(3504);
        var fake = new FakeTransport(payload, hash)
        {
            OnStep = step =>
            {
                if (step == (duringCapture ? "capture" : "read 1"))
                    cancel.Cancel();
            }
        };

        var result = await RunAsync(fake, ct: cancel.Token);

        Assert.Equal("cancelled", result.Status);
        Assert.Equal(duringCapture ? ["capture", "remove"] : new[] { "capture", "read 1", "remove" }, fake.Steps);
        Assert.Null(result.CleanupWarning);
    }

    [Theory]
    [InlineData(1, 300)]
    [InlineData(2, 390)]
    [InlineData(3, 480)]
    [InlineData(50, 2550)]
    [InlineData(int.MaxValue, 86400)]
    public void DefaultDeadlineUsesTheNumberOfRetrievalCalls(int chunks, int seconds) =>
        Assert.Equal(TimeSpan.FromSeconds(seconds), FullRunCommand.DefaultTimeout(TimeSpan.FromMinutes(5), chunks));

    [Fact]
    public async Task ExplicitTimeoutIsNotExtendedEvenWhenRetrievalNeedsMoreCalls()
    {
        var (_, payload, hash) = SizedPacket(8320);
        var fake = new FakeTransport(payload, hash);

        var result = await RunAsync(fake, options: ["--timeout", "20s"]);

        Assert.Equal("complete", result.Status);
        Assert.Empty(fake.DeadlineExtensions);
    }

    private static Task<RunResult> RunAsync(FakeTransport fake, int maxChunks = 50, CancellationToken ct = default,
        string[]? options = null)
    {
        var cli = Cli.Parse(["runcmd", Target, "--auth", "sp", "--sh", "exit 3", "--full", "--managed", "--full-max-chunks",
            maxChunks.ToString(CultureInfo.InvariantCulture), .. options ?? []])!;
        return FullRunCommand.RunAsync(Target, "vm-id", cli.Script!, cli, Stopwatch.StartNew(),
            (script, token) => fake.InvokeAsync(script, token, isCapture: true),
            (script, token) => fake.InvokeAsync(script, token, isCapture: false), fake.Progress.Add, ct,
            fake.DeadlineExtensions.Add);
    }

    private static (string Stdout, string Payload, string Hash) SizedPacket(int length, int exitCode = 3)
    {
        var bytes = new byte[length];
        new Random(3520).NextBytes(bytes);
        var text = Convert.ToHexString(bytes);
        for (var n = length / 2; n < text.Length; n++)
        {
            var stdout = text[..n];
            var (payload, hash) = Pack(stdout, "Error\n", exitCode);
            if (payload.Length == length)
                return (stdout, payload, hash);
        }
        throw new InvalidOperationException($"Could not make a test packet of length {length}.");
    }

    private static (string Payload, string Hash) Pack(string stdout, string stderr, int exitCode)
    {
        var packet = Encoding.UTF8.GetBytes(FormattableString.Invariant($"{exitCode}\n{Encoding.UTF8.GetByteCount(stdout)}\n{stdout}{stderr}"));
        using var compressed = new MemoryStream();
        using (var gzip = new GZipStream(compressed, CompressionLevel.Fastest, leaveOpen: true))
            gzip.Write(packet);
        return (Convert.ToBase64String(compressed.ToArray()), Convert.ToHexStringLower(SHA256.HashData(packet)));
    }

    private sealed class FakeTransport(string payload, string hash)
    {
        public DateTimeOffset Start { get; } = new(2026, 12, 6, 0, 0, 0, TimeSpan.Zero);
        public List<string> Steps { get; } = [];
        public List<string> Progress { get; } = [];
        public List<int> DeadlineExtensions { get; } = [];
        public string? ChunkFault { get; init; }
        public string? CaptureWarning { get; init; }
        public bool FailCleanup { get; init; }
        public Action<string>? OnStep { get; init; }
        public Action? AfterCapture { get; init; }
        private string? id;

        public async Task<RunResult> InvokeAsync(string script, CancellationToken ct, bool isCapture)
        {
            var marker = Regex.Match(script, "AZOPS-FULL-BEGIN ([0-9a-f]{32})");
            Assert.True(marker.Success);
            id ??= marker.Groups[1].Value;
            Assert.Equal(id, marker.Groups[1].Value);
            var index = Regex.Match(script, @"'\[stdout chunk ([0-9]+)/[0-9]+\]'");
            var step = index.Success ? $"read {index.Groups[1].Value}" : script.Contains("'CLEANED'") ? "remove" : "capture";
            Assert.Equal(step == "capture", isCapture);
            Steps.Add(step);
            await Task.Yield();
            OnStep?.Invoke(step);
            ct.ThrowIfCancellationRequested();
            string Frame(params string[] lines) =>
                $"{FullRunCommand.Begin(id)}\n{string.Join('\n', lines)}\n{FullRunCommand.End(id)}";
            var result = new RunResult(Target, "vm-id", "succeeded", 0, 0, "", "", "unverified", null);
            var chunks = (payload.Length + 3499) / 3500;
            if (step == "capture")
            {
                var output = chunks == 1 ? Frame($"INLINE {payload.Length} 1 {hash}", payload) :
                    Frame($"CHUNKS {payload.Length} {chunks} {hash}");
                Assert.True(Encoding.UTF8.GetByteCount(output) < 4096);
                AfterCapture?.Invoke();
                return result with { Stdout = output, Warning = CaptureWarning, ExecutionStartTime = Start,
                    ExecutionEndTime = Start.AddSeconds(1) };
            }
            if (step == "remove")
                return result with { Stdout = FailCleanup ? "" : Frame("CLEANED") };
            var i = int.Parse(index.Groups[1].Value, CultureInfo.InvariantCulture);
            var stdout = Chunk(i, stderr: false);
            var stderr = i < chunks ? Chunk(i + 1, stderr: true) : "";
            Assert.Equal(i < chunks, script.Contains("[stderr chunk ", StringComparison.Ordinal));
            return result with { Stdout = stdout, Stderr = stderr };

            string Chunk(int number, bool stderr)
            {
                var offset = (number - 1) * 3500;
                var part = payload.Substring(offset, Math.Min(3500, payload.Length - offset));
                var channel = stderr ? "stderr" : "stdout";
                var header = $"[{channel} chunk {number}/{chunks}]";
                Assert.Contains(header, script);
                Assert.Contains($"skip={offset} count={part.Length}", script);
                var frame = (number, ChunkFault) switch
                {
                    (2, "wrong-index") => Frame($"[stderr chunk 1/{chunks}]", part),
                    (2, "missing") => FullRunCommand.End(id),
                    (2, "short") => Frame(header, part[..^1]),
                    (2, "wrong-stream") => Frame($"[stdout chunk 2/{chunks}]", part),
                    (2, "diagnostic") => Frame(header, part) + "\nguest read error",
                    _ => Frame(header, part)
                };
                Assert.True(Encoding.UTF8.GetByteCount(frame) < 4096);
                return frame;
            }
        }
    }
}
