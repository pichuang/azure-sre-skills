using Azure;

namespace AzOps.Tests;

public class ActionRunCommandTests
{
    private const string Marker = "AZOPS_example";

    [Fact]
    public async Task RetriesConflictsWithBoundedExponentialBackoff()
    {
        var delays = new List<double>();
        var attempts = 0;
        var result = await AzureOperations.StartRunCommandWithRetryAsync(_ => ++attempts <= 6
            ? throw new RequestFailedException(409, "conflict") : Task.FromResult("started"),
            CancellationToken.None, (d, _) => { delays.Add(d.TotalSeconds); return Task.CompletedTask; }, () => 0.5);
        Assert.Equal("started", result);
        Assert.Equal([2, 4, 8, 16, 24, 24], delays);
    }

    [Theory]
    [InlineData(409, 8)]
    [InlineData(403, 1)]
    [InlineData(503, 1)]
    public async Task StopsAfterConflictLimitAndDoesNotRetryOtherErrors(int status, int expected)
    {
        var attempts = 0;
        var ex = await Assert.ThrowsAsync<RequestFailedException>(() => AzureOperations.StartRunCommandWithRetryAsync<int>(_ =>
        {
            attempts++;
            throw new RequestFailedException(status, "fail");
        }, CancellationToken.None, (_, _) => Task.CompletedTask));
        Assert.Equal(status, ex.Status);
        Assert.Equal(expected, attempts);
    }

    [Fact]
    public async Task BackoffHonorsCancellation()
    {
        using var cts = new CancellationTokenSource();
        var attempts = 0;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => AzureOperations.StartRunCommandWithRetryAsync<int>(_ =>
        {
            attempts++;
            throw new RequestFailedException(409, "conflict");
        }, cts.Token, (_, token) => { cts.Cancel(); return Task.FromCanceled(token); }));
        Assert.Equal(1, attempts);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ParsesCombinedAndSplitAgentStreams(bool split)
    {
        var stdout = $"{Marker}:O:BEGIN\r\nhost\r\n\r\n{Marker}:O:END:7\r\n";
        var stderr = $"{Marker}:E:BEGIN\r\nwarning\r\n{Marker}:E:END\r\n";
        ActionMessage[] messages = split ? [
            new("ComponentStatus/StdOut/succeeded", stdout), new("ComponentStatus/StdErr/succeeded", stderr)
        ] : [new("ProvisioningState/succeeded", $"Enable succeeded:\r\n[stdout]\r\n{stdout}[stderr]\r\n{stderr}")];
        var result = ActionRunCommand.Parse(messages, Marker);
        Assert.Equal(7, result.ExitCode);
        Assert.Equal("complete", result.State);
        Assert.Equal("host\n", result.Stdout);
        Assert.Equal("warning", result.Stderr);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FullFrameCanBeReadFromActionStdout(bool split)
    {
        const string frame = "AZOPS-FULL-BEGIN test\nINLINE 4 1 hash\nAAAA\nAZOPS-FULL-END test\n";
        ActionMessage[] messages = split
            ? [new("ComponentStatus/StdOut/succeeded", frame), new("ComponentStatus/StdErr/succeeded", "guest warning")]
            : [new("ProvisioningState/succeeded", $"Enable succeeded:\r\n[stdout]\r\n{frame}[stderr]\r\nguest warning")];
        var (stdout, stderr) = ActionRunCommand.ReadStreams(messages);
        Assert.Equal(frame, stdout);
        Assert.Equal("guest warning", stderr);
    }

    [Fact]
    public void MarksTailWithoutStartAsTruncatedEvenBelow4096Bytes()
    {
        var result = ActionRunCommand.Parse([
            new("ComponentStatus/StdOut/succeeded", $"tail\n{Marker}:O:END:0"),
            new("ComponentStatus/StdErr/succeeded", $"{Marker}:E:BEGIN\n{Marker}:E:END")], Marker);
        Assert.Equal(0, result.ExitCode);
        Assert.Equal("tail", result.Stdout);
        Assert.Equal("truncated", result.State);
    }

    [Fact]
    public void AgentSuccessWithoutMarkersIsNotScriptSuccess()
    {
        var result = ActionRunCommand.Parse([new("ProvisioningState/succeeded", "Enable succeeded")], Marker);
        Assert.Null(result.ExitCode);
        Assert.Equal("unverified", result.State);
    }
}
