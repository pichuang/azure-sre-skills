using System.Net;
using Azure.Identity;

namespace AzOps.Tests;

// Counterexamples from the review of the integration branch.
public partial class IntegrationTests
{
    private const string GraphPath = "/providers/Microsoft.ResourceGraph/resources";

    // Must fix 1: Ctrl-C while a source is being read is a cancelled command, not a source that reached the time limit.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CtrlCDuringAReadOfCheckIsCancelledAndPrintsNoReport(bool json)
    {
        using var user = new CancellationTokenSource();
        var inner = CheckHandler();
        var handler = new RecordingHandler(async (r, ct) =>
        {
            if (!r.Path.Equals(ActivityPath, StringComparison.OrdinalIgnoreCase))
                return (await new HttpMessageInvoker(inner).SendAsync(new HttpRequestMessage(new HttpMethod(r.Method), r.Uri)
                    { Content = r.Body is null ? null : new StringContent(r.Body) }, ct));
            user.Cancel();
            await Task.Delay(Timeout.Infinite, ct);
            throw new InvalidOperationException();
        });
        string[] args = json ? ["check", Vm, "--timeout", "10m", "--json"] : ["check", Vm, "--timeout", "10m"];
        var run = await Azops.RunAsync(args, handler, userCancel: user.Token);
        Assert.Equal(1, run.Exit);
        var all = run.Out + run.Error;
        Assert.Contains("Cancelled.", json ? run.Out : run.Error);
        Assert.Equal("", json ? run.Error : run.Out);
        Assert.DoesNotContain("time limit", all);
        Assert.DoesNotContain("--timeout", all);
        Assert.DoesNotContain("Conclusion", all);
        Assert.DoesNotContain("azops check |", all);
        Assert.DoesNotContain("\"sources\"", all);
    }

    // The time limit keeps its own answer: a partial report and exit code 1.
    [Fact]
    public async Task TheTimeLimitDuringAReadOfCheckStillGivesAPartialReport()
    {
        var clock = new TestClock(Start);
        var inner = CheckHandler();
        var handler = new RecordingHandler(async (r, ct) =>
        {
            if (!r.Path.Equals(ActivityPath, StringComparison.OrdinalIgnoreCase))
                return (await new HttpMessageInvoker(inner).SendAsync(new HttpRequestMessage(new HttpMethod(r.Method), r.Uri)
                    { Content = r.Body is null ? null : new StringContent(r.Body) }, ct));
            return await clock.NeverAnswer(ct);
        });
        var run = await Azops.RunAsync(["check", Vm], handler, clock: clock);
        Assert.Equal(1, run.Exit);
        Assert.Equal("azops check | Partial | Taiwan time (UTC+8)", run.Lines[0]);
        Assert.Contains(run.Lines, l => l.Trim() == "- Activity Log: QueryFailed. " + SourceWords.DeadlineReason);
    }

    // Must fix 2: "--script --json" makes --json the script text. The command is in text mode, and so are its errors.
    [Fact]
    public async Task AnErrorFollowsTheParsedModeAndNotAJsonWordAmongTheArguments()
    {
        Assert.False(TriageArgs.Parse(["run", Vm, "--script", "--json"])!.Json);
        var run = await Azops.RunAsync(["run", Vm, "--script", "--json"], CheckHandler(),
            Failing(new AuthenticationFailedException($"AADSTS50076: {Leak}")));
        Assert.Equal(2, run.Exit);
        Assert.Equal("", run.Out);
        Assert.StartsWith("FAILED: cannot use the cli credential", run.Error);

        // The same for an error after the sign-in: the VM lookup is refused.
        var later = await Azops.RunAsync(["run", Vm, "--script", "--json"],
            new RecordingHandler(_ => RecordingHandler.Error(HttpStatusCode.Forbidden, "AuthorizationFailed")));
        Assert.Equal("", later.Out);
        Assert.StartsWith("azops: Azure request failed (HTTP 403, AuthorizationFailed).", later.Error);

        // Arguments that can't be parsed have no mode yet, so a --json among them still decides.
        var unparsed = await Azops.RunAsync(["run", Vm, "--no-such-option", "--json"], CheckHandler());
        Assert.Equal(2, unparsed.Exit);
        Assert.Equal("", unparsed.Error);
        Assert.Contains("Unknown option for run", unparsed.Out);
    }

    // Must fix 3: a Resource Graph reply in an unexpected form is an incomplete source. The report and the other sources stay.
    [Theory]
    [InlineData("""{"data":[],"resultTruncated":"true","$skipToken":123}""")]
    [InlineData("""{"data":[],"$skipToken":{"next":"x"}}""")]
    [InlineData("""[]""")]
    [InlineData("""{"data":"none"}""")]
    public async Task AGraphReplyInAnUnexpectedFormIsOneFailedSourceOfCheck(string alertsReply)
    {
        var inner = CheckHandler();
        var handler = new RecordingHandler(async (r, ct) =>
            r.Path.EndsWith(GraphPath, StringComparison.Ordinal) &&
            r.Json().GetProperty("query").GetString()!.Contains("alertsmanagementresources", StringComparison.OrdinalIgnoreCase)
                ? RecordingHandler.Ok(alertsReply)
                : await new HttpMessageInvoker(inner).SendAsync(new HttpRequestMessage(new HttpMethod(r.Method), r.Uri)
                    { Content = r.Body is null ? null : new StringContent(r.Body) }, ct));
        var run = await Azops.RunAsync(["check", Vm], handler);
        Assert.Equal(1, run.Exit);
        Assert.Equal("", run.Error);
        Assert.Equal("azops check | Partial | Taiwan time (UTC+8)", run.Lines[0]);
        Assert.Contains(run.Lines, l => l.Trim().StartsWith("- Azure Monitor alerts: QueryFailed. Resource Graph ", StringComparison.Ordinal));
        Assert.Contains(run.Lines, l => l.Trim() == "- Resource Graph (resource): Queried. The resource was found.");
        Assert.DoesNotContain("read-only surface", run.Out + run.Error);
    }

    [Theory]
    [InlineData("""{"data":[],"$skipToken":123}""")]
    [InlineData("""[]""")]
    public async Task ArgReportsAGraphReplyInAnUnexpectedFormAsAnErrorAndNotACrash(string reply)
    {
        var run = await Azops.RunAsync(["arg", "resources | project id", "--subscription", Azops.Sub],
            new RecordingHandler(_ => RecordingHandler.Ok(reply)));
        Assert.Equal(1, run.Exit);
        Assert.Equal("", run.Out);
        Assert.StartsWith("azops: Resource Graph ", run.Error);
    }
}
