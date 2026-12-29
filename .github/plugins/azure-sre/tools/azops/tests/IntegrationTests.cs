using System.Net;
using System.Text.Json;
using Azure.Core.Pipeline;
using Azure.Identity;

namespace AzOps.Tests;

// The preview commands conn, check and run go through the same host, token check, request limit and
// output rules as the other commands.
public partial class IntegrationTests
{
    private const string Vm = $"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-app-01";
    private const string ActivityPath = $"/subscriptions/{Azops.Sub}/providers/Microsoft.Insights/eventtypes/management/values";
    private const string Leak = "user secret@example.com tenant 11111111-2222-3333-4444-555555555555 claims=eyJhbGciOi";
    private static readonly DateTimeOffset Start = DateTimeOffset.Parse("2026-12-06T04:00:00Z");

    // Answers every read of "azops check" for one VM. activity decides the Activity Log replies.
    private static RecordingHandler CheckHandler(Func<Recorded, HttpResponseMessage>? activity = null) => new(r =>
    {
        if (r.Path.EndsWith("/providers/Microsoft.ResourceGraph/resources", StringComparison.Ordinal))
        {
            var query = r.Json().GetProperty("query").GetString()!;
            return RecordingHandler.Ok(query.Contains("resourcechanges", StringComparison.OrdinalIgnoreCase) ||
                query.Contains("alertsmanagementresources", StringComparison.OrdinalIgnoreCase)
                ? """{"totalRecords":0,"data":[],"resultTruncated":"false"}"""
                : $$"""{"totalRecords":1,"data":[{"id":"{{Vm}}","name":"vm-app-01","type":"microsoft.compute/virtualmachines","location":"japaneast","provisioningState":"Succeeded","powerState":"PowerState/running"}],"resultTruncated":"false"}""");
        }
        if (r.Path.EndsWith("/availabilityStatuses/current", StringComparison.Ordinal))
            return RecordingHandler.Ok("""{"name":"current","properties":{"availabilityState":"Available","occuredTime":"2026-12-06T01:00:00Z"}}""");
        if (r.Path.Contains("/Microsoft.ResourceHealth/", StringComparison.Ordinal))
            return RecordingHandler.Ok("""{"value":[{"name":"current","properties":{"availabilityState":"Available","occurredTime":"2026-12-06T01:00:00Z"}}]}""");
        if (r.Path.Equals(ActivityPath, StringComparison.OrdinalIgnoreCase))
            return activity?.Invoke(r) ?? RecordingHandler.Ok("""{"value":[]}""");
        if (r.Path.EndsWith("/diagnosticSettings", StringComparison.Ordinal))
            return RecordingHandler.Ok("""{"value":[]}""");
        return RecordingHandler.Error(HttpStatusCode.NotFound, "UnexpectedTestRequest");
    });

    private static FakeCredential Failing(Exception ex) => new((_, _) => throw ex);

    [Fact]
    public async Task CheckWritesItsReportToTheHostAndAsksForOneTokenFirst()
    {
        var credential = new FakeCredential();
        var run = await Azops.RunAsync(["check", Vm], CheckHandler(), credential, clock: new TestClock(Start));
        Assert.Equal(0, run.Exit);
        Assert.Equal("", run.Error);
        Assert.Equal("azops check | Complete | Taiwan time (UTC+8)", run.Lines[0]);
        Assert.Contains(run.Lines, l => l.Contains("Resource Health reports Available when read"));
        // The cut-off time is the host's clock, and every request is a read this test answered.
        Assert.Contains(run.Lines, l => l.Contains("2026-12-06 12:00:00"));
        Assert.DoesNotContain(run.Requests, r => r.Method is not ("GET" or "POST") || r.Path.Contains("UnexpectedTestRequest"));
        Assert.Equal("https://management.azure.com/.default", credential.Scopes[0]);
        Assert.All(credential.Scopes, s => Assert.Equal("https://management.azure.com/.default", s));
        Assert.Single(credential.Scopes);
    }

    [Theory]
    [InlineData("check", false)]
    [InlineData("check", true)]
    [InlineData("conn", false)]
    [InlineData("run", false)]
    public async Task ATokenFailureInAPreviewCommandPrintsFixedWordingAndNoReport(string command, bool json)
    {
        string[] args = command switch
        {
            "conn" => ["conn", "10.0.1.4", "10.0.2.5", "443"],
            "run" => ["run", Vm, "--script", "hostname"],
            _ => ["check", Vm]
        };
        var handler = CheckHandler();
        var run = await Azops.RunAsync(json ? [.. args, "--json"] : args, handler,
            Failing(new AuthenticationFailedException($"AADSTS50076: {Leak}")));
        Assert.Equal(2, run.Exit);
        Assert.Empty(run.Requests);
        var said = json ? run.Out : run.Error;
        Assert.Equal("", json ? run.Error : run.Out);
        Assert.Contains("FAILED: cannot use the cli credential", said);
        Assert.Contains("The sign-in must be repeated (MFA or Conditional Access). (AADSTS50076)", said);
        foreach (var part in Leak.Split(' '))
            Assert.DoesNotContain(part, run.Out + run.Error);
        Assert.DoesNotContain("Conclusion", run.Out);
        Assert.DoesNotContain("azops " + command + " |", run.Out);
    }

    [Fact]
    public async Task NotSignedInIsSaidTheSameWayForAPreviewCommand()
    {
        var run = await Azops.RunAsync(["check", Vm], CheckHandler(),
            Failing(new CredentialUnavailableException(TokenCheck.NotSetUp)));
        Assert.Equal(2, run.Exit);
        Assert.Equal("", run.Out);
        Assert.StartsWith("FAILED: not signed in", run.Error);
        Assert.Empty(run.Requests);
    }

    // conn, check and run take the Azure CLI's current subscription when --subscription is left out.
    [Theory]
    [InlineData(null)]
    [InlineData(Azops.Sub)]
    public async Task ThePreviewSignInWorksWithAndWithoutASubscription(string? subscription)
    {
        var cli = Cli.ForSignIn(subscription, json: false, TimeSpan.FromSeconds(150));
        Assert.Equal((AuthMode.Cli, subscription), (cli.Auth, cli.AuthSubscription));
        using var auth = await Authentication.CreateAsync(cli, CancellationToken.None);
        Assert.IsType<AzureCliCredential>(auth.Credential);
    }

    // The token is asked for at the first read, so input that is refused is refused without a sign-in.
    [Fact]
    public async Task BadInputIsRefusedBeforeAnyTokenRequest()
    {
        var credential = Failing(new AuthenticationFailedException(Leak));
        var run = await Azops.RunAsync(["check", Vm, "--sub", Azops.NetworkSub], CheckHandler(), credential);
        Assert.Equal(2, run.Exit);
        Assert.Empty(credential.Scopes);
        Assert.Empty(run.Requests);
        Assert.DoesNotContain("FAILED:", run.Out + run.Error);
        Assert.Contains("another subscription than the one given with --sub", run.Out);
    }

    // A token failure after data was read fails the command. It is never one unread source.
    [Fact]
    public async Task ALaterTokenFailureIsNotReportedAsAnUnreadSource()
    {
        var failure = new TokenFailure("FAILED: could not get a token", "Network error.", "Check the network.", ExitCode.Failure);
        var context = new TriageContext(new FakeReader(), TriageArgs.Parse(["check", Vm])!, Start, CancellationToken.None);
        var thrown = await Assert.ThrowsAsync<TokenFailureException>(() =>
            context.CaptureAsync<string>(_ => throw new TokenFailureException(failure, beforeData: false)));
        Assert.False(thrown.BeforeData);
        Assert.Equal("A token request failed: could not get a token. Network error. Check the network.",
            Errors.Describe(thrown, AuthMode.Cli));
    }

    // Every Activity Log request of check passes the limit of 50 in 30 seconds: each page, and each retry.
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task CheckSendsAtMostFiftyActivityLogRequestsInThirtySeconds(bool children, bool failOnce)
    {
        var clock = new TestClock(Start);
        var sent = new List<DateTimeOffset>();
        const int pages = 120;
        var failed = !failOnce;
        var handler = CheckHandler(r =>
        {
            lock (sent)
                sent.Add(clock.Now);
            var page = r.Query.Contains("page=", StringComparison.Ordinal) ? int.Parse(r.Query.Split("page=")[1]) : 1;
            // The retry falls inside the first 50 requests, so a limit that skips retries lets 51 through.
            if (!failed && page == 5)
            {
                failed = true;
                return RecordingHandler.Error(HttpStatusCode.ServiceUnavailable, "ServerBusy");
            }
            return RecordingHandler.Ok(page == pages ? """{"value":[]}"""
                : $$"""{"value":[],"nextLink":"https://management.azure.com{{ActivityPath}}?api-version=2015-04-01&page={{page + 1}}"}""");
        });
        var run = await Azops.RunAsync(children ? ["check", Vm, "--children"] : ["check", Vm], handler, clock: clock, retries: 3);
        var expected = pages + (failOnce ? 1 : 0);
        Assert.Equal(0, run.Exit);
        Assert.Equal(expected, sent.Count);
        Assert.Equal(expected, run.Requests.Count(r => r.Path.Equals(ActivityPath, StringComparison.OrdinalIgnoreCase)));
        for (var i = 50; i < sent.Count; i++)
            Assert.True(sent[i] - sent[i - 50] >= TimeSpan.FromSeconds(30), $"request {i + 1} left {sent[i] - sent[i - 50]} after request {i - 49}");
        // More than 100 requests need two waits.
        Assert.Equal(TimeSpan.FromSeconds(60), sent[^1] - sent[0]);
    }

    // A next link off the Activity Log path would not be counted, so it is not followed.
    [Fact]
    public async Task CheckDoesNotFollowAnActivityLogLinkToAnotherPath()
    {
        const string other = $"/subscriptions/{Azops.Sub}/providers/Microsoft.Insights/other/values";
        var run = await Azops.RunAsync(["check", Vm], CheckHandler(_ =>
            RecordingHandler.Ok($$"""{"value":[],"nextLink":"https://management.azure.com{{other}}?api-version=2015-04-01"}""")));
        Assert.Equal(1, run.Exit);
        Assert.Equal("azops check | Partial | Taiwan time (UTC+8)", run.Lines[0]);
        Assert.Contains(run.Lines, l => l.Trim() == "- Activity Log: QueryFailed. Azure returned a pagination link to a different API path.");
        Assert.DoesNotContain(run.Requests, r => r.Path.Equals(other, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(run.Lines, l => l.Contains("No availability or operations problem found with vm-app-01: it exists"));
    }

    // A 202 is not a complete answer and is not polled: a poll on another path would not be counted either.
    [Fact]
    public async Task CheckDoesNotPollAnActivityLogReplyThatIsNotComplete()
    {
        var run = await Azops.RunAsync(["check", Vm], CheckHandler(_ =>
        {
            var reply = RecordingHandler.Reply(HttpStatusCode.Accepted, "");
            reply.Headers.Location = new Uri($"https://management.azure.com/subscriptions/{Azops.Sub}/operationresults/1?api-version=2015-04-01");
            return reply;
        }));
        Assert.Equal(1, run.Exit);
        Assert.Contains(run.Lines, l => l.Trim() == "- Activity Log: QueryFailed. The list request returned HTTP 202 instead of a complete reply.");
        Assert.Single(run.Requests, r => r.Path.Equals(ActivityPath, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(run.Requests, r => r.Path.Contains("operationresults", StringComparison.OrdinalIgnoreCase));
    }

    private static (IAzureReader Azure, RecordingHandler Handler) Reader(Func<Recorded, HttpResponseMessage> respond)
    {
        var handler = new RecordingHandler(respond);
        return (new AzureOperations(new FakeCredential(), new AppHost { Transport = new HttpClientTransport(new HttpClient(handler)), MaxRetries = 0 }), handler);
    }

    // The preview commands and azops arg send the same Resource Graph request and read its pages the same way.
    [Fact]
    public async Task PreviewGraphReadsUseTheSamePagedRequestAsArg()
    {
        var (azure, handler) = Reader(r =>
        {
            var first = !r.Json().GetProperty("options").TryGetProperty("$skipToken", out _);
            var reply = RecordingHandler.Ok(first
                ? """{"totalRecords":7,"data":[{"id":"a"}],"$skipToken":"next-1","resultTruncated":"false"}"""
                : """{"totalRecords":7,"data":[{"id":"b"}],"resultTruncated":"false"}""");
            reply.Headers.Add("x-ms-tenant-subscription-limit-hit", first ? "true" : "false");
            return reply;
        });
        Assert.False(azure.GraphScopeLimited);
        var page = await azure.GraphFirstPageAsync(new("test", "resources | project id"), [], CancellationToken.None);
        Assert.Equal((1, 7L, false, true), (page.Rows.Count, page.TotalRecords, page.Truncated, page.ScopeLimited));
        Assert.True(azure.GraphScopeLimited);

        var rows = await azure.GraphAllAsync(new("test", "resources | project id"), [Azops.Sub], CancellationToken.None);
        Assert.Equal(["a", "b"], rows.Select(r => r["id"].GetString()));
        var all = handler.Requests[^2..];
        Assert.Equal("next-1", all[1].Json().GetProperty("options").GetProperty("$skipToken").GetString());

        var arg = await Azops.RunAsync(["arg", "resources | project id", "--subscription", Azops.Sub, "--json"],
            new RecordingHandler(_ => RecordingHandler.Ok("""{"totalRecords":0,"data":[],"resultTruncated":"false"}""")));
        JsonElement Shape(Recorded r) => r.Json();
        var mine = Shape(all[0]);
        var theirs = Shape(arg.Requests.Single(r => r.Path.EndsWith("/resources", StringComparison.Ordinal)));
        Assert.Equal(theirs.GetProperty("query").GetString(), mine.GetProperty("query").GetString());
        Assert.Equal(theirs.GetProperty("options").GetRawText(), mine.GetProperty("options").GetRawText());
        Assert.Equal(theirs.GetProperty("subscriptions").GetRawText(), mine.GetProperty("subscriptions").GetRawText());
    }

    [Fact]
    public async Task APreviewGraphListThatIsCutShortIsAFailureAndNeverAShorterList()
    {
        var (truncated, _) = Reader(_ => RecordingHandler.Ok("""{"data":[{"id":"a"}],"resultTruncated":"true"}"""));
        await Assert.ThrowsAsync<OperationException>(() => truncated.GraphAllAsync(new("test", "resources"), [], CancellationToken.None));
        var (repeated, _) = Reader(_ => RecordingHandler.Ok("""{"data":[{"id":"a"}],"$skipToken":"same"}"""));
        await Assert.ThrowsAsync<OperationException>(() => repeated.GraphAllAsync(new("test", "resources"), [], CancellationToken.None));
        var (noData, _) = Reader(_ => RecordingHandler.Ok("""{"totalRecords":0}"""));
        await Assert.ThrowsAsync<OperationException>(() => noData.GraphFirstPageAsync(new("test", "resources"), [], CancellationToken.None));
    }

    // An unknown option can be a mistyped secret. No command repeats it, in text or in JSON.
    [Theory]
    [InlineData("whoami")]
    [InlineData("arg")]
    [InlineData("kql")]
    [InlineData("vm-status")]
    [InlineData("runcmd")]
    [InlineData("fw-deny")]
    [InlineData("changes")]
    [InlineData("net-path")]
    [InlineData("conn")]
    [InlineData("check")]
    [InlineData("run")]
    public async Task AnUnknownOptionIsNeverRepeated(string command)
    {
        const string secret = "hunter2Zx9";
        foreach (var option in new[] { $"--token-{secret}", $"--token={secret}", $"-{secret}" })
            foreach (var json in new[] { false, true })
            {
                string[] args = json ? [command, "target", option, "--json"] : [command, "target", option];
                var handler = new RecordingHandler(_ => RecordingHandler.Error(HttpStatusCode.NotFound, "UnexpectedTestRequest"));
                var run = await Azops.RunAsync(args, handler);
                Assert.Equal(2, run.Exit);
                Assert.Empty(run.Requests);
                Assert.DoesNotContain(secret, run.Out + run.Error);
                Assert.Contains("Unknown option for ", run.Out + run.Error);
            }
    }

    [Fact]
    public async Task AnUnknownCommandIsNeverRepeated()
    {
        var run = await Azops.RunAsync(["hunter2Zx9", "--subscription", Azops.Sub],
            new RecordingHandler(_ => RecordingHandler.Error(HttpStatusCode.NotFound, "UnexpectedTestRequest")));
        Assert.Equal(2, run.Exit);
        Assert.Equal("azops: Unknown command. See azops --help.", run.Error.TrimEnd());
    }

    [Fact]
    public void HelpKeepsThePreviewCommandsInTheirOwnReadOnlyGroup()
    {
        var lines = Cli.Help.Split('\n').Select(l => l.TrimEnd('\r')).ToArray();
        var preview = Array.FindIndex(lines, l => l.Trim() == "Read-only preview commands (no profile needed):");
        var guest = Array.FindIndex(lines, l => l.Trim() == "Commands that run inside a VM:");
        Assert.True(preview > 0 && preview < guest);
        Assert.Equal("conn | check | run   see azops conn --help", lines[preview + 1].Trim());
        Assert.Equal("", lines[preview + 2].Trim());
        Assert.DoesNotContain(lines[(guest + 1)..], l => l.TrimStart().StartsWith("conn", StringComparison.Ordinal));
    }
}

public partial class TriageTests
{
    // The rule of azops changes: authorization.scope does not name the resource of a record.
    [Fact]
    public void CheckCountsAnActivityRecordWithoutAResourceIdAndDoesNotGuessFromItsScope()
    {
        var activity = $$"""
            [{"eventTimestamp":"2026-12-05T03:00:00Z","authorization":{"scope":"{{VmId}}"},"operationId":"op-1",
              "operationName":{"value":"Microsoft.Compute/virtualMachines/write"},"status":{"value":"Failed"} }]
            """;
        var report = ResourceCheck.Evaluate(Check(activity: activity), false);
        var details = (CheckDetails)report.Details!;
        Assert.Equal("NoIssueFound (partial coverage)", report.Verdict);
        Assert.Equal(TriageReport.Partial, report.Status);
        Assert.Equal(1, report.ExitCode);
        Assert.Equal(0, details.ActivityOperations);
        Assert.Equal(0, details.FailedOperations);
        Assert.Equal(1, details.ActivityRecordsWithoutResourceId);
        Assert.Contains(report.Unknown, u => u.StartsWith("1 Activity Log record(s) have no resource ID, so it is not known whether they belong to this resource", StringComparison.Ordinal));
        Assert.DoesNotContain("every source needed to judge health was read", report.Answer);
        Assert.Contains("\"activityRecordsWithoutResourceId\":1", TriageOutput.Json(report));

        var clean = ResourceCheck.Evaluate(Check(activity: Activity("Succeeded")), false);
        Assert.Equal(TriageReport.Complete, clean.Status);
        Assert.Null(((CheckDetails)clean.Details!).ActivityRecordsWithoutResourceId);
        Assert.DoesNotContain("activityRecordsWithoutResourceId", TriageOutput.Json(clean));
    }
}
