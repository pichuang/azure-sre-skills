using System.Net;
using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure.Core;
using Azure.Core.Pipeline;

namespace AzOps.Tests;

// Round 2 review: an event that cannot be tied to a resource, a reply that is not a complete 200,
// and requests sent at the same time must not turn into "not found", "zero" or more than 50 in 30 seconds.
public class FixesReviewRound2Tests
{
    private const string Group = $"/subscriptions/{Azops.Sub}/resourceGroups/rg-example";
    private const string Id = $"{Group}/providers/Microsoft.Network/firewallPolicies/policy-example";
    private const string Child = Id + "/ruleCollectionGroups/group-example";
    private const string Delete = "Microsoft.Network/firewallPolicies/delete";
    private const string Write = "Microsoft.Network/firewallPolicies/ruleCollectionGroups/write";
    private const string ProviderPath = $"/subscriptions/{Azops.Sub}/providers/Microsoft.Network";
    private const string ActivityPath = $"/subscriptions/{Azops.Sub}/providers/Microsoft.Insights/eventtypes/management/values";
    private const string GraphPath = "/providers/Microsoft.ResourceGraph/resources";
    private const string Versions = """{"resourceTypes":[{"resourceType":"firewallPolicies","apiVersions":["2024-05-01"]}]}""";
    private const string Oid = "00000000-0000-0000-0000-0000000000c1";
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-12-20T00:00:00Z");

    private sealed class Arm
    {
        public Func<Recorded, HttpResponseMessage> Provider { get; init; } = _ => RecordingHandler.Ok(Versions);
        public Func<Recorded, HttpResponseMessage> Resource { get; init; } = _ => RecordingHandler.Ok(JsonSerializer.Serialize(new { id = Id }));
        public Func<Recorded, HttpResponseMessage> Activity { get; init; } = _ => Events();
        public Func<Recorded, HttpResponseMessage> Graph { get; init; } = _ => RecordingHandler.Ok("""{"data":[{"total":0}]}""");
        public Func<Recorded, HttpResponseMessage> Other { get; init; } = _ => RecordingHandler.Error(HttpStatusCode.NotFound, "UnexpectedTestRequest");

        public RecordingHandler Handler() => new(r =>
            r.Path.Equals(ProviderPath, StringComparison.OrdinalIgnoreCase) ? Provider(r) :
            r.Path.Equals(Id, StringComparison.OrdinalIgnoreCase) ? Resource(r) :
            r.Path.Equals(ActivityPath, StringComparison.OrdinalIgnoreCase) ? Activity(r) :
            r.Path == GraphPath ? Graph(r) : Other(r));
    }

    private static HttpResponseMessage Missing(Recorded _) => RecordingHandler.Error(HttpStatusCode.NotFound, "ResourceNotFound");
    private static HttpResponseMessage Events(params object[] events) => RecordingHandler.Ok(JsonSerializer.Serialize(new { value = events }));
    private static HttpResponseMessage Partial(string body) => RecordingHandler.Reply(HttpStatusCode.PartialContent, body);
    private static HttpResponseMessage Accepted(string location)
    {
        var reply = RecordingHandler.Reply(HttpStatusCode.Accepted, "{}");
        reply.Headers.Location = new Uri(location);
        reply.Headers.Add("Retry-After", "1");
        return reply;
    }

    // Every field can be left out (null) or given any text, blank included.
    private static Dictionary<string, object?> Event(string? id, string? operation, string? status, string time = "2026-12-19T10:00:00Z",
        string? scope = null, string? uri = null)
    {
        var row = new Dictionary<string, object?>
        {
            ["eventTimestamp"] = time, ["caller"] = "operator@example.com", ["correlationId"] = "c-" + time,
            ["eventDataId"] = Guid.NewGuid().ToString()
        };
        if (id is not null)
            row["resourceId"] = id;
        if (uri is not null)
            row["resourceUri"] = uri;
        if (operation is not null)
            row["operationName"] = new { value = operation };
        if (status is not null)
            row["status"] = new { value = status };
        if (scope is not null)
            row["authorization"] = new { scope };
        return row;
    }

    private static bool IsActivity(Recorded r) => r.Path.Equals(ActivityPath, StringComparison.OrdinalIgnoreCase);
    private static bool IsTarget(Recorded r) => r.Path.Equals(Id, StringComparison.OrdinalIgnoreCase);
    private static int DaysBack(Recorded r) =>
        (int)(Now - DateTimeOffset.Parse(Regex.Match(r.Query, "eventTimestamp ge '([^']+)'").Groups[1].Value)).TotalDays;
    private static string Line(RunOutput run, string start) => Assert.Single(run.Lines, l => l.StartsWith(start, StringComparison.Ordinal));
    private static void NoVerdict(RunOutput run) => Assert.DoesNotContain(run.Lines, l =>
        l.StartsWith("NotFound:", StringComparison.Ordinal) || l.StartsWith("Deleted:", StringComparison.Ordinal) ||
        l.StartsWith("Activity Log operations: 0", StringComparison.Ordinal));
    private static void IsUnknown(RunOutput run)
    {
        Assert.True(run.Exit == 1, $"exit {run.Exit}\n{run.Error}{run.Out}");
        Assert.StartsWith("Unknown: ", run.Lines[0]);
        NoVerdict(run);
    }

    // Must fix 1: an event belongs to a resource only by its own resourceId or resourceUri.
    [Theory]
    [InlineData(Group)]  // the scope of the permission check: the resource group
    [InlineData(Id)]     // the same, when it happens to equal the target
    [InlineData(null)]
    public async Task EventWithoutAResourceIdIsNotDroppedOrCountedByItsAuthorizationScope(string? scope)
    {
        foreach (var children in new[] { true, false })
        {
            var run = await Azops.RunAsync(["changes", Id, "--days", "1", .. children ? new[] { "--include-children" } : []],
                new Arm { Activity = _ => Events(Event(null, Write, "Succeeded", scope: scope)) }.Handler(), clock: new TestClock(Now));
            Assert.True(run.Exit == 1, $"children {children}: exit {run.Exit}\n{run.Out}");
            Line(run, "Activity Log operations: Unknown;");
            Assert.Contains(run.Lines, l => l.StartsWith("[Incomplete] Activity Log:", StringComparison.Ordinal) && l.Contains("no resource ID"));
        }
    }

    [Theory]
    [InlineData(" ", null)]
    [InlineData("", null)]
    [InlineData(null, "  ")]
    public async Task BlankResourceIdOnAnOlderDayIsCountedAndTheOtherDaysAreKept(string? id, string? uri)
    {
        var run = await Azops.RunAsync(["changes", Id, "--include-children", "--days", "2"], new Arm
        {
            Activity = r => DaysBack(r) == 1 ? Events(Event(Child, Write, "Succeeded"))
                : Events(Event(id, Write, "Succeeded", "2026-12-18T10:00:00Z", Group, uri))
        }.Handler(), clock: new TestClock(Now));
        Assert.Equal(1, run.Exit);
        // Round 3 ruling: the record is counted, and the day it is on is kept and read past.
        Line(run, "Activity Log operations: 1 (partial)");
        Line(run, "1 more record has no resource ID, so it is not known whether it belongs to this resource.");
        Assert.DoesNotContain(run.Lines, l => l.StartsWith("Suggested shorter window", StringComparison.Ordinal));
    }

    // Guard: resourceUri still names the resource when resourceId is blank or missing.
    [Theory]
    [InlineData(null)]
    [InlineData(" ")]
    public async Task ResourceUriNamesTheResourceWhenResourceIdIsBlank(string? id)
    {
        var run = await Azops.RunAsync(["changes", Id, "--include-children", "--days", "1"],
            new Arm { Activity = _ => Events(Event(id, Write, "Succeeded", uri: Child)) }.Handler(), clock: new TestClock(Now));
        Assert.Equal(0, run.Exit);
        Line(run, "Activity Log operations: 1;");
    }

    public static TheoryData<string, string?, string?, string?, string?> DeleteRowsThatCannotBeJudged => new()
    {
        { "blank status", Id, null, Delete, "" },
        { "status of spaces", Id, null, Delete, "  " },
        { "blank operation", Id, null, " ", "Succeeded" },
        { "resource ID of spaces", " ", null, Delete, "Succeeded" },
        { "empty resource ID", "", null, Delete, "Succeeded" },
        { "only an authorization scope", null, null, Delete, "Succeeded" },
        { "resource URI of spaces", null, " ", Delete, "Succeeded" }
    };

    [Theory, MemberData(nameof(DeleteRowsThatCannotBeJudged))]
    public async Task DeletionSearchRowWithBlankEvidenceIsUnknown(string what, string? id, string? uri, string? operation, string? status)
    {
        var run = await Azops.RunAsync(["changes", Id], new Arm
            { Resource = Missing, Activity = _ => Events(Event(id, operation, status, scope: Id, uri: uri)) }.Handler());
        Assert.True(run.Exit == 1, $"{what}: exit {run.Exit}\n{run.Out}");
        IsUnknown(run);
    }

    // Must fix 2: only a complete 200 is a reply. 206 and 202 are not, and a Location is not followed.
    [Theory]
    [InlineData(206, Versions)]
    [InlineData(203, Versions)]
    [InlineData(204, "")]
    public async Task ProviderReplyThatIsNotACompleteOkIsUnknown(int status, string body)
    {
        var run = await Azops.RunAsync(["changes", Id], new Arm { Provider = _ => RecordingHandler.Reply((HttpStatusCode)status, body) }.Handler());
        IsUnknown(run);
        Assert.Contains($"HTTP {status}", run.Lines[0]);
        Assert.DoesNotContain(run.Requests, IsTarget);
        Assert.DoesNotContain(run.Requests, IsActivity);
    }

    [Theory]
    [InlineData(206, "{}")]
    [InlineData(203, "{}")]
    [InlineData(204, "")]
    public async Task TargetReplyThatIsNotACompleteOkIsUnknown(int status, string body)
    {
        var run = await Azops.RunAsync(["changes", Id], new Arm { Resource = _ => RecordingHandler.Reply((HttpStatusCode)status, body) }.Handler());
        IsUnknown(run);
        Assert.Contains($"HTTP {status}", run.Lines[0]);
        Assert.DoesNotContain(run.Requests, IsActivity);
    }

    [Fact]
    public async Task PartialContentFromTheDeletionSearchIsUnknown()
    {
        IsUnknown(await Azops.RunAsync(["changes", Id], new Arm { Resource = Missing, Activity = _ => Partial("""{"value":[]}""") }.Handler()));
    }

    [Fact]
    public async Task PartialContentOnALaterPageOfTheDeletionSearchIsUnknown()
    {
        var run = await Azops.RunAsync(["changes", Id], new Arm
        {
            Resource = Missing,
            Activity = r => r.Query.Contains("$skiptoken=2") ? Partial("""{"value":[]}""") : RecordingHandler.Ok(JsonSerializer.Serialize(new
                { value = Array.Empty<object>(), nextLink = $"https://management.azure.com{ActivityPath}?api-version=2015-04-01&$skiptoken=2" }))
        }.Handler());
        IsUnknown(run);
    }

    [Theory]
    [InlineData("/other")]
    [InlineData(ActivityPath)]
    public async Task AcceptedReplyFromTheDeletionSearchIsNotFinishedAndItsLocationIsNotFollowed(string path)
    {
        var polls = 0;
        var run = await Azops.RunAsync(["changes", Id], new Arm
        {
            Resource = Missing,
            Activity = r => r.Query.Contains("poll=1") ? Count(ref polls) : Accepted($"https://management.azure.com{path}?poll=1"),
            Other = _ => Count(ref polls)
        }.Handler());
        IsUnknown(run);
        Assert.Equal(0, polls);
        Assert.Single(run.Requests, IsActivity);

        static HttpResponseMessage Count(ref int polls)
        {
            polls++;
            return RecordingHandler.Ok("""{"value":[]}""");
        }
    }

    [Theory]
    [InlineData(206)]
    [InlineData(202)]
    public async Task WindowQueryThatIsNotACompleteOkIsNotZeroOperations(int status)
    {
        HttpResponseMessage Reply() => status == 202 ? Accepted("https://management.azure.com/other")
            : Partial("""{"value":[]}""");
        var whole = await Azops.RunAsync(["changes", Id], new Arm
            { Activity = _ => Reply(), Other = _ => RecordingHandler.Ok("""{"value":[]}""") }.Handler());
        Assert.Equal(1, whole.Exit);
        Line(whole, "Activity Log operations: Unknown;");
        Assert.DoesNotContain(whole.Requests, r => r.Path == "/other");

        var daily = await Azops.RunAsync(["changes", Id, "--include-children", "--days", "2"], new Arm
        {
            Activity = r => DaysBack(r) == 1 ? Events(Event(Child, Write, "Succeeded")) : Reply(),
            Other = _ => RecordingHandler.Ok("""{"value":[]}""")
        }.Handler(), clock: new TestClock(Now));
        Assert.Equal(1, daily.Exit);
        Line(daily, "Activity Log operations: 1 (partial)");
        Assert.DoesNotContain(daily.Requests, r => r.Path == "/other");
    }

    // Guard: the change count already takes only a 200.
    [Fact]
    public async Task PartialContentFromTheChangeCountIsNotACount()
    {
        var run = await Azops.RunAsync(["changes", Id], new Arm { Graph = _ => Partial("""{"data":[{"total":0}]}""") }.Handler());
        Assert.Equal(1, run.Exit);
        Line(run, "Activity Log operations: 0; Resource Graph resourcechanges: Unknown");
    }

    [Fact]
    public async Task PartialContentFromTheDirectoryLookupGivesNoNames()
    {
        var run = await Azops.RunAsync(["changes", Id], new Arm
        {
            Activity = _ => Events(new Dictionary<string, object?>(Event(Id, "Microsoft.Network/firewallPolicies/write", "Succeeded"))
            {
                ["caller"] = Oid,
                ["claims"] = new Dictionary<string, string> { ["http://schemas.microsoft.com/identity/claims/objectidentifier"] = Oid }
            }),
            Other = _ => Partial(JsonSerializer.Serialize(new { value = new[] { new { id = Oid, displayName = "Half A Reply" } } }))
        }.Handler());
        Assert.Equal(0, run.Exit);
        Assert.DoesNotContain("Half A Reply", run.Out);
        Assert.Contains(run.Lines, l => l.StartsWith("[Note] Caller directory name:", StringComparison.Ordinal) && l.Contains("HTTP 206"));
    }

    // API versions that are not text.
    [Theory]
    [InlineData("""{"apiVersions":[42]}""")]
    [InlineData("""{"apiVersions":[" "]}""")]
    [InlineData("""{"apiVersions":["2024-05-01",42]}""")]
    [InlineData("""{"apiVersions":["2024-05-01",""]}""")]
    [InlineData("""{"apiVersions":"2024-05-01"}""")]
    [InlineData("""{"apiVersions":"2024-05-01","defaultApiVersion":"2024-05-01"}""")]
    [InlineData("""{"apiVersions":[],"defaultApiVersion":" "}""")]
    [InlineData("""{"apiVersions":["2024-05-01"],"defaultApiVersion":42}""")]
    public async Task ApiVersionListThatIsNotAllTextIsUnknownAndNothingIsThrown(string fields)
    {
        var body = $$"""{"resourceTypes":[{"resourceType":"firewallPolicies",{{fields[1..^1]}}}]}""";
        var run = await Azops.RunAsync(["changes", Id], new Arm { Provider = _ => RecordingHandler.Ok(body) }.Handler());
        IsUnknown(run);
        Assert.Contains("API version", run.Lines[0]);
        Assert.DoesNotContain(run.Requests, IsTarget);
    }

    // Must fix 3: requests sent at the same time. The clock, the delay and the transport share one lock,
    // so the time a request is recorded at is the time it was sent.
    [Fact]
    public async Task NoThirtySecondSpanHoldsMoreThanFiftyRequestsSentAtTheSameTime()
    {
        var uri = new Uri($"https://management.azure.com{ActivityPath}?api-version=2015-04-01");
        for (var round = 0; round < 100; round++)
        {
            var clock = new TestClock(Now);
            var times = new List<DateTimeOffset>();
            var operations = new AzureOperations(new FakeCredential(), new AppHost
            {
                MaxRetries = 0,
                Elapsed = () => { lock (times) return clock.Now - DateTimeOffset.UnixEpoch; },
                Delay = (time, ct) => { lock (times) return clock.Delay(time, ct); },
                Transport = new HttpClientTransport(new HttpClient(new RecordingHandler(_ =>
                {
                    lock (times) times.Add(clock.Now);
                    return RecordingHandler.Ok("{}");
                })))
            });
            var pipeline = (HttpPipeline)typeof(AzureOperations).GetField("management", BindingFlags.NonPublic | BindingFlags.Instance)!
                .GetValue(operations)!;
            async Task SendAsync()
            {
                using var message = pipeline.CreateMessage();
                message.Request.Method = RequestMethod.Get;
                message.Request.Uri.Reset(uri);
                await pipeline.SendAsync(message, default);
            }
            await Task.WhenAll(Enumerable.Range(0, 151).Select(_ => Task.Run(SendAsync))).WaitAsync(TimeSpan.FromSeconds(30));
            Assert.Equal(151, times.Count);
            var most = times.Max(t => times.Count(s => s >= t && s < t.AddSeconds(30)));
            Assert.True(most <= 50, $"Round {round}: {most} requests were sent within one 30-second span.");
        }
    }

    // M31: part of a log result is not a result.
    [Fact]
    public void LogRowsAreTakenOnlyFromACompleteResult()
    {
        var row = new Dictionary<string, object?> { ["Count"] = 1L };
        QueryTable[] tables = [new("PrimaryResult", ["Count"], [row])];
        Assert.Same(row, Assert.Single(AzureOperations.CompleteRows(new(tables, false, null))));
        var partial = Assert.Throws<OperationException>(() => AzureOperations.CompleteRows(new(tables, true, "Log Analytics returned partial data (PartialError).")));
        Assert.Contains("partial data", partial.Message);
        Assert.Throws<OperationException>(() => AzureOperations.CompleteRows(new(tables, true, null)));
        Assert.Throws<OperationException>(() => AzureOperations.CompleteRows(new([], false, null)));
    }
}
