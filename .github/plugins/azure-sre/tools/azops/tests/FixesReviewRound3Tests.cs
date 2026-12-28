using System.Net;
using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure.Core;
using Azure.Core.Pipeline;

namespace AzOps.Tests;

// Round 3 review: a record without a resource ID is counted and reported, not guessed at and not a reason
// to drop the records around it; and a request is counted at a time that is never earlier than its send.
public class FixesReviewRound3Tests
{
    private const string Group = $"/subscriptions/{Azops.Sub}/resourceGroups/rg-example";
    private const string Id = $"{Group}/providers/Microsoft.Network/firewallPolicies/policy-example";
    private const string Child = Id + "/ruleCollectionGroups/group-example";
    private const string Delete = "Microsoft.Network/firewallPolicies/delete";
    private const string Write = "Microsoft.Network/firewallPolicies/ruleCollectionGroups/write";
    private const string ProviderPath = $"/subscriptions/{Azops.Sub}/providers/Microsoft.Network";
    private const string ActivityPath = $"/subscriptions/{Azops.Sub}/providers/Microsoft.Insights/eventtypes/management/values";
    private const string Versions = """{"resourceTypes":[{"resourceType":"firewallPolicies","apiVersions":["2024-05-01"]}]}""";
    private const string OneWithoutId = "1 more record has no resource ID, so it is not known whether it belongs to this resource.";
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-12-20T00:00:00Z");
    private static readonly Uri ActivityUri = new($"https://management.azure.com{ActivityPath}?api-version=2015-04-01");

    private static RecordingHandler Arm(Func<Recorded, HttpResponseMessage> activity, bool found = true) => new(r =>
        r.Path.Equals(ProviderPath, StringComparison.OrdinalIgnoreCase) ? RecordingHandler.Ok(Versions) :
        r.Path.Equals(Id, StringComparison.OrdinalIgnoreCase)
            ? found ? RecordingHandler.Ok("{}") : RecordingHandler.Error(HttpStatusCode.NotFound, "ResourceNotFound") :
        r.Path.Equals(ActivityPath, StringComparison.OrdinalIgnoreCase) ? activity(r) : RecordingHandler.Ok("""{"data":[{"total":0}]}"""));

    private static HttpResponseMessage Events(params object[] events) => RecordingHandler.Ok(JsonSerializer.Serialize(new { value = events }));

    // The field shape of the documented reply that has no resourceId: an event id that starts with a resource,
    // a resource group name and the scope of the permission check. `owner` is what those point at.
    private static Dictionary<string, object?> NoId(string owner, string operation = Write, string status = "Succeeded",
        string time = "2026-12-19T10:00:00Z") => new()
    {
        ["id"] = $"{owner}/events/{Guid.NewGuid()}/ticks/639022140000000000", ["resourceGroupName"] = "rg-example",
        ["authorization"] = new { scope = owner }, ["operationName"] = new { value = operation }, ["status"] = new { value = status },
        ["eventTimestamp"] = time, ["eventDataId"] = Guid.NewGuid().ToString(), ["correlationId"] = Guid.NewGuid().ToString()
    };

    private static Dictionary<string, object?> WithId(string id, string operation = Write, string status = "Succeeded",
        string time = "2026-12-19T10:00:00Z") => new(NoId(id, operation, status, time)) { ["resourceId"] = id, ["caller"] = "operator@example.com" };

    private static bool IsActivity(Recorded r) => r.Path.Equals(ActivityPath, StringComparison.OrdinalIgnoreCase);
    private static int DaysBack(Recorded r) =>
        (int)(Now - DateTimeOffset.Parse(Regex.Match(r.Query, "eventTimestamp ge '([^']+)'").Groups[1].Value)).TotalDays;
    private static string Line(RunOutput run, string start) => Assert.Single(run.Lines, l => l.StartsWith(start, StringComparison.Ordinal));
    private static void SaysNoZero(RunOutput run) => Assert.DoesNotContain(run.Lines, l =>
        l.StartsWith("Activity Log operations: 0", StringComparison.Ordinal) || l.StartsWith("NotFound:", StringComparison.Ordinal));

    // Must fix 1, day by day: the days around such a record are kept, and reading goes on to the older days.
    [Fact]
    public async Task RecordsWithoutAResourceIdAreCountedAndTheOthersAreKeptOnEveryDay()
    {
        HttpResponseMessage Day(Recorded r) => DaysBack(r) switch
        {
            1 => Events(WithId(Child, time: "2026-12-19T10:00:00Z"), NoId(Id)),
            2 => Events(WithId(Id, "Microsoft.Network/firewallPolicies/write", time: "2026-12-18T10:00:00Z")),
            _ => Events(NoId(Group, time: "2026-12-17T10:00:00Z"))
        };
        var run = await Azops.RunAsync(["changes", Id, "--include-children", "--days", "3"], Arm(Day), clock: new TestClock(Now));
        Assert.Equal(1, run.Exit);
        Assert.Equal(3, run.Requests.Count(IsActivity));
        Line(run, "Activity Log operations: 2 (partial);");
        Line(run, "2 more records have no resource ID, so it is not known whether they belong to this resource.");
        Assert.Contains(run.Lines, l => l.StartsWith("[Incomplete] Activity Log: 2 more records have no resource ID", StringComparison.Ordinal));
        // Every day was read, so there is no shorter window to suggest.
        Assert.DoesNotContain(run.Lines, l => l.StartsWith("Suggested shorter window", StringComparison.Ordinal) ||
            l.StartsWith("Asked for --days", StringComparison.Ordinal));

        var json = await Azops.RunAsync(["changes", Id, "--include-children", "--days", "3", "--json"], Arm(Day), clock: new TestClock(Now));
        Assert.Equal(1, json.Exit);
        var result = json.Json().GetProperty("result");
        Assert.Equal(2, result.GetProperty("unattributedRecords").GetInt32());
        Assert.Equal(2, result.GetProperty("operations").GetArrayLength());
        Assert.Contains(json.Json().GetProperty("issues").EnumerateArray(), i => i.GetProperty("incomplete").GetBoolean() &&
            i.GetProperty("item").GetString() == "Activity Log" && i.GetProperty("error").GetString()!.Contains("no resource ID"));
    }

    // With nothing attributable, the answer is not "0 operations".
    [Theory]
    [InlineData(true, Group)]
    [InlineData(true, Id)]   // the scope and the event id name the target itself: still not taken as its record
    [InlineData(false, Id)]
    [InlineData(false, Group)]
    public async Task OnlyRecordsWithoutAResourceIdIsNotZeroOperations(bool children, string owner)
    {
        string[] args = ["changes", Id, "--days", "3", .. children ? new[] { "--include-children" } : []];
        var run = await Azops.RunAsync(args, Arm(r => !children || DaysBack(r) == 2 ? Events(NoId(owner)) : Events()), clock: new TestClock(Now));
        Assert.Equal(1, run.Exit);
        Assert.Equal(children ? 3 : 1, run.Requests.Count(IsActivity));
        Line(run, "Activity Log operations: Unknown;");
        Line(run, OneWithoutId);
        SaysNoZero(run);
        Assert.DoesNotContain(run.Lines, l => l.Contains("newest 0 of", StringComparison.Ordinal));

        var json = await Azops.RunAsync([.. args, "--json"], Arm(r => !children || DaysBack(r) == 2 ? Events(NoId(owner)) : Events()),
            clock: new TestClock(Now));
        Assert.Equal(1, json.Exit);
        var result = json.Json().GetProperty("result");
        Assert.Equal(1, result.GetProperty("unattributedRecords").GetInt32());
        Assert.Equal(JsonValueKind.Null, result.GetProperty("operations").ValueKind);
    }

    // The same record returned by two days, on their shared boundary, is one record.
    [Fact]
    public async Task RecordWithoutAResourceIdOnADayBoundaryIsCountedOnce()
    {
        var row = NoId(Id, time: "2026-12-19T00:00:00Z");
        var run = await Azops.RunAsync(["changes", Id, "--include-children", "--days", "2"], Arm(_ => Events(row)), clock: new TestClock(Now));
        Assert.Equal(1, run.Exit);
        Line(run, OneWithoutId);
    }

    // Guard: a run where every record has its ID says so in JSON and prints no such line.
    [Fact]
    public async Task EveryRecordWithAResourceIdGivesACountOfZeroUnattributed()
    {
        var run = await Azops.RunAsync(["changes", Id, "--json"], Arm(_ => Events(WithId(Id))));
        Assert.Equal(0, run.Exit);
        Assert.Equal(0, run.Json().GetProperty("result").GetProperty("unattributedRecords").GetInt32());
        var text = await Azops.RunAsync(["changes", Id], Arm(_ => Events(WithId(Id))));
        Assert.DoesNotContain("no resource ID", text.Out);
        Line(text, "Activity Log operations: 1;");
    }

    // Deletion search: a complete delete of this ID is still the answer.
    [Fact]
    public async Task CompleteDeleteIsReportedAlthoughAnotherRecordHasNoResourceId()
    {
        var run = await Azops.RunAsync(["changes", Id], Arm(r => DaysBack(r) == 90
            ? Events(NoId(Id, Delete), WithId(Id, Delete)) : Events(WithId(Id, Delete)), found: false), clock: new TestClock(Now));
        Assert.StartsWith($"Deleted: {Delete} by operator@example.com at ", run.Lines[0]);
        Assert.Equal(0, run.Exit);
    }

    // Without one, a record that cannot be attributed could be the delete: not NotFound.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeletionSearchWithARecordWithoutAResourceIdAndNoCompleteDeleteIsUnknown(bool otherRecord)
    {
        HttpResponseMessage Search(Recorded _) => otherRecord
            ? Events(NoId(Id, Delete), WithId(Id, "Microsoft.Network/firewallPolicies/write")) : Events(NoId(Id, Delete));
        var run = await Azops.RunAsync(["changes", Id], Arm(Search, found: false), clock: new TestClock(Now));
        Assert.Equal(1, run.Exit);
        Assert.StartsWith("Unknown: ", run.Lines[0]);
        Assert.Contains("1 record of the search has no resource ID", run.Lines[0]);
        Assert.Single(run.Requests, IsActivity);
        SaysNoZero(run);
        Assert.DoesNotContain(run.Lines, l => l.StartsWith("Deleted:", StringComparison.Ordinal));

        var json = await Azops.RunAsync(["changes", Id, "--json"], Arm(Search, found: false), clock: new TestClock(Now));
        Assert.Equal(1, json.Exit);
        Assert.Equal("Unknown", json.Json().GetProperty("result").GetProperty("status").GetString());
        Assert.Equal(1, json.Json().GetProperty("result").GetProperty("unattributedRecords").GetInt32());
    }

    // Must fix 2.
    private static HttpPipeline Pipeline(TestClock clock, HttpPipelineTransport transport) =>
        (HttpPipeline)typeof(AzureOperations).GetField("management", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(
            new AzureOperations(new FakeCredential(), new AppHost
            {
                MaxRetries = 0, Elapsed = () => clock.Now - DateTimeOffset.UnixEpoch, Delay = clock.Delay, Transport = transport
            }))!;

    private static async Task SendAsync(HttpPipeline pipeline)
    {
        using var message = pipeline.CreateMessage();
        message.Request.Method = RequestMethod.Get;
        message.Request.Uri.Reset(ActivityUri);
        await pipeline.SendAsync(message, default).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
    }

    // Time passes between the gate reading the clock and the request leaving: a paused thread, or work in the transport.
    [Theory]
    [InlineData(false)]  // before the first send only
    [InlineData(true)]   // before every send
    public async Task TimeThatPassesBetweenTheSlotAndTheSendDoesNotLetFiftyOneIntoThirtySeconds(bool every)
    {
        var clock = new TestClock(Now);
        var starts = new List<DateTimeOffset>();
        var pipeline = Pipeline(clock, new HttpClientTransport(new HttpClient(new RecordingHandler(_ =>
        {
            if (every || starts.Count == 0)
                clock.Advance(TimeSpan.FromMilliseconds(50));
            starts.Add(clock.Now);
            return RecordingHandler.Ok("{}");
        }))));
        for (var i = 0; i < 120; i++)
            await SendAsync(pipeline);
        Assert.Equal(120, starts.Count);
        for (var i = 0; i + 50 < starts.Count; i++)
            Assert.True(starts[i + 50] - starts[i] >= TimeSpan.FromSeconds(30), $"Requests {i} to {i + 50} were sent within {starts[i + 50] - starts[i]}.");
    }

    private sealed class ThrowFirst(HttpPipelineTransport inner, TestClock clock) : HttpPipelineTransport
    {
        private int calls;
        public override Request CreateRequest() => inner.CreateRequest();
        public override void Process(HttpMessage message) => throw new NotSupportedException();
        public override ValueTask ProcessAsync(HttpMessage message)
        {
            if (Interlocked.Increment(ref calls) > 1)
                return inner.ProcessAsync(message);
            // The request may have left before the failure, so its slot must be counted, at this later time.
            clock.Advance(TimeSpan.FromMilliseconds(50));
            throw new InvalidOperationException("synthetic failure while sending");
        }
    }

    // The next step of the pipeline, called by the gate directly, so that it can throw before it returns a task.
    private sealed class NextStep(TestClock clock, List<DateTimeOffset> starts) : HttpPipelinePolicy
    {
        private int calls;
        public override void Process(HttpMessage message, ReadOnlyMemory<HttpPipelinePolicy> pipeline) => throw new NotSupportedException();
        public override ValueTask ProcessAsync(HttpMessage message, ReadOnlyMemory<HttpPipelinePolicy> pipeline)
        {
            if (Interlocked.Increment(ref calls) == 1)
            {
                clock.Advance(TimeSpan.FromMilliseconds(50));
                throw new InvalidOperationException("synthetic failure before a task exists");
            }
            starts.Add(clock.Now);
            return ValueTask.CompletedTask;
        }
    }

    [Fact]
    public async Task SendThatThrowsBeforeItReturnsATaskStillUsesItsSlot()
    {
        var clock = new TestClock(Now);
        var starts = new List<DateTimeOffset>();
        var gate = new AzureOperations.ActivityLogGate(() => clock.Now - DateTimeOffset.UnixEpoch, clock.Delay);
        HttpPipelinePolicy[] rest = [new NextStep(clock, starts)];
        using var transport = new HttpClientTransport(new HttpClient(new RecordingHandler(_ => RecordingHandler.Ok("{}"))));
        async Task PassAsync()
        {
            using var message = new HttpMessage(transport.CreateRequest(), new ResponseClassifier());
            message.Request.Method = RequestMethod.Get;
            message.Request.Uri.Reset(ActivityUri);
            await gate.ProcessAsync(message, rest).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        }
        await Assert.ThrowsAsync<InvalidOperationException>(PassAsync);
        var failedAt = clock.Now;
        for (var i = 0; i < 50; i++)
            await PassAsync();
        Assert.Equal(failedAt, starts[48]);
        Assert.True(starts[49] - failedAt >= TimeSpan.FromSeconds(30), $"The 51st attempt was sent {starts[49] - failedAt} after the first.");
    }

    [Fact]
    public async Task SendThatFailsAtOnceStillUsesItsSlotAndTheGateGoesOn()
    {
        var clock = new TestClock(Now);
        var starts = new List<DateTimeOffset>();
        var pipeline = Pipeline(clock, new ThrowFirst(new HttpClientTransport(new HttpClient(new RecordingHandler(_ =>
        {
            starts.Add(clock.Now);
            return RecordingHandler.Ok("{}");
        }))), clock));
        await Assert.ThrowsAsync<InvalidOperationException>(() => SendAsync(pipeline));
        var failedAt = clock.Now;
        for (var i = 0; i < 50; i++)
            await SendAsync(pipeline);
        // The failed attempt and 49 sends fill the span; the 50th send waits until the failed one is 30 seconds old.
        Assert.Equal(failedAt, starts[48]);
        Assert.True(starts[49] - failedAt >= TimeSpan.FromSeconds(30), $"The 51st attempt was sent {starts[49] - failedAt} after the first.");
    }
}
