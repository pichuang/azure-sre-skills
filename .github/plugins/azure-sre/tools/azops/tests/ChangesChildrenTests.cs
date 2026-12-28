using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzOps.Tests;

// MF item 3: `changes --include-children` reads the Activity Log in one-day pieces and keeps what it read.
public class ChangesChildrenTests
{
    private const string Id = $"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers/Microsoft.Network/firewallPolicies/policy-example";
    private const string Child = Id + "/ruleCollectionGroups/group-example";
    private const string Write = "Microsoft.Network/firewallPolicies/ruleCollectionGroups/write";
    private const string ActivityPath = $"/subscriptions/{Azops.Sub}/providers/Microsoft.Insights/eventtypes/management/values";
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-12-20T00:00:00Z");

    private static object Event(string id, string status, string time, string correlation, string? eventDataId = null) => new
    {
        eventTimestamp = time, resourceId = id, caller = "operator@example.com", correlationId = correlation, operationId = correlation,
        eventDataId = eventDataId ?? Guid.NewGuid().ToString(), operationName = new { value = Write }, status = new { value = status }
    };

    private static bool IsActivity(Recorded r) => r.Path.Equals(ActivityPath, StringComparison.OrdinalIgnoreCase);

    // The first and last day of the filter, counted back from Now: piece 1 is the newest day.
    private static (int From, int To) Piece(Recorded request)
    {
        var match = Regex.Match(request.Query, "eventTimestamp ge '([^']+)' and eventTimestamp le '([^']+)'");
        Assert.True(match.Success, request.Query);
        return ((int)(Now - DateTimeOffset.Parse(match.Groups[1].Value)).TotalDays, (int)(Now - DateTimeOffset.Parse(match.Groups[2].Value)).TotalDays);
    }

    // `piece` answers the Activity Log request for the day that starts `From` days before Now.
    private static RecordingHandler Fixture(Func<Recorded, int, CancellationToken, Task<HttpResponseMessage>> piece,
        Func<HttpResponseMessage>? graph = null) => new((r, ct) =>
    {
        if (r.Path.Equals($"/subscriptions/{Azops.Sub}/providers/Microsoft.Network", StringComparison.OrdinalIgnoreCase))
            return Task.FromResult(RecordingHandler.Ok("""{"resourceTypes":[{"resourceType":"firewallPolicies","apiVersions":["2024-05-01"]}]}"""));
        if (r.Path.Equals(Id, StringComparison.OrdinalIgnoreCase))
            return Task.FromResult(RecordingHandler.Ok(JsonSerializer.Serialize(new { id = Id })));
        if (IsActivity(r))
            return piece(r, Piece(r).From, ct);
        if (r.Path == "/providers/Microsoft.ResourceGraph/resources")
            return Task.FromResult(graph?.Invoke() ?? RecordingHandler.Ok("""{"data":[{"total":0}]}"""));
        return Task.FromResult(RecordingHandler.Error(HttpStatusCode.NotFound, "UnexpectedTestRequest"));
    });

    private static Task<HttpResponseMessage> Events(params object[] events) =>
        Task.FromResult(RecordingHandler.Ok(JsonSerializer.Serialize(new { value = events })));

    private static Task<RunOutput> RunAsync(RecordingHandler handler, TestClock clock, params string[] options) =>
        Azops.RunAsync(["changes", Id, "--include-children", .. options], handler, clock: clock);

    private static string Line(RunOutput run, string label) => Assert.Single(run.Lines, l => l.StartsWith(label, StringComparison.Ordinal));
    private static void NoLine(RunOutput run, string label) => Assert.DoesNotContain(run.Lines, l => l.StartsWith(label, StringComparison.Ordinal));

    private const string Shorter = "Suggested shorter window: ";
    private const string Longer = "Same window with a longer --timeout: ";
    private const string Again = "Run the original command again: ";

    // Test 1.
    [Fact]
    public async Task FinishedDaysAreKeptWhenAnOlderDayNeverAnswers()
    {
        var clock = new TestClock(Now);
        var run = await RunAsync(Fixture((_, day, ct) => day switch
        {
            1 => Events(Event(Child, "Succeeded", "2026-12-19T10:00:00Z", "c-1")),
            2 => Events(Event(Child, "Succeeded", "2026-12-18T10:00:00Z", "c-2")),
            _ => clock.NeverAnswer(ct)
        }), clock, "--days", "3");
        Assert.Equal(1, run.Exit);
        Assert.Contains(run.Lines, l => l.StartsWith("Activity Log operations: 2 (partial)", StringComparison.Ordinal));
        Assert.Single(run.Lines, l => l.Contains(Write) && l.Contains("2026-12-19T18:00:00"));
        Assert.Single(run.Lines, l => l.Contains(Write) && l.Contains("2026-12-18T18:00:00"));
        Assert.Equal("Asked for --days 3: 2026-12-17T08:00:00.0000000+08:00 to 2026-12-20T08:00:00.0000000+08:00. " +
            "Read: 2026-12-18T08:00:00.0000000+08:00 to 2026-12-20T08:00:00.0000000+08:00. " +
            "Not read: 2026-12-17T08:00:00.0000000+08:00 to 2026-12-18T08:00:00.0000000+08:00.", Line(run, "Asked for --days"));
        Assert.Equal($"{Shorter}azops changes '{Id}' --subscription {Azops.Sub} --days 2 --include-children", Line(run, Shorter));
        Assert.Equal($"{Longer}azops changes '{Id}' --subscription {Azops.Sub} --days 3 --include-children --timeout 4m", Line(run, Longer));
        NoLine(run, Again);
    }

    // Test 2.
    [Fact]
    public async Task OperationSplitAcrossTwoDaysAppearsOnceAndEachDayIsRequestedNewestFirst()
    {
        var run = await RunAsync(Fixture((_, day, _) => day switch
        {
            1 => Events(Event(Child, "Succeeded", "2026-12-19T00:00:30Z", "c-1")),
            2 => Events(Event(Child, "Started", "2026-12-18T23:59:50Z", "c-1")),
            _ => Events()
        }), new TestClock(Now), "--days", "3", "--json");
        Assert.Equal(0, run.Exit);
        Assert.Equal([(1, 0), (2, 1), (3, 2)], run.Requests.Where(IsActivity).Select(Piece).ToArray());
        Assert.All(run.Requests.Where(IsActivity), r => Assert.Contains("resourceGroupName eq 'rg-example'", r.Query));
        var operation = Assert.Single(run.Json().GetProperty("result").GetProperty("operations").EnumerateArray());
        Assert.Equal(2, operation.GetProperty("eventCount").GetInt32());
        Assert.Equal("2026-12-19T07:59:50+08:00", operation.GetProperty("startedAt").GetString());
        Assert.Equal("2026-12-19T08:00:30+08:00", operation.GetProperty("endedAt").GetString());
    }

    // Test 3.
    [Fact]
    public async Task EventOnADayBoundaryReturnedByBothDaysIsCountedOnce()
    {
        var boundary = Event(Child, "Succeeded", "2026-12-19T00:00:00Z", "c-1", "event-on-boundary");
        var run = await RunAsync(Fixture((_, day, _) => day is 1 or 2 ? Events(boundary) : Events()),
            new TestClock(Now), "--days", "2", "--json");
        Assert.Equal(0, run.Exit);
        Assert.Equal([(1, 0), (2, 1)], run.Requests.Where(IsActivity).Select(Piece).ToArray());
        var result = run.Json().GetProperty("result");
        Assert.Equal(1, Assert.Single(result.GetProperty("operations").EnumerateArray()).GetProperty("eventCount").GetInt32());
        Assert.Equal(1, result.GetProperty("summary").GetProperty("byStatus").GetProperty("Succeeded").GetInt32());
    }

    // Test 4.
    [Theory]
    [InlineData(false, 70)]
    [InlineData(true, 71)]
    public async Task NoThirtySecondSpanHoldsMoreThanFiftyActivityLogRequests(bool failOnce, int expected)
    {
        var clock = new TestClock(Now);
        var times = new List<DateTimeOffset>();
        var failed = !failOnce;
        var run = await Azops.RunAsync(["changes", Id, "--include-children", "--days", "7"], Fixture((r, day, _) =>
        {
            lock (times)
                times.Add(clock.Now);
            var page = Regex.Match(r.Query, @"\$skiptoken=(\d+)") is { Success: true } m ? int.Parse(m.Groups[1].Value) : 1;
            // The retry falls inside the first 50 requests, so a gate that skips retries lets 51 through.
            if (!failed && day == 4 && page == 5)
            {
                failed = true;
                return Task.FromResult(RecordingHandler.Error(HttpStatusCode.ServiceUnavailable, "ServerBusy"));
            }
            var next = page == 10 ? null : $"https://management.azure.com{ActivityPath}?api-version=2015-04-01&day={day}&$skiptoken={page + 1}" +
                $"&$filter={Uri.EscapeDataString(Regex.Match(r.Query, @"\$filter=(.*)$").Groups[1].Value)}";
            return Task.FromResult(RecordingHandler.Ok(JsonSerializer.Serialize(new
                { value = new[] { Event(Child, "Succeeded", "2026-12-19T10:00:00Z", $"c-{day}-{page}") }, nextLink = next })));
        }), clock: clock, retries: 3);
        Assert.Equal(0, run.Exit);
        Assert.Equal(expected, times.Count);
        for (var i = 0; i + 50 < times.Count; i++)
            Assert.True(times[i + 50] - times[i] >= TimeSpan.FromSeconds(30), $"Requests {i} to {i + 50} were sent within 30 seconds.");
        Assert.Contains(run.Lines, l => l.StartsWith("Activity Log operations: 70;", StringComparison.Ordinal));
    }

    // Test 5.
    [Theory]
    [InlineData(null)]
    [InlineData("1d")]
    public async Task NewestDayThatNeverAnswersGivesNoShorterWindow(string? timeout)
    {
        var clock = new TestClock(Now);
        string[] options = timeout is null ? [] : ["--timeout", timeout];
        var run = await RunAsync(Fixture((_, _, ct) => clock.NeverAnswer(ct)), clock, ["--days", "3", .. options]);
        Assert.Equal(1, run.Exit);
        Assert.Contains(run.Lines, l => l.StartsWith("Activity Log operations: Unknown", StringComparison.Ordinal));
        Assert.Single(run.Requests, IsActivity);
        NoLine(run, Shorter);
        var original = $"azops changes '{Id}' --subscription {Azops.Sub} --days 3 --include-children";
        if (timeout is null)
        {
            Assert.Equal($"{Longer}{original} --timeout 4m", Line(run, Longer));
            NoLine(run, Again);
        }
        else
        {
            NoLine(run, Longer);
            Assert.Equal($"{Again}{original} --timeout 1d", Line(run, Again));
        }
    }

    // Test 6.
    [Fact]
    public async Task AtTheOneDayTimeoutOnlyTheShorterWindowIsSuggested()
    {
        var clock = new TestClock(Now);
        var run = await RunAsync(Fixture((_, day, ct) => day <= 2 ? Events() : clock.NeverAnswer(ct)), clock, "--days", "7", "--timeout", "1d");
        Assert.Equal(1, run.Exit);
        Assert.StartsWith("Asked for --days 7: ", Line(run, "Asked for --days"));
        Assert.Equal($"{Shorter}azops changes '{Id}' --subscription {Azops.Sub} --days 2 --include-children --timeout 1d", Line(run, Shorter));
        NoLine(run, Longer);
        NoLine(run, Again);
    }

    [Fact]
    public async Task DayThatFailsForAnotherReasonSuggestsTheOriginalCommandUnchanged()
    {
        var run = await RunAsync(Fixture((_, day, _) => day == 1 ? Events()
            : Task.FromResult(RecordingHandler.Error(HttpStatusCode.InternalServerError, "InternalServerError"))), new TestClock(Now), "--days", "3");
        Assert.Equal(1, run.Exit);
        Assert.Equal(2, run.Requests.Count(IsActivity));
        Assert.Equal($"{Shorter}azops changes '{Id}' --subscription {Azops.Sub} --days 1 --include-children", Line(run, Shorter));
        Assert.Equal($"{Again}azops changes '{Id}' --subscription {Azops.Sub} --days 3 --include-children", Line(run, Again));
        NoLine(run, Longer);
    }

    // Guards.
    [Fact]
    public async Task WithoutChildrenTheWindowIsOneQueryByResourceUri()
    {
        var run = await Azops.RunAsync(["changes", Id, "--days", "7"], Fixture((_, _, _) => Events()), clock: new TestClock(Now));
        Assert.Equal(0, run.Exit);
        var request = Assert.Single(run.Requests, IsActivity);
        Assert.Equal((7, 0), Piece(request));
        Assert.Contains($"resourceUri eq '{Id}'", request.Query);
    }

    [Theory]
    [InlineData(false, 0)]
    [InlineData(true, 1)]
    public async Task ExitIsZeroOnlyWhenEveryDayAndTheChangeCountFinished(bool graphFails, int exit)
    {
        var run = await RunAsync(Fixture((_, _, _) => Events(),
            graphFails ? () => RecordingHandler.Error(HttpStatusCode.InternalServerError, "InternalServerError") : null),
            new TestClock(Now), "--days", "2");
        Assert.Equal(exit, run.Exit);
        NoLine(run, "Asked for --days");
    }
}
