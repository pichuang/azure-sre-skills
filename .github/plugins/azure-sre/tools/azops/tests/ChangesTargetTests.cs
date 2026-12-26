using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzOps.Tests;

// MF items 1 and 2: `changes` reads the resource before it reads the Activity Log, and runs without a profile.
public class ChangesTargetTests
{
    private const string Id = $"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers/Microsoft.Network/firewallPolicies/policy-example";
    private const string Child = Id + "/ruleCollectionGroups/group-example";
    private const string Delete = "Microsoft.Network/firewallPolicies/delete";
    private const string ActivityPath = $"/subscriptions/{Azops.Sub}/providers/Microsoft.Insights/eventtypes/management/values";
    private const string GraphPath = "/providers/Microsoft.ResourceGraph/resources";

    private static object Event(string resourceId, string operation, string status, string time, string correlation = "c-1",
        string caller = "operator@example.com") => new
    {
        eventTimestamp = time, resourceId, caller, correlationId = correlation, operationId = correlation,
        eventDataId = Guid.NewGuid().ToString(), operationName = new { value = operation }, status = new { value = status }
    };

    // An Azure fixture: `resource` answers the live GET, `activity` answers every Activity Log request.
    private static RecordingHandler Fixture(Func<HttpResponseMessage> resource, Func<HttpResponseMessage>? activity = null,
        params object[] events) => new(r =>
    {
        if (r.Path.Equals($"/subscriptions/{Azops.Sub}/providers/Microsoft.Network", StringComparison.OrdinalIgnoreCase))
            return RecordingHandler.Ok("""{"namespace":"Microsoft.Network","resourceTypes":[{"resourceType":"firewallPolicies","apiVersions":["2025-01-01-preview","2024-05-01"],"defaultApiVersion":"2024-05-01"}]}""");
        if (r.Path.Equals(Id, StringComparison.OrdinalIgnoreCase))
            return resource();
        if (r.Path.Equals(ActivityPath, StringComparison.OrdinalIgnoreCase))
            return activity?.Invoke() ?? RecordingHandler.Ok(JsonSerializer.Serialize(new { value = events }));
        if (r.Path == GraphPath)
            return RecordingHandler.Ok(r.Json().GetProperty("query").GetString()!.StartsWith("Resources | where name", StringComparison.Ordinal)
                ? JsonSerializer.Serialize(new { data = new[] { new { id = Id } } }) : """{"data":[{"total":0}]}""");
        return RecordingHandler.Error(HttpStatusCode.NotFound, "UnexpectedTestRequest");
    });

    private static HttpResponseMessage Exists() => RecordingHandler.Ok(JsonSerializer.Serialize(new { id = Id, name = "policy-example" }));
    private static HttpResponseMessage Missing() => RecordingHandler.Error(HttpStatusCode.NotFound, "ResourceNotFound");

    private static Recorded[] ActivityRequests(RunOutput run) =>
        run.Requests.Where(r => r.Path.Equals(ActivityPath, StringComparison.OrdinalIgnoreCase)).ToArray();

    private static TimeSpan FilterSpan(Recorded request)
    {
        var match = Regex.Match(request.Query, "eventTimestamp ge '([^']+)' and eventTimestamp le '([^']+)'");
        Assert.True(match.Success, request.Query);
        return DateTimeOffset.Parse(match.Groups[2].Value) - DateTimeOffset.Parse(match.Groups[1].Value);
    }

    private static int IndexOf(RunOutput run, Func<Recorded, bool> match) => Array.FindIndex(run.Requests, r => match(r));
    private static bool IsResourceGet(Recorded r) => r.Method == "GET" && r.Path.Equals(Id, StringComparison.OrdinalIgnoreCase);

    // Item 1, test 1.
    [Fact]
    public async Task MissingResourceWithNoRecordsIsNotFoundAfterA90DaySearch()
    {
        var run = await Azops.RunAsync(["changes", Id, "--days", "7"], Fixture(Missing), profile: Azops.Profile);
        var get = IndexOf(run, IsResourceGet);
        Assert.True(get >= 0, "No live GET for the resource was sent.");
        Assert.Contains("api-version=2024-05-01", run.Requests[get].Query);
        var activity = Assert.Single(ActivityRequests(run));
        Assert.True(get < IndexOf(run, r => r == activity), "The resource GET must come before the Activity Log request.");
        Assert.Equal(TimeSpan.FromDays(90), FilterSpan(activity));
        Assert.Contains($"resourceUri eq '{Id}'", activity.Query);
        Assert.Equal(2, run.Exit);
        Assert.StartsWith("NotFound: ", run.Lines[0]);
        Assert.Contains("returned 404", run.Lines[0]);
        Assert.Contains(run.Lines, l => l.StartsWith("Possible causes: ", StringComparison.Ordinal) &&
            l.Contains("mistyped") && l.Contains("more than 90 days ago") && l.Contains("left no delete event for this ID") &&
            l.Contains("another tenant") && l.Contains("not visible to you"));
        // A 404 now does not show that the resource never existed, or that it does not exist for someone else.
        Assert.DoesNotContain("never existed", run.Out);
        Assert.DoesNotContain("does not exist", run.Out);
        Assert.DoesNotContain(run.Lines, l => l.StartsWith("Activity Log operations: 0", StringComparison.Ordinal));
    }

    // Item 1, test 2.
    [Fact]
    public async Task StartedAndFailedDeletesDoNotProveADeletion()
    {
        var run = await Azops.RunAsync(["changes", Id], Fixture(Missing, null,
            Event(Id, Delete, "Started", "2026-12-20T10:00:00Z"),
            Event(Id, Delete, "Failed", "2026-12-20T10:00:05Z")), profile: Azops.Profile);
        Assert.Equal(2, run.Exit);
        Assert.StartsWith("NotFound: ", run.Lines[0]);
        Assert.DoesNotContain(run.Lines, l => l.StartsWith("Deleted:", StringComparison.Ordinal));
        Assert.Contains(run.Lines, l => l.Contains("do not show whether the resource existed"));
        Assert.Single(run.Lines, l => l.Contains(Delete) && l.Contains("Started") && l.Contains("2026-12-20 18:00:00"));
        Assert.Single(run.Lines, l => l.Contains(Delete) && l.Contains("Failed") && l.Contains("2026-12-20 18:00:05"));
    }

    // Item 1, test 3, with the newest of several successful deletes.
    [Fact]
    public async Task SucceededDeleteOfTheSameIdIsReportedFirstWithItsCallerAndTime()
    {
        // The Activity Log often returns the ID in another case.
        var run = await Azops.RunAsync(["changes", Id], Fixture(Missing, null,
            Event(Id, Delete, "Succeeded", "2026-12-01T01:00:00Z", "c-old", "first@example.com"),
            Event(Id, Delete, "Started", "2026-12-20T09:59:58Z", "c-new", "second@example.com"),
            Event(Id.ToUpperInvariant(), Delete, "Succeeded", "2026-12-20T10:00:00Z", "c-new", "second@example.com")),
            profile: Azops.Profile);
        Assert.True(IndexOf(run, IsResourceGet) >= 0, "No live GET for the resource was sent.");
        Assert.Equal($"Deleted: {Delete} by second@example.com at 2026-12-20 18:00:00", run.Lines[0]);
        Assert.Equal(0, run.Exit);
    }

    // Item 1, test 4.
    [Fact]
    public async Task ChildDeleteInTheSameCorrelationIsNotADeleteOfTheTarget()
    {
        var run = await Azops.RunAsync(["changes", Id, "--json"], Fixture(Missing, null,
            Event(Id, "Microsoft.Network/firewallPolicies/write", "Succeeded", "2026-12-20T10:00:00Z"),
            Event(Child, "Microsoft.Network/firewallPolicies/ruleCollectionGroups/delete", "Succeeded", "2026-12-20T10:00:09Z")),
            profile: Azops.Profile);
        Assert.Equal(2, run.Exit);
        var result = run.Json().GetProperty("result");
        Assert.Equal("NotFound", result.GetProperty("status").GetString());
        Assert.False(result.TryGetProperty("deleted", out var deleted) && deleted.ValueKind != JsonValueKind.Null);
        var record = Assert.Single(result.GetProperty("records").EnumerateArray());
        Assert.Equal("Microsoft.Network/firewallPolicies/write", record.GetProperty("operationName").GetString());
    }

    // Item 1, test 5.
    [Fact]
    public async Task FailedDeletionSearchIsUnknownNotNotFound()
    {
        var run = await Azops.RunAsync(["changes", Id], Fixture(Missing,
            () => RecordingHandler.Error(HttpStatusCode.InternalServerError, "InternalServerError")), profile: Azops.Profile);
        Assert.True(IndexOf(run, IsResourceGet) >= 0, "No live GET for the resource was sent.");
        Assert.Equal(1, run.Exit);
        Assert.StartsWith("Unknown: ", run.Lines[0]);
        Assert.DoesNotContain("does not exist", run.Out);
        Assert.DoesNotContain(run.Lines, l => l.StartsWith("NotFound", StringComparison.Ordinal) ||
            l.StartsWith("Deleted", StringComparison.Ordinal) || l.StartsWith("Activity Log operations: 0", StringComparison.Ordinal));
    }

    // Item 1, test 6.
    [Fact]
    public async Task ForbiddenResourceIsPermissionDeniedAndNothingElseIsRequested()
    {
        var run = await Azops.RunAsync(["changes", Id], Fixture(() =>
            RecordingHandler.Error(HttpStatusCode.Forbidden, "AuthorizationFailed")), profile: Azops.Profile);
        Assert.Equal(2, run.Exit);
        Assert.StartsWith("PermissionDenied: ", run.Lines[0]);
        Assert.Contains("Microsoft.Network/firewallPolicies/read", run.Lines[0]);
        Assert.Contains("cannot tell whether the resource exists", run.Lines[0]);
        Assert.True(IsResourceGet(run.Requests[^1]), "The resource GET must be the last request.");
        Assert.Empty(ActivityRequests(run));
        Assert.DoesNotContain(run.Requests, r => r.Path == GraphPath);
    }

    [Fact]
    public async Task OtherGetFailureIsUnknownAndNoChangeCountIsShown()
    {
        var run = await Azops.RunAsync(["changes", Id], Fixture(() =>
            RecordingHandler.Error(HttpStatusCode.InternalServerError, "InternalServerError")), profile: Azops.Profile);
        Assert.Equal(1, run.Exit);
        Assert.StartsWith("Unknown: ", run.Lines[0]);
        Assert.Empty(ActivityRequests(run));
        Assert.DoesNotContain(run.Lines, l => l.StartsWith("Activity Log operations:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ExistingResourceIsReadOnceAndThenQueriedForTheRequestedWindow()
    {
        var run = await Azops.RunAsync(["changes", Id, "--days", "7"], Fixture(Exists, null,
            Event(Id, "Microsoft.Network/firewallPolicies/write", "Succeeded", "2026-12-20T10:00:00Z")), profile: Azops.Profile);
        Assert.Equal(0, run.Exit);
        var activity = Assert.Single(ActivityRequests(run));
        Assert.True(IndexOf(run, IsResourceGet) is >= 0 and var get && get < IndexOf(run, r => r == activity));
        Assert.Equal(TimeSpan.FromDays(7), FilterSpan(activity));
        Assert.StartsWith("changes | ", run.Lines[0]);
        Assert.Contains(run.Lines, l => l.StartsWith("Activity Log operations: 1;", StringComparison.Ordinal));
    }

    // Item 2.
    [Fact]
    public async Task ChangesByResourceIdRunsWithoutAProfile()
    {
        var run = await Azops.RunAsync(["changes", Id], Fixture(Exists, null,
            Event(Id, "Microsoft.Network/firewallPolicies/write", "Succeeded", "2026-12-20T10:00:00Z")));
        Assert.Equal("", run.Error);
        Assert.Equal(0, run.Exit);
        Assert.Single(ActivityRequests(run));
        Assert.Contains(run.Lines, l => l.StartsWith("Activity Log operations: 1;", StringComparison.Ordinal));
    }

    // Item 2. The name needs --subscription: without it the parser stops before the profile is looked at.
    [Fact]
    public async Task ChangesByNameWithoutAProfileSearchesEveryReadableSubscription()
    {
        var run = await Azops.RunAsync(["changes", "policy-example", "--subscription", Azops.Sub], Fixture(Exists));
        Assert.Equal(0, run.Exit);
        var lookup = Assert.Single(run.Requests, r => r.Path == GraphPath &&
            r.Json().GetProperty("query").GetString()!.StartsWith("Resources | where name", StringComparison.Ordinal));
        Assert.False(lookup.Json().TryGetProperty("subscriptions", out _), lookup.Body);
        Assert.Contains(run.Lines, l => l == Id);
    }

    [Theory]
    [InlineData("fw-deny", "firewallResourceId", "socWorkspace")]
    [InlineData("net-path vm-example example.com", "proxy", "firewallResourceId")]
    public async Task CommandsThatNeedProfileFieldsNameThemWhenNoProfileExists(string command, string first, string second)
    {
        var run = await Azops.RunAsync([.. command.Split(' '), "--subscription", Azops.Sub],
            new RecordingHandler(_ => RecordingHandler.Error(HttpStatusCode.InternalServerError, "UnexpectedTestRequest")));
        Assert.Equal(2, run.Exit);
        Assert.Empty(run.Requests);
        Assert.Contains(first, run.Error);
        Assert.Contains(second, run.Error);
        Assert.Contains("azops.example.json", run.Error);
    }

    [Fact]
    public async Task ChangesStillRejectsAProfileThatIsGivenButMissingOrInvalid()
    {
        var handler = new RecordingHandler(_ => RecordingHandler.Error(HttpStatusCode.InternalServerError, "UnexpectedTestRequest"));
        var missing = await Azops.RunAsync(["changes", Id, "--profile", Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"), "p.json")], handler);
        Assert.Equal(2, missing.Exit);
        var invalid = await Azops.RunAsync(["changes", Id], handler, profile: """{"subscriptions":{}}""");
        Assert.Equal(2, invalid.Exit);
        Assert.Contains("subscriptions.sandbox", invalid.Error);
        Assert.Empty(handler.Requests);
    }

    // What azops check reads from the claims (the claims-only object ID, appid, idtyp) is internal. The JSON of azops changes
    // has the same fields as before.
    [Fact]
    public async Task TheJsonOfDeletedAndOfRecordsHasNoClaimsObjectIdAndKeepsItsFields()
    {
        const string oid = "00000000-0000-0000-0000-0000000000a1";
        static object WithClaims(object e, string id) => JsonSerializer.Deserialize<Dictionary<string, object>>(JsonSerializer.Serialize(e))!
            .Append(new("claims", new Dictionary<string, string> { ["oid"] = id })).ToDictionary(p => p.Key, p => p.Value);
        string[] fields = ["correlationId", "operationId", "resourceId", "caller", "objectId", "operationName", "status", "time", "error"];

        var gone = await Azops.RunAsync(["changes", Id, "--json"], Fixture(Missing, null,
            WithClaims(Event(Id, Delete, "Succeeded", "2026-12-20T10:00:00Z"), oid)), profile: Azops.Profile);
        var deleted = gone.Json().GetProperty("result").GetProperty("deleted");
        foreach (var added in new[] { "claimsObjectId", "appId", "appOnly" })
            Assert.False(deleted.TryGetProperty(added, out _));
        Assert.Equal(oid, deleted.GetProperty("objectId").GetString());
        Assert.Equal("operator@example.com", deleted.GetProperty("caller").GetString());
        Assert.Equal(fields.Order(), deleted.EnumerateObject().Select(p => p.Name).Order());

        // A GUID caller is still the object ID when the claims hold none.
        var listed = await Azops.RunAsync(["changes", Id, "--json"], Fixture(Missing, null,
            Event(Id, "Microsoft.Network/firewallPolicies/write", "Succeeded", "2026-12-20T10:00:00Z", caller: oid)), profile: Azops.Profile);
        var record = Assert.Single(listed.Json().GetProperty("result").GetProperty("records").EnumerateArray());
        foreach (var added in new[] { "claimsObjectId", "appId", "appOnly" })
            Assert.False(record.TryGetProperty(added, out _));
        Assert.Equal(oid, record.GetProperty("objectId").GetString());
        Assert.Equal(fields.Order(), record.EnumerateObject().Select(p => p.Name).Order());
    }
}
