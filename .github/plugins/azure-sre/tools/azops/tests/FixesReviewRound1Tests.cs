using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure.Core;
using Azure.Identity;

namespace AzOps.Tests;

// Round 1 review: missing data, an unexpected status, a partial read or a later token failure
// must never become "not found", "success" or "read".
public class FixesReviewRound1Tests
{
    private const string Id = $"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers/Microsoft.Network/firewallPolicies/policy-example";
    private const string Child = Id + "/ruleCollectionGroups/group-example";
    private const string Delete = "Microsoft.Network/firewallPolicies/delete";
    private const string Write = "Microsoft.Network/firewallPolicies/ruleCollectionGroups/write";
    private const string ProviderPath = $"/subscriptions/{Azops.Sub}/providers/Microsoft.Network";
    private const string ActivityPath = $"/subscriptions/{Azops.Sub}/providers/Microsoft.Insights/eventtypes/management/values";
    private const string GraphPath = "/providers/Microsoft.ResourceGraph/resources";
    private const string Oid = "00000000-0000-0000-0000-0000000000c1";
    private const string Marker = "MARKER-91ab";
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-12-20T00:00:00Z");

    private sealed class Arm
    {
        public Func<Recorded, HttpResponseMessage> Provider { get; init; } = _ => RecordingHandler.Ok(
            """{"resourceTypes":[{"resourceType":"firewallPolicies","apiVersions":["2024-05-01"]}]}""");
        public Func<Recorded, HttpResponseMessage> Resource { get; init; } = _ => RecordingHandler.Ok(JsonSerializer.Serialize(new { id = Id }));
        public Func<Recorded, HttpResponseMessage> Activity { get; init; } = _ => Events();
        public Func<Recorded, HttpResponseMessage> Graph { get; init; } = _ => RecordingHandler.Ok("""{"data":[{"total":0}]}""");

        public RecordingHandler Handler() => new(r =>
            r.Path.Equals(ProviderPath, StringComparison.OrdinalIgnoreCase) ? Provider(r) :
            r.Path.Equals(Id, StringComparison.OrdinalIgnoreCase) ? Resource(r) :
            r.Path.Equals(ActivityPath, StringComparison.OrdinalIgnoreCase) ? Activity(r) :
            r.Path == GraphPath ? Graph(r) : RecordingHandler.Error(HttpStatusCode.NotFound, "UnexpectedTestRequest"));
    }

    private static HttpResponseMessage Missing(Recorded _) => RecordingHandler.Error(HttpStatusCode.NotFound, "ResourceNotFound");
    private static HttpResponseMessage Events(params object[] events) => RecordingHandler.Ok(JsonSerializer.Serialize(new { value = events }));

    private static Dictionary<string, object?> Event(string? id, string operation, string? status, string time, string correlation = "c-1",
        string caller = "operator@example.com", string? oid = null)
    {
        var row = new Dictionary<string, object?>
        {
            ["eventTimestamp"] = time, ["caller"] = caller, ["correlationId"] = correlation, ["operationId"] = correlation,
            ["eventDataId"] = Guid.NewGuid().ToString(), ["operationName"] = new { value = operation }
        };
        if (id is not null)
            row["resourceId"] = id;
        if (status is not null)
            row["status"] = new { value = status };
        if (oid is not null)
            row["claims"] = new Dictionary<string, string> { ["http://schemas.microsoft.com/identity/claims/objectidentifier"] = oid };
        return row;
    }

    private static bool IsActivity(Recorded r) => r.Path.Equals(ActivityPath, StringComparison.OrdinalIgnoreCase);
    private static bool IsTarget(Recorded r) => r.Path.Equals(Id, StringComparison.OrdinalIgnoreCase);
    private static int DaysBack(Recorded r) =>
        (int)(Now - DateTimeOffset.Parse(Regex.Match(r.Query, "eventTimestamp ge '([^']+)'").Groups[1].Value)).TotalDays;
    private static string Line(RunOutput run, string start) => Assert.Single(run.Lines, l => l.StartsWith(start, StringComparison.Ordinal));
    private static void NoVerdict(RunOutput run, params string[] verdicts) => Assert.DoesNotContain(run.Lines, l =>
        verdicts.Any(v => l.StartsWith(v + ":", StringComparison.Ordinal)) || l.StartsWith("Activity Log operations: 0", StringComparison.Ordinal));

    // Must fix 1: a provider reply that gives no API version says nothing about the target.
    [Theory]
    [InlineData(200, "{}")]
    [InlineData(200, """{"resourceTypes":[{"resourceType":"azureFirewalls","apiVersions":["2024-05-01"]}]}""")]
    [InlineData(200, """{"resourceTypes":[{"resourceType":"firewallPolicies","apiVersions":[]}]}""")]
    [InlineData(404, """{"error":{"code":"InvalidResourceNamespace","message":"synthetic"}}""")]
    [InlineData(202, "")]
    public async Task ProviderReplyWithoutAnApiVersionIsUnknownNotNotFound(int status, string body)
    {
        var run = await Azops.RunAsync(["changes", Id], new Arm
        {
            Provider = _ => RecordingHandler.Reply((HttpStatusCode)status, body), Resource = Missing,
            Activity = _ => Events(Event(Id, Delete, "Succeeded", "2026-12-19T10:00:00Z"))
        }.Handler());
        Assert.Equal(1, run.Exit);
        Assert.StartsWith("Unknown: ", run.Lines[0]);
        Assert.Contains("API version", run.Lines[0]);
        Assert.DoesNotContain(run.Requests, IsTarget);
        Assert.DoesNotContain(run.Requests, IsActivity);
        NoVerdict(run, "NotFound", "Deleted");
        Assert.Contains(run.Lines, l => l.StartsWith("[Incomplete] Resource provider:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ForbiddenProviderListNamesTheProviderPermissionAndDoesNotJudgeTheTarget()
    {
        var run = await Azops.RunAsync(["changes", Id], new Arm
            { Provider = _ => RecordingHandler.Error(HttpStatusCode.Forbidden, "AuthorizationFailed") }.Handler());
        Assert.Equal(2, run.Exit);
        Assert.StartsWith("PermissionDenied: ", run.Lines[0]);
        Assert.Contains("Microsoft.Resources/subscriptions/providers/read", run.Lines[0]);
        Assert.Contains($"subscription {Azops.Sub}", run.Lines[0]);
        Assert.Contains("cannot tell whether the resource exists or whether you can read it", run.Lines[0]);
        Assert.DoesNotContain("Reader on the resource", run.Out);
        Assert.DoesNotContain("Microsoft.Network/firewallPolicies/read", run.Out);
        Assert.DoesNotContain(run.Requests, IsTarget);
        Assert.DoesNotContain(run.Requests, IsActivity);
    }

    [Fact]
    public async Task TargetGetThatIsStillPendingIsUnknown()
    {
        var run = await Azops.RunAsync(["changes", Id], new Arm { Resource = _ => RecordingHandler.Reply(HttpStatusCode.Accepted, "") }.Handler());
        Assert.Equal(1, run.Exit);
        Assert.StartsWith("Unknown: ", run.Lines[0]);
        Assert.DoesNotContain(run.Requests, IsActivity);
        NoVerdict(run);
    }

    // Must fix 2: a deletion search that cannot be read to the end, or whose rows cannot be judged, decides nothing.
    public static TheoryData<string, string> IncompleteSearches => new()
    {
        { "next link is not a string", """{"value":[],"nextLink":123}""" },
        { "successful delete without a resource ID", JsonSerializer.Serialize(new { value = new[] { Event(null, Delete, "Succeeded", "2026-12-19T10:00:00Z") } }) },
        { "event of the target without a status", JsonSerializer.Serialize(new { value = new[] { Event(Id, Delete, null, "2026-12-19T10:00:00Z") } }) },
        { "event of the target without a time", JsonSerializer.Serialize(new { value = new[] { Event(Id, Delete, "Succeeded", "not a time") } }) }
    };

    [Theory, MemberData(nameof(IncompleteSearches))]
    public async Task DeletionSearchThatCannotBeJudgedIsUnknown(string what, string body)
    {
        var run = await Azops.RunAsync(["changes", Id], new Arm { Resource = Missing, Activity = _ => RecordingHandler.Ok(body) }.Handler());
        Assert.True(run.Exit == 1, $"{what}: exit {run.Exit}\n{run.Out}");
        Assert.StartsWith("Unknown: ", run.Lines[0]);
        NoVerdict(run, "NotFound", "Deleted");
    }

    [Fact]
    public async Task DayWhoseSecondPageFailsIsNotKeptAndNewerDaysAre()
    {
        var run = await Azops.RunAsync(["changes", Id, "--include-children", "--days", "3"], new Arm
        {
            Activity = r => r.Query.Contains("$skiptoken=2") ? RecordingHandler.Error(HttpStatusCode.InternalServerError, "InternalServerError") :
                DaysBack(r) == 1 ? Events(Event(Child, Write, "Succeeded", "2026-12-19T10:00:00Z", "c-day1")) :
                RecordingHandler.Ok(JsonSerializer.Serialize(new
                {
                    value = new[] { Event(Child, Write, "Succeeded", "2026-12-18T10:00:00Z", "c-day2") },
                    nextLink = $"https://management.azure.com{ActivityPath}?api-version=2015-04-01&$skiptoken=2"
                }))
        }.Handler(), clock: new TestClock(Now));
        Assert.Equal(1, run.Exit);
        Line(run, "Activity Log operations: 1 (partial)");
        Assert.DoesNotContain(run.Lines, l => l.Contains("2026-12-18T18:00:00"));
        Assert.EndsWith("--days 1 --include-children", Line(run, "Suggested shorter window: "));
    }

    [Fact]
    public async Task OlderDayWithARowThatCannotBeReadKeepsTheNewerDays()
    {
        var run = await Azops.RunAsync(["changes", Id, "--include-children", "--days", "3"], new Arm
        {
            Activity = r => DaysBack(r) switch
            {
                1 => Events(Event(Child, Write, "Succeeded", "2026-12-19T10:00:00Z", "c-day1")),
                2 => Events(Event(Child, Write, "Succeeded", "2026-12-18T10:00:00Z", "c-day2")),
                _ => Events(Event(Child, Write, "Succeeded", "not a time", "c-day3"))
            }
        }.Handler(), clock: new TestClock(Now));
        Assert.Equal(1, run.Exit);
        Line(run, "Activity Log operations: 2 (partial)");
        Assert.EndsWith("--days 2 --include-children", Line(run, "Suggested shorter window: "));
        Assert.EndsWith("--days 3 --include-children", Line(run, "Run the original command again: "));
    }

    // Must fix 3: the caller of the delete is the one the event carries.
    [Fact]
    public async Task DeletedLineKeepsTheCallerOfTheEventAndListsTheProfileNameApart()
    {
        var profile = Azops.Profile.Replace("\"identities\": {}", $"\"identities\": {{\"{Oid}\":\"Mapped Name\"}}");
        var run = await Azops.RunAsync(["changes", Id], new Arm
            { Resource = Missing, Activity = _ => Events(Event(Id, Delete, "Succeeded", "2026-12-19T10:00:00Z", caller: "raw@example.com", oid: Oid)) }.Handler(),
            profile: profile);
        Assert.Equal($"Deleted: {Delete} by raw@example.com at 2026-12-19 18:00:00", run.Lines[0]);
        Assert.Equal("Caller name in the profile: Mapped Name", Line(run, "Caller name in the profile"));
    }

    [Fact]
    public async Task DeletedLineDoesNotBorrowACallerFromAnotherOperation()
    {
        var run = await Azops.RunAsync(["changes", Id], new Arm
        {
            Resource = Missing,
            Activity = _ => Events(Event(Id, Delete, "Succeeded", "2026-12-19T10:00:00Z", "c-delete", Oid, Oid),
                Event(Id, "Microsoft.Network/firewallPolicies/write", "Succeeded", "2026-12-18T10:00:00Z", "c-write", "other@example.com", Oid))
        }.Handler(), profile: Azops.Profile);
        Assert.Equal($"Deleted: {Delete} by {Oid} at 2026-12-19 18:00:00", run.Lines[0]);
    }

    [Fact]
    public async Task DeletedIsKeptWithExitOneWhenTheWindowQueryFails()
    {
        var run = await Azops.RunAsync(["changes", Id], new Arm
        {
            Resource = Missing,
            Activity = r => DaysBack(r) == 90 ? Events(Event(Id, Delete, "Succeeded", "2026-12-19T10:00:00Z"))
                : RecordingHandler.Error(HttpStatusCode.InternalServerError, "InternalServerError")
        }.Handler(), clock: new TestClock(Now));
        Assert.Equal(1, run.Exit);
        Assert.StartsWith("Deleted: ", run.Lines[0]);
        Line(run, "Activity Log operations: Unknown");
    }

    // Must fix 4: the limit is counted where the request is sent, after the token is there.
    [Fact]
    public async Task RateLimitCountsFromTheTimeTheRequestIsSentNotFromBeforeTheToken()
    {
        var clock = new TestClock(Now);
        var times = new List<DateTimeOffset>();
        var graphSeen = false;
        var slowed = false;
        // Every token is already expired, so each request asks again; the first one after the count query takes 2 seconds.
        var credential = new FakeCredential((_, _) =>
        {
            if (graphSeen && !slowed)
            {
                slowed = true;
                clock.Advance(TimeSpan.FromSeconds(2));
            }
            return new AccessToken("local-test-token", DateTimeOffset.UtcNow.AddSeconds(-1));
        });
        var run = await Azops.RunAsync(["changes", Id, "--include-children", "--days", "60"], new Arm
        {
            Graph = _ => { graphSeen = true; return RecordingHandler.Ok("""{"data":[{"total":0}]}"""); },
            Activity = _ => { times.Add(clock.Now); return Events(); }
        }.Handler(), credential, clock: clock);
        Assert.Equal(0, run.Exit);
        Assert.True(slowed);
        Assert.Equal(60, times.Count);
        for (var i = 0; i + 50 < times.Count; i++)
            Assert.True(times[i + 50] - times[i] >= TimeSpan.FromSeconds(30), $"Requests {i} to {i + 50} were sent within {times[i + 50] - times[i]}.");
    }

    [Fact]
    public async Task NextLinkThatLeavesTheActivityLogPathIsNotFollowed()
    {
        var run = await Azops.RunAsync(["changes", Id, "--include-children", "--days", "2"], new Arm
        {
            Activity = r => DaysBack(r) == 1 ? Events() : RecordingHandler.Ok(JsonSerializer.Serialize(new
                { value = Array.Empty<object>(), nextLink = $"https://management.azure.com/subscriptions/{Azops.Sub}/providers/Microsoft.Insights/other?page=2" }))
        }.Handler(), clock: new TestClock(Now));
        Assert.Equal(1, run.Exit);
        Assert.DoesNotContain(run.Requests, r => r.Path.EndsWith("/other", StringComparison.Ordinal));
        Line(run, "Activity Log operations: 0 (partial)");
    }

    // Must fix 5: a change count in another form is a failed source, not a lost result.
    [Theory]
    [InlineData("""{"data":[{"total":"0"}]}""")]
    [InlineData("""{"data":[{"total":1},{"total":2}]}""")]
    [InlineData("""{"data":[]}""")]
    public async Task ChangeCountInAnotherFormKeepsTheActivityLogResult(string graph)
    {
        var run = await Azops.RunAsync(["changes", Id], new Arm
        {
            Graph = _ => RecordingHandler.Ok(graph),
            Activity = _ => Events(Event(Id, "Microsoft.Network/firewallPolicies/write", "Succeeded", "2026-12-19T10:00:00Z"))
        }.Handler());
        Assert.Equal(1, run.Exit);
        Line(run, "Activity Log operations: 1; Resource Graph resourcechanges: Unknown");
        Assert.Contains(run.Lines, l => l.StartsWith("[Incomplete] Resource Graph resourcechanges:", StringComparison.Ordinal));
    }

    // Must fix 10: a printed command still works when a path holds a single quote.
    [Fact]
    public async Task SuggestedCommandsQuoteAPathThatHoldsASingleQuote()
    {
        var folder = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "azops-test's-" + Guid.NewGuid().ToString("N"))).FullName;
        try
        {
            var path = Path.Combine(folder, "profile.json");
            await File.WriteAllTextAsync(path, Azops.Profile);
            var changes = await Azops.RunAsync(["changes", Id, "--include-children", "--days", "2", "--profile", path], new Arm
                { Activity = r => DaysBack(r) == 1 ? Events() : RecordingHandler.Error(HttpStatusCode.InternalServerError, "InternalServerError") }.Handler(),
                clock: new TestClock(Now));
            // For the shell of this OS: PowerShell writes the single quote twice, a POSIX shell takes double quotes around it.
            var quoted = OperatingSystem.IsWindows() ? "'" + path.Replace("'", "''") + "'" : $"\"{path}\"";
            Assert.EndsWith($"--days 1 --include-children --profile {quoted}", Line(changes, "Suggested shorter window: "));
            Assert.StartsWith($"Suggested shorter window: azops changes '{Id}' ", Line(changes, "Suggested shorter window: "));

            var denials = await Azops.RunAsync(["fw-deny", "--subscription", Azops.NetworkSub, "--profile", path], new RecordingHandler(r =>
                RecordingHandler.Ok(r.Body!.Contains("AZFWIdpsSignature\\n") || r.Json().GetProperty("query").GetString()!.StartsWith("AZFWIdpsSignature", StringComparison.Ordinal)
                    ? """{"tables":[{"name":"PrimaryResult","columns":[{"name":"Deny","type":"long"},{"name":"Drop","type":"long"}],"rows":[[0,0]]}]}"""
                    : """{"tables":[{"name":"PrimaryResult","columns":[{"name":"Count","type":"long"}],"rows":[]}]}""")));
            Assert.EndsWith($"--since 24h --profile {quoted}", Line(denials, "Next: "));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Theory]
    [InlineData("/home/user/profile.json", "'/home/user/profile.json'")]
    [InlineData("/home/user's/profile.json", "\"/home/user's/profile.json\"")]
    [InlineData("/home/user's $HOME/profile.json", "'/home/user'\\''s $HOME/profile.json'")]
    [InlineData("it's `x`", "'it'\\''s `x`'")]
    public void ShellArgumentKeepsTheValueInOnePiece(string value, string quoted) => Assert.Equal(quoted, Output.ShellArg(value, powerShell: false));

    // PowerShell reads a backslash inside single quotes as itself and takes two single quotes as one, so the POSIX
    // form '\'' would end the argument early there.
    [Theory]
    [InlineData(@"C:\Users\example\profile.json", @"'C:\Users\example\profile.json'")]
    [InlineData(@"C:\Users\O'Brien\profile.json", @"'C:\Users\O''Brien\profile.json'")]
    [InlineData("it's $HOME `x` \"y\"", "'it''s $HOME `x` \"y\"'")]
    // PowerShell also reads the four curly single quotes U+2018 to U+201B as a single quote, so each is written twice.
    [InlineData("C:\\O\u2018Brien", "'C:\\O\u2018\u2018Brien'")]
    [InlineData("C:\\O\u2019Brien", "'C:\\O\u2019\u2019Brien'")]
    [InlineData("a\u201Ab\u201Bc'd", "'a\u201A\u201Ab\u201B\u201Bc''d'")]
    public void ShellArgumentForPowerShellDoublesASingleQuote(string value, string quoted) => Assert.Equal(quoted, Output.ShellArg(value, powerShell: true));

    // A POSIX shell reads a curly quote as an ordinary character.
    [Fact]
    public void ShellArgumentForAPosixShellLeavesACurlyQuoteAlone() => Assert.Equal("'O\u2019Brien'", Output.ShellArg("O\u2019Brien", powerShell: false));

    // The KQL string is single-quoted whatever it holds: a backslash is escaped first, then a single quote.
    [Theory]
    [InlineData("/subscriptions/x/fw", "'/subscriptions/x/fw'")]
    [InlineData("it's", @"'it\'s'")]
    [InlineData(@"a\b'c", @"'a\\b\'c'")]
    [InlineData("say \"x\"", "'say \"x\"'")]
    public void AKqlStringInAPrintedCommandIsSingleQuoted(string value, string literal)
    {
        Assert.Equal(literal, FirewallDiagnostics.KqlString(value));
        // Around it go the quotes of each shell, and PowerShell's have no double quote for 5.1 to drop unless the value has one.
        Assert.Equal("'" + literal.Replace("'", "''") + "'", Output.ShellArg(literal, powerShell: true));
    }

    [Fact]
    public void ShellArgumentIsWrittenForTheShellOfThisOs() =>
        Assert.Equal(Output.ShellArg(@"a'b\c", OperatingSystem.IsWindows()), Output.ShellArg(@"a'b\c"));

    // Must fix 11: a default profile that is there but cannot be read does not widen the search.
    [Fact]
    public async Task DefaultProfilePathThatCannotBeReadIsAnErrorForChanges()
    {
        var run = await Azops.RunAsync(["changes", "policy-example", "--subscription", Azops.Sub], new Arm().Handler(), profileIsDirectory: true);
        Assert.Equal(2, run.Exit);
        Assert.Empty(run.Requests);
        Assert.Contains("Couldn't read the azops profile", run.Error);
    }

    // Must fix 6.
    private const string IdpsRows = """{"tables":[{"name":"PrimaryResult","columns":[{"name":"Deny","type":"long"},{"name":"Drop","type":"long"}],"rows":[[0,0]]}]}""";
    private const string NoHits = """
        {"tables":[{"name":"PrimaryResult","columns":[{"name":"Table","type":"string"},{"name":"Destination","type":"string"},
          {"name":"SourceIp","type":"string"},{"name":"Action","type":"string"},{"name":"Policy","type":"string"},
          {"name":"RuleCollectionGroup","type":"string"},{"name":"RuleCollection","type":"string"},{"name":"Rule","type":"string"},
          {"name":"ActionReason","type":"string"},{"name":"IsTlsInspected","type":"bool"},{"name":"Count","type":"long"},
          {"name":"LastSeen","type":"datetime"}],"rows":[]}]}
        """;

    private static Task<RunOutput> DenyAsync(Func<HttpResponseMessage> deny, params string[] options) => Azops.RunAsync(
        ["fw-deny", "--subscription", Azops.NetworkSub, .. options], new RecordingHandler(r =>
            r.Json().GetProperty("query").GetString()!.StartsWith("AZFWIdpsSignature", StringComparison.Ordinal) ? RecordingHandler.Ok(IdpsRows) : deny()),
        profile: Azops.Profile);

    [Fact]
    public async Task FailedDenyQueryDoesNotSayTheRulesWereRead()
    {
        Func<HttpResponseMessage> forbidden = () => RecordingHandler.Error(HttpStatusCode.Forbidden, "InsufficientAccessError");
        var json = await DenyAsync(forbidden, "--dst", "2001:db8:1::9", "--json");
        Assert.Equal(1, json.Exit);
        var result = json.Json().GetProperty("result");
        Assert.Equal(JsonValueKind.Null, result.GetProperty("destinations").ValueKind);
        var network = result.GetProperty("networkRules");
        Assert.True(network.GetProperty("selected").GetBoolean());
        Assert.False(network.GetProperty("read").GetBoolean());
        Assert.False(result.GetProperty("applicationRules").GetProperty("selected").GetBoolean());
        Assert.False(result.TryGetProperty("next", out _));

        var text = await DenyAsync(forbidden, "--dst", "2001:db8:1::9");
        Assert.Equal(1, text.Exit);
        Assert.Equal("Network rules (AZFWNetworkRule): not read. The query failed, so no record count is shown.", Line(text, "Network rules"));
        Assert.StartsWith("Application rules (AZFWApplicationRule): not read. Its records carry an FQDN", Line(text, "Application rules"));
        Assert.DoesNotContain(text.Lines, l => l.StartsWith("No Firewall Deny record matched", StringComparison.Ordinal) ||
            l.StartsWith("Next:", StringComparison.Ordinal));
    }

    // Guard: this SDK turns a partial reply into a failure, and that must not print an empty result.
    [Fact]
    public async Task PartialDenyReplyIsNotAnEmptyResult()
    {
        var run = await DenyAsync(() => RecordingHandler.Ok(NoHits.TrimEnd().TrimEnd('}') +
            ""","error":{"code":"PartialError","message":"synthetic","details":[{"code":"EngineError","message":"synthetic"}]}}"""));
        Assert.Equal(1, run.Exit);
        Assert.DoesNotContain(run.Lines, l => l.StartsWith("No Firewall Deny record matched", StringComparison.Ordinal) ||
            l.StartsWith("Next:", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("--dst", "443")]
    [InlineData("--dst", "10.1")]
    [InlineData("--dst", "010.0.0.1")]
    [InlineData("--dst", "192.0.2.256")]
    [InlineData("--dst", "0xc0.0.2.1")]
    [InlineData("--src", "443")]
    [InlineData("--source", "192.0.2")]
    public async Task ValuesThatOnlyLookLikeAnIpAddressAreRejected(string option, string value)
    {
        var run = await DenyAsync(() => RecordingHandler.Ok(NoHits), option, value);
        Assert.Equal(2, run.Exit);
        Assert.Empty(run.Requests);
        Assert.Contains($"{option} requires an IP address", run.Error);
    }

    // Guard.
    [Theory]
    [InlineData("192.0.2.10", "192.0.2.10")]
    [InlineData("2001:0db8:1::9", "2001:db8:1::9")]
    [InlineData("::ffff:192.0.2.10", "::ffff:192.0.2.10")]
    public async Task RealAddressFormsAreStillAccepted(string value, string sent)
    {
        var run = await DenyAsync(() => RecordingHandler.Ok(NoHits), "--dst", value);
        Assert.Equal(0, run.Exit);
        Assert.Contains(run.Requests, r => r.Json().GetProperty("query").GetString()!.Contains($"DestinationIp =~ \"{sent}\""));
    }

    // Must fix 7.
    private static readonly string Mfa = "Azure CLI authentication requires multi-factor authentication or additional claims. " +
        $"Please run 'az login --claims-challenge \"eyJhY2Nlc3M\"' to re-authenticate with the required claims. {Marker}";

    private static string[] Args(string command) => command switch
    {
        "changes" => ["changes", Id],
        "fw-deny" => ["fw-deny", "--subscription", Azops.NetworkSub],
        _ => ["arg", "Resources", "--subscription", Azops.Sub]
    };

    // The first token works but cannot be kept, so the first data request asks again, and that request fails.
    private static FakeCredential SecondCallFails(Exception failure)
    {
        var calls = 0;
        return new((_, _) => Interlocked.Increment(ref calls) == 1
            ? new AccessToken("local-test-token", DateTimeOffset.UtcNow.AddSeconds(1)) : throw failure);
    }

    [Theory]
    [InlineData("changes"), InlineData("fw-deny"), InlineData("arg")]
    public async Task TokenFailureAfterThePreflightButBeforeAnyDataRequestIsAFailedLine(string command)
    {
        var run = await Azops.RunAsync(Args(command), new RecordingHandler(_ => RecordingHandler.Ok("{}")),
            SecondCallFails(new AuthenticationFailedException(Mfa)), Azops.Profile);
        Assert.Equal(2, run.Exit);
        Assert.Empty(run.Requests);
        Assert.Equal("", run.Out);
        var lines = run.Error.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal("FAILED: cannot use the cli credential", lines[0].TrimEnd('\r'));
        Assert.StartsWith("The sign-in must be repeated", lines[1]);
        foreach (var leak in new[] { Marker, "az login", "Observed", "Scope:", "you can rerun", "eyJhY2Nlc3M" })
            Assert.DoesNotContain(leak, run.Error);
    }

    [Fact]
    public async Task NetworkFailureOnTheSecondTokenRequestExitsOne()
    {
        var run = await Azops.RunAsync(Args("changes"), new RecordingHandler(_ => RecordingHandler.Ok("{}")),
            SecondCallFails(new AuthenticationFailedException(Marker, new HttpRequestException(Marker))));
        Assert.Equal(1, run.Exit);
        Assert.Equal("", run.Out);
        Assert.StartsWith("FAILED: could not get a token\nNetwork error.", run.Error.ReplaceLineEndings("\n"));
        Assert.DoesNotContain(Marker, run.Error);
    }

    [Theory]
    [InlineData("changes"), InlineData("arg")]
    public async Task UnexpectedExceptionFromTheCredentialIsAFixedLineWithoutItsText(string command)
    {
        var run = await Azops.RunAsync(Args(command), new RecordingHandler(_ => RecordingHandler.Ok("{}")),
            new FakeCredential((_, _) => throw new InvalidOperationException(Marker)));
        Assert.Equal(1, run.Exit);
        Assert.Empty(run.Requests);
        Assert.Equal("FAILED: could not get a token\nThe cause is not recognised.", string.Join('\n', run.Error.ReplaceLineEndings("\n").Split('\n').Take(2)));
        Assert.DoesNotContain(Marker, run.Out + run.Error);
    }

    [Fact]
    public async Task OneValidTokenIsAskedForOnceAndReused()
    {
        var credential = new FakeCredential();
        var run = await Azops.RunAsync(["changes", Id], new Arm().Handler(), credential);
        Assert.Equal(0, run.Exit);
        Assert.Equal(["https://management.azure.com/.default"], credential.Scopes);

        var logs = new FakeCredential();
        var denials = await Azops.RunAsync(["fw-deny", "--subscription", Azops.NetworkSub], new RecordingHandler(r =>
            RecordingHandler.Ok(r.Json().GetProperty("query").GetString()!.StartsWith("AZFWIdpsSignature", StringComparison.Ordinal) ? IdpsRows : NoHits)),
            logs, Azops.Profile);
        Assert.Equal(0, denials.Exit);
        Assert.Equal(2, denials.Requests.Length);
        Assert.Equal(["https://api.loganalytics.io//.default"], logs.Scopes);
    }

    [Fact]
    public async Task TokenFailureForALaterResourceKeepsTheResultAndPrintsNoSignInAdvice()
    {
        var credential = new FakeCredential((context, _) => context.Scopes[0].StartsWith("https://graph.microsoft.com", StringComparison.Ordinal)
            ? throw new AuthenticationFailedException($"Please run 'az login' {Marker}")
            : new AccessToken("local-test-token", DateTimeOffset.UtcNow.AddHours(1)));
        var run = await Azops.RunAsync(["changes", Id], new Arm
            { Activity = _ => Events(Event(Id, "Microsoft.Network/firewallPolicies/write", "Succeeded", "2026-12-19T10:00:00Z", caller: Oid, oid: Oid)) }.Handler(),
            credential);
        Assert.Equal(0, run.Exit);
        Line(run, "Activity Log operations: 1;");
        // Not counted as incomplete: the names are extra, and the IDs are shown in their place.
        Assert.Contains(run.Lines, l => l.StartsWith("[Note] Caller directory name: A token request failed: cannot use the cli credential. " +
            "The cause is not recognised.", StringComparison.Ordinal));
        Assert.DoesNotContain("az login", run.Out + run.Error);
        Assert.DoesNotContain(Marker, run.Out + run.Error);
    }

    // The same for a later resource whose tries ran out: the result stays, and nobody is told to sign in.
    [Fact]
    public async Task ALaterResourceWhoseTriesRanOutKeepsTheResultToo()
    {
        var graph = 0;
        var credential = new FakeCredential((context, _) => context.Scopes[0].StartsWith("https://graph.microsoft.com", StringComparison.Ordinal)
            ? throw (++graph > 0 ? new CredentialUnavailableException(TokenCheck.NotSetUp) : null!)
            : new AccessToken("local-test-token", DateTimeOffset.UtcNow.AddHours(1)));
        var asked = 0;
        var run = await Azops.RunAsync(["changes", Id], new Arm
            { Activity = _ => Events(Event(Id, "Microsoft.Network/firewallPolicies/write", "Succeeded", "2026-12-19T10:00:00Z", caller: Oid, oid: Oid)) }.Handler(),
            credential, clock: new TestClock(DateTimeOffset.Parse("2026-12-19T12:00:00Z")),
            signIn: (_, _, _, _) => { asked++; return Task.FromResult(CliSignInState.AccountNotInCache); });
        Assert.Equal(0, run.Exit);
        Line(run, "Activity Log operations: 1;");
        Assert.Contains(run.Lines, l => l.StartsWith("[Note] Caller directory name: A token request failed: could not read the sign-in state. " +
            "The Azure CLI did not find the account in its token cache.", StringComparison.Ordinal));
        Assert.Equal((3, 3), (graph, asked));
        Assert.DoesNotContain("az login", run.Out + run.Error);
        Assert.DoesNotContain("not signed in", run.Out + run.Error);
    }

    // Must fix 8.
    private static async Task<string[]> FailureLinesAsync(Exception failure, bool sp = false)
    {
        var run = await Azops.RunAsync(sp ? ["arg", "Resources", "--auth", "sp"] : Args("arg"),
            new RecordingHandler(_ => RecordingHandler.Ok("{}")), new FakeCredential((_, _) => throw failure));
        Assert.Empty(run.Requests);
        Assert.DoesNotContain(Marker, run.Out + run.Error);
        return run.Error.ReplaceLineEndings("\n").Split('\n', StringSplitOptions.RemoveEmptyEntries);
    }

    [Theory]
    [InlineData($"AADSTS700027: client assertion failed. Please run az login. {Marker}", true, "The cause is not recognised. (AADSTS700027)")]
    [InlineData($"The interactive cache holds stale claims {Marker}", false, "The cause is not recognised.")]
    [InlineData($"Please run 'az login' to refresh {Marker}", false, "The cause is not recognised.")]
    [InlineData($"AADSTS1234567890 {Marker}", false, "The cause is not recognised. (AADSTS1234567890)")]
    [InlineData($"xAADSTS50076 and AADSTS50076x {Marker}", false, "The cause is not recognised.")]
    [InlineData($"AADSTS50076: Due to a configuration change you must use multi-factor authentication {Marker}", false, "The sign-in must be repeated (MFA or Conditional Access). (AADSTS50076)")]
    public async Task ReasonNeedsKnownEvidenceAndTheErrorNumberIsWhole(string message, bool sp, string reason)
    {
        var lines = await FailureLinesAsync(new AuthenticationFailedException(message), sp);
        Assert.Equal($"FAILED: cannot use the {(sp ? "sp" : "cli")} credential", lines[0]);
        Assert.Equal(reason, lines[1]);
        Assert.DoesNotContain("az login", string.Join('\n', lines));
    }

    [Fact]
    public async Task TimeFailureKeepsItsErrorNumber()
    {
        var lines = await FailureLinesAsync(new AuthenticationFailedException($"AADSTS90033: {Marker}", new TimeoutException(Marker)));
        Assert.Equal(["FAILED: could not get a token", "Timed out. (AADSTS90033)"], lines[..2]);
    }

    [Fact]
    public async Task CtrlCWhileTheTokenIsRequestedIsAFailedLine()
    {
        using var user = new CancellationTokenSource();
        var run = await Azops.RunAsync(Args("changes"), new RecordingHandler(_ => RecordingHandler.Ok("{}")),
            new FakeCredential((_, ct) => { user.Cancel(); ct.ThrowIfCancellationRequested(); throw new InvalidOperationException(); }),
            userCancel: user.Token);
        Assert.Equal(1, run.Exit);
        Assert.Empty(run.Requests);
        Assert.Equal("FAILED: could not get a token\nCancelled.", string.Join('\n', run.Error.ReplaceLineEndings("\n").Split('\n').Take(2)));
    }

    // Guard: Ctrl-C after the token keeps the old line.
    [Fact]
    public async Task CtrlCAfterTheTokenKeepsTheCancelledLine()
    {
        using var user = new CancellationTokenSource();
        var run = await Azops.RunAsync(Args("arg"), new RecordingHandler(async (_, ct) =>
        {
            user.Cancel();
            await Task.Delay(Timeout.Infinite, ct);
            throw new InvalidOperationException();
        }), userCancel: user.Token);
        Assert.Equal(1, run.Exit);
        Assert.Equal("azops: Cancelled.", run.Error.Trim());
    }
}
