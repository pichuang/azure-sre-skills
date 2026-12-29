using System.Text.Json;

namespace AzOps.Tests;

/// <summary>Answers Azure reads from canned data and records every request, so a test can show what was (not) sent.</summary>
internal sealed class FakeReader : IAzureReader
{
    public const string Sub = "00000000-0000-0000-0000-000000000001";
    public GraphFirstPage Page { get; set; } = new([], 0, false);
    public bool GraphScopeLimited { get; set; }
    /// <summary>The security reads. Null, as for a reader that has none: check then adds no security part.</summary>
    public ISecurityReader? Security { get; set; }
    public Dictionary<string, string> Graph { get; } = new();
    public Dictionary<string, Func<IReadOnlyList<Dictionary<string, object?>>>> Logs { get; } = new();
    public Func<ArmRead, JsonElement[]> Arm { get; set; } = _ => [];
    public List<string> Calls { get; } = [];
    public List<KqlQuery> Queries { get; } = [];
    /// <summary>The workspace customer ID of each log query, in the order the queries were made.</summary>
    public List<string> LogWorkspaces { get; } = [];
    public List<ArmRead> ArmRequests { get; } = [];
    /// <summary>The subscriptions each Resource Graph query was sent to, by query name. An empty list means "every subscription".</summary>
    public List<(string Query, string[] Subscriptions)> Scopes { get; } = [];

    public string[] ScopeOf(string query) => Assert.Single(Scopes, s => s.Query == query).Subscriptions;

    public static IReadOnlyList<Dictionary<string, JsonElement>> Rows(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.Clone().EnumerateArray()
            .Select(r => r.EnumerateObject().ToDictionary(p => p.Name, p => p.Value)).ToArray();
    }

    public static JsonElement[] Items(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.Clone().EnumerateArray().ToArray();
    }

    public Subscription[] Subscriptions { get; set; } = new Subscription[3];
    /// <summary>Decides the first page per query. Null falls back to Page.</summary>
    public Func<KqlQuery, GraphFirstPage?>? PageFor { get; set; }
    public Func<ArmRead, JsonElement> ArmGet { get; set; } = _ => default;
    private const string CurrentHealth = "/availabilityStatuses/current";
    /// <summary>
    /// The one current Resource Health status. By default it is the entry named "current" of the list Arm serves, so a
    /// test that sets Arm describes both reads at once, and a list read that throws makes this read throw the same way.
    /// </summary>
    public Func<ArmRead, JsonElement> HealthCurrent { get; set; }

    public FakeReader() => HealthCurrent = request =>
        Arm(ArmRead.Get(request.Path.Replace(CurrentHealth, "/availabilityStatuses", StringComparison.Ordinal)))
            .FirstOrDefault(h => h.ValueKind == JsonValueKind.Object && h.TryGetProperty("name", out var n) && n.GetString() == "current") is { ValueKind: JsonValueKind.Object } found
            ? found : JsonDocument.Parse("{}").RootElement.Clone();
    public Func<string[], JsonElement[]> Directory { get; set; } = _ => [];
    public List<string[]> DirectoryRequests { get; } = [];

    /// <summary>When set, the subscription read throws it, and the two Resource Graph reads fail with it a little later.</summary>
    public Exception? FailEverything { get; set; }

    private async Task<T> Later<T>()
    {
        await Task.Delay(50);
        throw FailEverything!;
    }

    public Task<Subscription[]> SubscriptionsAsync(CancellationToken ct)
    {
        Calls.Add("subscriptions");
        return FailEverything is null ? Task.FromResult(Subscriptions) : Task.FromException<Subscription[]>(FailEverything);
    }

    public Task<JsonElement> ArmGetAsync(ArmRead request, CancellationToken ct)
    {
        Calls.Add($"armget:{request.Path}");
        if (request.Path.Contains(CurrentHealth, StringComparison.Ordinal))
            return Task.FromResult(HealthCurrent(request));
        return Task.FromResult(ArmGet(request));
    }

    public Task<JsonElement[]> DirectoryObjectsAsync(string[] ids, CancellationToken ct)
    {
        Calls.Add("directory");
        DirectoryRequests.Add(ids);
        return Task.FromResult(Directory(ids));
    }

    public Task<GraphFirstPage> GraphFirstPageAsync(KqlQuery query, string[] subscriptions, CancellationToken ct)
    {
        Calls.Add("graph:" + query.Name);
        Queries.Add(query);
        Scopes.Add((query.Name, subscriptions));
        if (FailEverything is not null)
            return Later<GraphFirstPage>();
        return Task.FromResult(PageFor?.Invoke(query) ?? Page);
    }

    public Task<IReadOnlyList<Dictionary<string, JsonElement>>> GraphAllAsync(KqlQuery query, string[] subscriptions, CancellationToken ct)
    {
        Calls.Add("graph:" + query.Name);
        Queries.Add(query);
        Scopes.Add((query.Name, subscriptions));
        if (FailEverything is not null)
            return Later<IReadOnlyList<Dictionary<string, JsonElement>>>();
        return Task.FromResult(Rows(Graph.GetValueOrDefault(query.Name, "[]")));
    }

    public Task<LogRows> LogsAsync(string workspaceCustomerId, KqlQuery query, DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        Calls.Add("logs:" + query.Name);
        LogWorkspaces.Add(workspaceCustomerId);
        Queries.Add(query);
        return Task.FromResult(new LogRows(Logs.TryGetValue(query.Name, out var rows) ? rows() : [], false));
    }

    public Task<JsonElement[]> ArmListAsync(ArmRead request, CancellationToken ct)
    {
        Calls.Add($"arm:{request.Method} {request.Path}");
        ArmRequests.Add(request);
        return Task.FromResult(Arm(request));
    }
}

public partial class TriageTests
{
    private const string Sub = FakeReader.Sub;
    private const string Rg = $"/subscriptions/{Sub}/resourceGroups/rg-example";
    private const string VmId = $"{Rg}/providers/Microsoft.Compute/virtualMachines/vm-app-01";
    private const string NicA = $"{Rg}/providers/Microsoft.Network/networkInterfaces/nic-a";
    private const string NicB = $"{Rg}/providers/Microsoft.Network/networkInterfaces/nic-b";
    private const string Firewall = $"{Rg}/providers/Microsoft.Network/azureFirewalls/fw-hub";
    private const string Workspace = $"{Rg}/providers/Microsoft.OperationalInsights/workspaces/law-example";
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-12-06T04:00:00Z");

    private static string Candidate(string match, string name, string type = "microsoft.compute/virtualmachines", string rg = "rg-example") =>
        $$"""{"match":"{{match}}","id":"/subscriptions/{{Sub}}/resourceGroups/{{rg}}/providers/{{type}}/{{name}}","name":"{{name}}","type":"{{type}}","resourceGroup":"{{rg}}","subscriptionId":"{{Sub}}","location":"japaneast"}""";

    private static GraphFirstPage PageOf(params string[] rows) => new(FakeReader.Rows($"[{string.Join(',', rows)}]"), rows.Length, false);

    private static async Task<(TriageReport Report, FakeReader Azure)> Run(FakeReader azure, params string[] args)
    {
        var context = new TriageContext(azure, TriageArgs.Parse(args)!, Now, CancellationToken.None);
        return (await Triage.DispatchAsync(context), azure);
    }

    private static string[] ArgsFor(string command, string target) => command switch
    {
        "conn" => ["conn", target, "10.0.2.5", "443"],
        "run" => ["run", target, "--script", "hostname"],
        _ => ["check", target]
    };

    // ---- Name resolution: the same five cases through every command. ----

    [Theory]
    [InlineData("conn")]
    [InlineData("check")]
    [InlineData("run")]
    public async Task MultipleExactNamesAreNeverGuessed(string command)
    {
        var azure = new FakeReader { Page = PageOf(Candidate("exact", "vm-app-01"), Candidate("exact", "vm-app-01", rg: "rg-other")) };
        var (report, _) = await Run(azure, ArgsFor(command, "vm-app-01"));
        Assert.Equal(TriageReport.NeedsInput, report.Status);
        Assert.Equal(NameResolver.Ambiguous, report.Verdict);
        Assert.Equal("MultipleExact", report.Issue!.Reason);
        Assert.Equal(2, report.Issue.Candidates.Length);
        Assert.Equal((int)ExitCode.Validation, report.ExitCode);
        Assert.DoesNotContain(azure.Calls, c => c.StartsWith("arm:", StringComparison.Ordinal) || c.StartsWith("logs:", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("conn")]
    [InlineData("check")]
    [InlineData("run")]
    public async Task PartialMatchIsListedAndNeverUsed(string command)
    {
        var azure = new FakeReader { Page = PageOf(Candidate("partial", "vm-app-01-old")) };
        var (report, _) = await Run(azure, ArgsFor(command, "vm-app"));
        Assert.Equal(NameResolver.Ambiguous, report.Verdict);
        Assert.Equal("PartialOnly", report.Issue!.Reason);
        Assert.Equal("partial", Assert.Single(report.Issue.Candidates).Match);
        Assert.Empty(report.Resolved);
        Assert.Single(azure.Calls, c => c.StartsWith("graph:", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("conn")]
    [InlineData("check")]
    [InlineData("run")]
    public async Task NotFoundSaysWhereItLookedAndDoesNotSayTheResourceDoesNotExist(string command)
    {
        var (report, _) = await Run(new FakeReader(), ArgsFor(command, "vm-missing"));
        Assert.Equal(NameResolver.NotFound, report.Verdict);
        Assert.Contains("the 3 subscriptions you can read", report.Answer);
        Assert.Contains("does not show that the resource does not exist", report.Answer);
        Assert.Equal((int)ExitCode.Validation, report.ExitCode);
    }

    [Theory]
    [InlineData("conn")]
    [InlineData("check")]
    [InlineData("run")]
    public async Task MalformedResourceIdIsRejectedBeforeAnyRequest(string command)
    {
        var (report, azure) = await Run(new FakeReader(), ArgsFor(command, "/subscriptions/abc/providers"));
        Assert.Equal(NameResolver.IdInvalid, report.Verdict);
        Assert.Empty(azure.Calls);
    }

    [Theory]
    [InlineData("conn")]
    [InlineData("check")]
    [InlineData("run")]
    public async Task NameWithQueryCharactersIsRejectedBeforeAnyRequest(string command)
    {
        var (report, azure) = await Run(new FakeReader(), ArgsFor(command, "vm\" or 1==1 //"));
        Assert.Equal(NameResolver.Invalid, report.Verdict);
        Assert.Empty(azure.Calls);
    }

    [Fact]
    public async Task CheckUsesAUniqueNameAndStatesTheFullResourceId()
    {
        var azure = new FakeReader { Page = PageOf(Candidate("exact", "vm-app-01"), Candidate("partial", "vm-app-01-old")) };
        azure.Graph["resource-by-id"] = $$"""[{"id":"{{VmId}}","name":"vm-app-01","type":"microsoft.compute/virtualmachines","location":"japaneast","provisioningState":"Succeeded","powerState":"PowerState/running"}]""";
        var (report, _) = await Run(azure, "check", "vm-app-01");
        var resolved = Assert.Single(report.Resolved);
        Assert.Equal(("Name", "Exact"), (resolved.InputKind, resolved.Match));
        Assert.EndsWith("/vm-app-01", resolved.ResourceId);
        Assert.Equal(Sub, resolved.SubscriptionId);
        var text = Render(report);
        Assert.Contains($"Resolved name vm-app-01 (Exact match): {resolved.ResourceId} | type microsoft.compute/virtualmachines | resource group rg-example | subscription {Sub}", text);
    }

    [Fact]
    public async Task RunUsesAUniqueNameButAsksToConfirmTheFullResourceId()
    {
        var azure = new FakeReader { Page = PageOf(Candidate("exact", "vm-app-01")) };
        var id = $"/subscriptions/{Sub}/resourceGroups/rg-example/providers/microsoft.compute/virtualmachines/vm-app-01";
        azure.Graph["run-targets"] = $$"""[{"id":"{{id}}","name":"vm-app-01","resourceGroup":"rg-example","subscriptionId":"{{Sub}}","location":"japaneast","osType":"Linux","powerState":"PowerState/running"}]""";
        var (report, _) = await Run(azure, "run", "vm-app-01", "--script", "hostname");
        Assert.Equal("PreviewOnly", report.Verdict);
        Assert.Contains(report.NextSteps, s => s.StartsWith("Confirm these are the VMs you mean. They were found by name:", StringComparison.Ordinal) && s.Contains(id));
        Assert.Equal("name", Assert.Single(((RunDetails)report.Details!).Targets).SelectedBy);
    }

    [Fact]
    public async Task ConnTurnsAUniqueVmNameIntoItsPrivateAddressAndAsksWhenThereAreSeveral()
    {
        var azure = new FakeReader { Page = PageOf(Candidate("exact", "vm-app-01")) };
        azure.Graph["conn-endpoint-ips"] = $$"""[{"ip":"10.0.1.4","nic":"{{NicA}}","vm":"{{VmId}}","subnet":""}]""";
        var (report, _) = await Run(azure, "conn", "vm-app-01", "10.0.2.5", "443");
        Assert.Equal("conn", report.Command);
        Assert.Equal("10.0.1.4", ((ConnDetails)report.Details!).Source.Ip);
        Assert.Equal("Exact", Assert.Single(report.Resolved).Match);

        azure.Graph["conn-endpoint-ips"] = $$"""[{"ip":"10.0.1.4","nic":"{{NicA}}","vm":"{{VmId}}","subnet":""},{"ip":"10.0.9.4","nic":"{{NicB}}","vm":"{{VmId}}","subnet":""}]""";
        (report, _) = await Run(azure, "conn", "vm-app-01", "10.0.2.5", "443");
        Assert.Equal(NameResolver.Ambiguous, report.Verdict);
        Assert.Equal("MultipleAddresses", report.Issue!.Reason);
        Assert.Equal(["10.0.1.4", "10.0.9.4"], report.Issue.Candidates.Select(c => c.Name));
    }

    [Fact]
    public async Task ConnAsksWhenTwoNicsHoldTheSameAddress()
    {
        var azure = new FakeReader();
        azure.Graph["conn-endpoints"] = $$"""[{"entry":"nic","id":"{{NicA}}","ip":"10.0.1.4","subscriptionId":"{{Sub}}","location":"japaneast","vm":"","subnet":""},{"entry":"nic","id":"{{NicB}}","ip":"10.0.1.4","subscriptionId":"{{Sub}}","location":"japanwest","vm":"","subnet":""}]""";
        var (report, _) = await Run(azure, "conn", "10.0.1.4", "10.0.2.5", "443");
        Assert.Equal("MultipleNics", report.Issue!.Reason);
        Assert.DoesNotContain(azure.Calls, c => c.StartsWith("arm:", StringComparison.Ordinal));
    }

    [Fact]
    public void DecideTreatsATruncatedSearchAsIncompleteAndCapsTheCandidateList()
    {
        var truncated = new GraphFirstPage(FakeReader.Rows($"[{Candidate("exact", "vm-app-01")}]"), 1, true);
        var (resolution, issue) = NameResolver.Decide("vm-app-01", truncated, 3);
        Assert.Null(resolution);
        Assert.Equal("ScopeIncomplete", issue!.Reason);
        Assert.False(issue.Scope!.Complete);

        var many = new GraphFirstPage(FakeReader.Rows($"[{string.Join(',', Enumerable.Range(0, 12).Select(i => Candidate("exact", "vm-app-01", rg: $"rg-{i}")))}]"), 12, false);
        (_, issue) = NameResolver.Decide("vm-app-01", many, null);
        Assert.Equal((NameResolver.MaxCandidates, 12), (issue!.Candidates.Length, issue.TotalCandidates));
        Assert.Contains("could not be listed", issue.Message);
    }

    [Theory]
    [InlineData("vnet-hub/snet-app", null)]
    [InlineData("vm_app.01(test)", null)]
    [InlineData("", NameResolver.Invalid)]
    [InlineData("a b", NameResolver.Invalid)]
    [InlineData("a/b/c", NameResolver.Invalid)]
    [InlineData("vm'--", NameResolver.Invalid)]
    [InlineData("/subscriptions/", NameResolver.IdInvalid)]
    [InlineData($"{VmId}';drop", NameResolver.IdInvalid)]
    [InlineData(VmId, null)]
    public void InputIsAResourceIdOnlyWhenItStartsWithSubscriptions(string input, string? code) =>
        Assert.Equal(code, NameResolver.Validate(input, new NameFilter())?.Code);

    [Fact]
    public void NameReachesTheQueryOnlyAsALowercaseLiteral()
    {
        var query = NameResolver.Query("VM-App-01", new NameFilter(null, "Microsoft.Compute/virtualMachines", "RG-Example"));
        Assert.Contains("lname == \"vm-app-01\"", query.Text);
        Assert.Contains("type =~ \"microsoft.compute/virtualmachines\"", query.Text);
        Assert.Contains("resourceGroup =~ \"rg-example\"", query.Text);
        Assert.DoesNotContain("{{", query.Text);
        Assert.Throws<UsageException>(() => Kql.Str("a\"b"));
        Assert.Throws<UsageException>(() => Kql.Str("a\nb"));
    }

    // ---- Embedded queries ----

    [Fact]
    public void EveryEmbeddedQueryLoadsAndRefusesUnboundParameters()
    {
        var names = Kql.Names.ToArray();
        Assert.Equal(29, names.Length);
        foreach (var name in names)
        {
            var template = Kql.Template(name);
            Assert.StartsWith("//", template);
            var keys = System.Text.RegularExpressions.Regex.Matches(template, @"\{\{([a-zA-Z]+)\}\}").Select(m => m.Groups[1].Value)
                .Where(k => template.Split('\n').Any(l => !l.TrimStart().StartsWith("//") && l.Contains("{{" + k + "}}"))).Distinct().ToArray();
            var loaded = Kql.Load(name, keys.Select(k => (k, "1")).ToArray());
            Assert.DoesNotContain("//", loaded.Text);
            Assert.DoesNotContain("{{", loaded.Text);
            if (keys.Length > 0)
                Assert.Throws<InvalidOperationException>(() => Kql.Load(name));
            // Resource Graph allows at most three union legs in one query.
            Assert.True(System.Text.RegularExpressions.Regex.Matches(loaded.Text, @"\bunion\b").Count <= 2, name);
        }
        Assert.Throws<InvalidOperationException>(() => Kql.Load("conn-infra", ("nope", "1")));
    }

    // ---- conn ----

    private static Outcome<JsonElement[]> Read(string json) => new(SourceWords.Queried, FakeReader.Items(json), null);
    private static Outcome<JsonElement[]> NoNic => Outcome<JsonElement[]>.NotRun(SourceWords.NotEvaluated, "This address is not on an Azure NIC that this sign-in can read.");
    private static string RouteJson(string prefix, string hop, string? ip = null) =>
        $$"""{"state":"Active","source":"{{(ip is null ? "Default" : "User")}}","addressPrefix":["{{prefix}}"],"nextHopType":"{{hop}}","nextHopIpAddress":[{{(ip is null ? "" : $"\"{ip}\"")}}]}""";
    private static string NsgJson(string direction, string access, string port = "443", string name = "rule-app") =>
        $$"""[{"networkSecurityGroup":{"id":"{{Rg}}/providers/Microsoft.Network/networkSecurityGroups/nsg-app"},"effectiveSecurityRules":[{"name":"{{name}}","direction":"{{direction}}","protocol":"Tcp","priority":200,"access":"{{access}}","sourcePortRange":"*","destinationPortRange":"{{port}}","sourceAddressPrefix":"*","destinationAddressPrefix":"*"}]}]""";

    private static Dictionary<string, object?> FwRow(string action, long hits, string direction = "forward", string rule = "rule-1") => new()
    {
        ["Direction"] = direction, ["Action"] = action, ["ActionReason"] = "", ["Protocol"] = "TCP", ["DestinationPort"] = 443,
        ["Policy"] = "policy-hub", ["RuleCollectionGroup"] = "rcg-1", ["RuleCollection"] = "rc-1", ["Rule"] = rule,
        ["ResourceId"] = Firewall.ToLowerInvariant(), ["hits"] = hits,
        ["firstSeen"] = Now.AddHours(-3), ["lastSeen"] = Now.AddHours(-2)
    };

    private static LogLeg Leg(string query, params Dictionary<string, object?>[] rows) =>
        new(Workspace, query, new(SourceWords.Queried, new LogRows(rows, false), null));
    private static LogLeg Coverage(long networkRows = 500) => Leg("conn-table-coverage",
        new Dictionary<string, object?> { ["TableName"] = "AZFWNetworkRule", ["ResourceId"] = Firewall.ToLowerInvariant(), ["hits"] = networkRows });

    private static ConnEvidence Evidence(LogLeg[]? legs = null, bool nics = true, int port = 443, string? srcRoute = null,
        string? dstRoute = null, string? srcNsg = null, string? dstNsg = null, FirewallInfo[]? firewalls = null, FlowLogInfo[]? flowLogs = null) =>
        new("10.0.1.4", "10.0.2.5", port, TimeSpan.FromHours(24), Now.AddHours(-24), Now, Now,
            new("10.0.1.4", "10.0.1.4", nics ? "nic" : "notFoundInAzure", nics ? NicA : null, null, null),
            new("10.0.2.5", "10.0.2.5", nics ? "nic" : "notFoundInAzure", nics ? NicB : null, null, null),
            firewalls ?? [new(Firewall, ["10.0.0.4"], new(SourceWords.Queried, [new("to-law", Workspace, true, ["allLogs"])], null))],
            flowLogs ?? [],
            nics ? Read($"[{srcRoute ?? RouteJson("10.0.0.0/16", "VnetLocal")}]") : NoNic,
            nics ? Read(srcNsg ?? NsgJson("Outbound", "Allow")) : NoNic,
            nics ? Read($"[{dstRoute ?? RouteJson("10.0.0.0/16", "VnetLocal")}]") : NoNic,
            nics ? Read(dstNsg ?? NsgJson("Inbound", "Allow")) : NoNic,
            legs ?? [], [], 3);

    private static ConnDetails Details(TriageReport report) => (ConnDetails)report.Details!;

    [Fact]
    public void FirewallDenyIsReportedWithItsRuleCountAndTimeFromTheLog()
    {
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network", FwRow("Deny", 42))]), false);
        Assert.Equal("DenyObserved", report.Verdict);
        Assert.StartsWith("Yes, a block was recorded.", report.Answer);
        Assert.Contains("recorded Deny 42 log record(s) for 10.0.1.4 -> 10.0.2.5, protocol TCP, destination port 443, most recently at 2026-12-06 10:00:00", report.Answer);
        Assert.Contains("rule policy-hub / rcg-1 / rc-1 / rule-1", report.Answer);
        Assert.Contains(report.NextSteps, s => s == $"Use azops check on the resource that recorded the Deny for its state and recent changes: {Firewall.ToLowerInvariant()}");
        // The past and the present stay separate statements.
        Assert.Contains(report.Conclusion, c => c.StartsWith("Past (logs from 2026-12-05 12:00:00 to 2026-12-06 12:00:00): DenyObserved.", StringComparison.Ordinal));
        Assert.Contains(report.Conclusion, c => c.StartsWith("Now (effective settings read at", StringComparison.Ordinal) && c.Contains("NoBlockInEvaluatedLayers"));
    }

    [Fact]
    public void AllowRecordIsNotReportedAsAWorkingConnection()
    {
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network", FwRow("Allow", 7))]), false);
        Assert.Equal("AllowObserved", report.Verdict);
        Assert.Contains(ConnEvaluator.AllowNote, report.Answer);
        Assert.Contains(report.Conclusion, c => c.Contains("Passing these layers does not show that the connection works"));
        Assert.DoesNotContain("works end to end.", report.Answer.Replace(ConnEvaluator.AllowNote, ""));
    }

    [Fact]
    public void DenyAndAllowAreBothReportedAndNeitherIsDropped()
    {
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network", FwRow("Allow", 7), FwRow("Deny", 3, rule: "rule-2"))]), false);
        Assert.Equal("DenyAndAllowObserved", report.Verdict);
        Assert.Contains("Deny 3 log record(s)", report.Answer);
        Assert.Contains("Allow 7 log record(s)", report.Answer);
    }

    [Fact]
    public void NoRecordIsInconclusiveAndNeverNotBlocked()
    {
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network")]), false);
        Assert.Equal("Inconclusive", report.Verdict);
        Assert.StartsWith("Can't tell whether", report.Answer);
        Assert.Contains("That is not proof that nothing was blocked", report.Answer);
        Assert.Contains(report.Sources, s => s.Status == SourceWords.Queried && s.Detail.Contains("The table holds 500 other rows"));

        var silent = ConnEvaluator.Evaluate(Evidence([Coverage(0), Leg("conn-fw-network")]), false);
        Assert.Contains(silent.Sources, s => s.Detail.Contains("this log may not be arriving"));
        Assert.Contains(silent.Unknown, u => u.Contains("is not shown to record these addresses around the window"));
    }

    [Fact]
    public void RowsStartedByTheDestinationOrMatchedOnSourceOnlyDoNotDecideTheAnswer()
    {
        var application = FwRow("Deny", 9);
        application["Fqdn"] = "example.com";
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network", FwRow("Deny", 5, "reverse")),
            Leg("conn-fw-application", application)]), false);
        Assert.Equal("Inconclusive", report.Verdict);
        Assert.Contains(Details(report).Observations, o => o.Action == "PossiblyRelated");
        Assert.Contains(report.Basis, b => b.StartsWith("reverse rows", StringComparison.Ordinal));
    }

    [Fact]
    public void NotLoggedPermissionDeniedAndFailedAreDifferentStatusesAndNoneMeansNotBlocked()
    {
        var noSetting = new FirewallInfo(Firewall, [], new(SourceWords.Queried, [], null));
        var denied = new LogLeg(Workspace, "conn-table-coverage", new(SourceWords.PermissionDenied, null, "HTTP 403"));
        var failed = new LogLeg(Workspace.Replace("law-example", "law-other"), "conn-table-coverage", new(SourceWords.QueryFailed, null, "HTTP 500"));
        var report = ConnEvaluator.Evaluate(Evidence([denied, failed], firewalls: [noSetting]), false);
        Assert.Equal("Inconclusive", report.Verdict);
        Assert.Contains("no firewall or flow log could be queried", report.Answer);
        Assert.Contains("That is not evidence that nothing was blocked.", report.Answer);
        Assert.Contains(report.Sources, s => s.Status == SourceWords.NotLogged && s.Source == "Azure Firewall fw-hub logs");
        Assert.Contains(report.Sources, s => s.Status == SourceWords.PermissionDenied && s.Source == "Workspace law-example (which tables have rows)");
        Assert.Contains(report.Sources, s => s.Status == SourceWords.QueryFailed && s.Source == "Workspace law-other (which tables have rows)");
        Assert.Contains(report.Sources, s => s.Status == SourceWords.NotEvaluated && s.Source == "Flow log for 10.0.1.4");
        Assert.Contains(report.Unknown, u => u.Contains("They are not counted as 'no records'"));
        Assert.Contains(report.NextSteps, s => s.StartsWith("Workspace law-example refused the query.", StringComparison.Ordinal));
    }

    [Fact]
    public void EffectiveNsgDenyIsACurrentBlockAndIsNotWrittenIntoThePast()
    {
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network")], srcNsg: NsgJson("Outbound", "Deny", name: "deny-out")), false);
        Assert.Equal("Inconclusive", report.Verdict);
        Assert.Equal("WouldBlock", Details(report).Current);
        Assert.Contains(report.Conclusion, c => c.Contains("WouldBlock") && c.Contains("NSG nsg-app: Deny by rule deny-out (priority 200)"));
        Assert.Contains(report.Conclusion, c => c.StartsWith("Past (", StringComparison.Ordinal) && c.EndsWith("Inconclusive.", StringComparison.Ordinal));

        var inbound = ConnEvaluator.Evaluate(Evidence(dstNsg: NsgJson("Inbound", "Deny", name: "deny-in")), false);
        Assert.Equal("WouldBlock", Details(inbound).Current);
        Assert.Equal("Deny", Details(inbound).DestinationInboundNsg.Result);
    }

    [Fact]
    public void WithoutAPortNsgRulesAreNotEvaluatedAndThePortIsAsked()
    {
        var report = ConnEvaluator.Evaluate(Evidence(port: -1), false);
        Assert.Equal("Unknown", Details(report).Current);
        Assert.Equal("NotEvaluated", Details(report).SourceOutboundNsg.Result);
        Assert.Contains(report.NextSteps, s => s == "Give the port after the destination so NSG rules can be evaluated (they are evaluated for TCP).");
        Assert.Contains("any destination port, any protocol", report.Answer);
    }

    [Fact]
    public void RoutesThroughAFirewallAreOnlySuspectedAndDnatOrMissingRoutesAreUnknown()
    {
        var viaFirewall = RouteJson("0.0.0.0/0", "VirtualAppliance", "10.0.0.4");
        var direct = ConnEvaluator.Evaluate(Evidence(), false);
        Assert.Equal("RoutesMatch", Details(direct).Routes);

        var same = ConnEvaluator.Evaluate(Evidence(srcRoute: viaFirewall, dstRoute: viaFirewall), false);
        Assert.Equal("SuspectedMatch", Details(same).Routes);
        Assert.Equal("firewall:" + Firewall.ToLowerInvariant(), Details(same).ForwardRoute.Hop);
        // A firewall on the path may translate the source, so the destination NSG is not judged.
        Assert.Equal("Unknown", Details(same).DestinationInboundNsg.Result);
        Assert.Equal("Unknown", Details(same).Current);

        var asymmetric = ConnEvaluator.Evaluate(Evidence(srcRoute: viaFirewall), false);
        Assert.Equal("SuspectedAsymmetric", Details(asymmetric).Routes);
        Assert.Contains(asymmetric.Conclusion, c => c.Contains("suspected, not confirmed"));

        var nat = FwRow("DNAT", 2);
        nat["DestinationIp"] = "10.0.2.5";
        nat["TranslatedIp"] = "10.0.3.9";
        nat["TranslatedPort"] = 8443;
        var translated = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-nat", nat)], srcRoute: viaFirewall), false);
        Assert.Equal("Unknown", Details(translated).Routes);
        Assert.Equal("Inconclusive", translated.Verdict);

        var unseen = ConnEvaluator.Evaluate(Evidence(nics: false), false);
        Assert.Equal(("Unknown", "Unknown"), (Details(unseen).Routes, Details(unseen).Current));
        // Both ends have the same gap, so it is said once for both.
        Assert.Contains(unseen.Unknown, u => u.StartsWith("Neither the source 10.0.1.4 nor the destination 10.0.2.5 is on a NIC", StringComparison.Ordinal));

        var dropped = ConnEvaluator.Evaluate(Evidence(srcRoute: RouteJson("10.0.2.0/24", "None")), false);
        Assert.Equal("WouldBlock", Details(dropped).Current);
    }

    [Fact]
    public void TrafficAnalyticsCountsFlowsAndNamesTheRuleAndFlowLog()
    {
        var flow = new Dictionary<string, object?>
        {
            ["Direction"] = "forward", ["DestPort"] = 443, ["L4Protocol"] = "T", ["AclGroup"] = $"{Rg}/providers/Microsoft.Network/networkSecurityGroups/nsg-app",
            ["AclRule"] = "deny-out", ["CapturedAt"] = NicA.ToLowerInvariant(), ["FlowLogResourceId"] = $"{Rg}/providers/microsoft.network/networkwatchers/nw/flowlogs/fl-vnet",
            ["allowed"] = 0L, ["denied"] = 12L, ["intervals"] = 3L, ["firstSeen"] = Now.AddHours(-5), ["lastSeen"] = Now.AddHours(-4)
        };
        var report = ConnEvaluator.Evaluate(Evidence([Leg("conn-table-coverage"), Leg("conn-nta-flows", flow)],
            flowLogs: [new($"{Rg}/providers/Microsoft.Network/networkWatchers/nw/flowLogs/fl-vnet", true, NicA, true, Workspace)]), false);
        Assert.Equal("DenyObserved", report.Verdict);
        var seen = Assert.Single(Details(report).Observations);
        Assert.Equal(("Deny", 12L, "flow(s)", "nsg-app / deny-out", "flow log fl-vnet", "443"), (seen.Action, seen.Count, seen.Unit, seen.Rule, seen.Detail, seen.Port));
    }

    [Fact]
    public void DeadlineMakesThePartialAnswerExplicitAndGivesACommandToResume()
    {
        var late = new LogLeg(Workspace, "conn-fw-network", new(SourceWords.QueryFailed, null, SourceWords.DeadlineReason));
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(), late]), true);
        Assert.Equal(TriageReport.Partial, report.Status);
        Assert.Equal(Triage.RunAgain, report.NextSteps[0]);
        Assert.Equal((int)ExitCode.Failure, report.ExitCode);
        Assert.Contains(report.Sources, s => s.Status == SourceWords.QueryFailed && s.Detail == SourceWords.DeadlineReason);
        Assert.Contains("PARTIAL:", Render(report));
    }

    [Fact]
    public async Task ConnReadsLogsOnlyFromDiscoveredWorkspacesAndOnlyReadsNics()
    {
        var azure = new FakeReader();
        azure.Graph["conn-endpoints"] = $$"""[{"entry":"nic","id":"{{NicA}}","ip":"10.0.1.4","subscriptionId":"{{Sub}}","location":"japaneast","vm":"","subnet":""},{"entry":"nic","id":"{{NicB}}","ip":"10.0.2.5","subscriptionId":"{{Sub}}","location":"japaneast","vm":"","subnet":""}]""";
        azure.Graph["conn-infra"] = $$"""[{"entry":"firewall","id":"{{Firewall}}","privateIps":["10.0.0.4",""]},{"entry":"workspace","id":"{{Workspace}}","customerId":"00000000-0000-0000-0000-0000000000aa"}]""";
        azure.Arm = request => request.Path.Contains("diagnosticSettings", StringComparison.Ordinal)
            ? FakeReader.Items($$"""[{"name":"to-law","properties":{"workspaceId":"{{Workspace}}","logAnalyticsDestinationType":"Dedicated","logs":[{"categoryGroup":"allLogs","enabled":true}]} }]""")
            : request.Path.Contains("effectiveRouteTable", StringComparison.Ordinal) ? FakeReader.Items($"[{RouteJson("10.0.0.0/16", "VnetLocal")}]")
            : FakeReader.Items(NsgJson(request.Path.StartsWith(NicA, StringComparison.Ordinal) ? "Outbound" : "Inbound", "Allow"));
        azure.Logs["conn-table-coverage"] = () => [new() { ["TableName"] = "AZFWNetworkRule", ["hits"] = 10L }];
        azure.Logs["conn-fw-network"] = () => [FwRow("Deny", 4)];
        var (report, _) = await Run(azure, "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.Equal("DenyObserved", report.Verdict);
        Assert.Equal("NoBlockInEvaluatedLayers", Details(report).Current);
        Assert.Equal(TriageReport.Complete, report.Status);
        Assert.Equal(["conn-fw-application", "conn-fw-nat", "conn-fw-network", "conn-fw-threat", "conn-table-coverage"],
            azure.Calls.Where(c => c.StartsWith("logs:", StringComparison.Ordinal)).Select(c => c[5..]).Order());
        Assert.All(azure.ArmRequests, r => Assert.True(r.Method == "GET" || r.Path.Contains("/effective", StringComparison.Ordinal)));
        Assert.Equal(4, azure.ArmRequests.Count(r => r.Method == "POST"));
        var network = azure.Queries.Single(q => q.Name == "conn-fw-network").Text;
        Assert.Contains("SourceIp == \"10.0.1.4\" and DestinationIp == \"10.0.2.5\"", network);
        Assert.Contains("datetime(2026-12-06T02:00:00.0000000Z) .. datetime(2026-12-06T04:00:00.0000000Z)", network);
    }

    [Theory]
    [InlineData("10.0.1.4", "300.1.1.1")]
    [InlineData("10.0.1.4", "2001:db8::1")]
    [InlineData("10.0.1.4", "10.0.1.4")]
    public async Task ConnExplainsTheFormatForABadAddress(string src, string dst)
    {
        var error = await Assert.ThrowsAsync<UsageException>(() => Run(new FakeReader(), "conn", src, dst));
        Assert.True(error.Message.Contains("azops conn <src-ip> <dst-ip> [port] [window]") || error.Message.Contains("same address"));
    }

    [Theory]
    [InlineData("99999")]
    [InlineData("0")]
    [InlineData("2w")]
    public async Task ConnExplainsTheFormatForABadPortOrWindow(string extra)
    {
        var error = await Assert.ThrowsAsync<UsageException>(() => Run(new FakeReader(), "conn", "10.0.1.4", "10.0.2.5", extra));
        Assert.Contains("is not a port (1-65535) or a window", error.Message);
    }

    // ---- check ----

    private static Outcome<IReadOnlyList<Dictionary<string, JsonElement>>> GraphRows(string json) => new(SourceWords.Queried, FakeReader.Rows(json), null);
    private const string VmRow = $$"""[{"id":"{{VmId}}","name":"vm-app-01","type":"microsoft.compute/virtualmachines","location":"japaneast","provisioningState":"Succeeded","powerState":"PowerState/running"}]""";
    private static string Health(string state, string at = "2026-12-06T01:00:00Z") =>
        $$"""[{"name":"current","properties":{"availabilityState":"{{state}}","summary":"example summary","reasonType":"Unplanned","occurredTime":"{{at}}" } }]""";
    private static string Activity(string status, string id = VmId) =>
        $$"""[{"eventTimestamp":"2026-12-05T03:00:00Z","resourceId":"{{id}}","caller":"00000000-0000-0000-0000-0000000000bb","correlationId":"c1","operationName":{"value":"Microsoft.Compute/virtualMachines/write"},"status":{"value":"{{status}}" },"properties":{"statusCode":"Conflict","message":"example failure"} }]""";

    private static CheckEvidence Check(string? resource = VmRow, string? health = null, string? activity = "[]", string alerts = "[]",
        Outcome<JsonElement[]>? healthOutcome = null, bool children = false) =>
        new(VmId, TimeSpan.FromHours(24), children ? TimeSpan.FromDays(1) : TimeSpan.FromDays(7), children, Now,
            resource is null ? new(SourceWords.QueryFailed, null, "HTTP 500") : GraphRows(resource),
            healthOutcome ?? Read(health ?? Health("Available")),
            activity is null ? new(SourceWords.PermissionDenied, null, "HTTP 403") : Read(activity),
            GraphRows("[]"), GraphRows(alerts), Read("[]"));

    [Fact]
    public void CheckReportsHealthyOnlyWhenEverySourceAnswered()
    {
        var report = ResourceCheck.Evaluate(Check(), false);
        Assert.Equal("Healthy", report.Verdict);
        Assert.StartsWith("No availability or operations problem found with vm-app-01: it exists, provisioningState is Succeeded, Resource Health reports Available when read", report.Answer);
        Assert.Contains(report.Basis, c => c.Contains("Changes in the last 7d (2026-11-29 12:00:00 to 2026-12-06 12:00:00): 0 Activity Log operation(s) with an operation ID (0 succeeded, 0 failed); 0 Resource Graph change record(s)."));
        Assert.Contains("no alert marked Fired can be read as the current state.", report.Answer);
        Assert.Contains(report.Conclusion, c => c.Contains("child resources were not checked"));
        Assert.Contains(report.Unknown, u => u.Contains("Advisor recommendations are not alerts"));
        Assert.Contains(report.NextSteps, s => s.Contains("--children added"));
    }

    [Fact]
    public void CheckDoesNotCallAResourceHealthyWhenASourceFailed()
    {
        var report = ResourceCheck.Evaluate(Check(healthOutcome: new(SourceWords.QueryFailed, null, "HTTP 409"), activity: null), false);
        Assert.Equal("NoIssueFound (partial coverage)", report.Verdict);
        Assert.StartsWith("Can't yet tell whether vm-app-01 is healthy: Resource Health could not be read; the Activity Log could not be read", report.Answer);
        Assert.Equal((int)ExitCode.Failure, report.ExitCode);
        Assert.Contains(report.Sources, s => s.Source == "Activity Log" && s.Status == SourceWords.PermissionDenied);
        Assert.Contains(report.NextSteps, s => s.Contains("Monitoring Reader"));
        Assert.DoesNotContain(report.Basis, c => c.StartsWith("Changes in the last", StringComparison.Ordinal));
        Assert.DoesNotContain(report.Conclusion, c => c.StartsWith("Latest write or delete", StringComparison.Ordinal));
    }

    [Fact]
    public void CheckConfirmsTheResourceExistsBeforeReadingAnEmptyChangeListAsNoChange()
    {
        var report = ResourceCheck.Evaluate(Check(resource: "[]"), false);
        Assert.Equal("NotFound", report.Verdict);
        Assert.StartsWith("Can't confirm that vm-app-01 exists", report.Answer);
        Assert.Contains("An empty change list below does not mean that nobody changed it.", report.Answer);
        Assert.Contains(report.Conclusion, c => c == "Zero operations and events for an ID that was not found is not evidence that nothing changed.");

        var unreadable = ResourceCheck.Evaluate(Check(resource: null), false);
        Assert.Equal("Unknown", unreadable.Verdict);
        Assert.Equal((int)ExitCode.Failure, unreadable.ExitCode);
    }

    [Fact]
    public void CheckReportsFailuresWithTheOperationCallerAndTimeFromTheLog()
    {
        var failed = VmRow.Replace("Succeeded", "Failed");
        var report = ResourceCheck.Evaluate(Check(resource: failed, health: Health("Unavailable"), activity: Activity("Failed")), false);
        Assert.Equal("Unhealthy", report.Verdict);
        Assert.Contains("its provisioningState is Failed; Resource Health reported Unavailable since 2026-12-06 09:00:00 when it was read", report.Answer);
        Assert.Contains(report.Basis, b => b == "Activity Log event without an operation ID: Microsoft.Compute/virtualMachines/write, status Failed, by 00000000-0000-0000-0000-0000000000bb, at 2026-12-05 11:00:00, error code Conflict");
        Assert.Contains(report.Basis, c => c.Contains("0 Activity Log operation(s) with an operation ID (0 succeeded, 0 failed); " +
            "1 Activity Log event(s) without an operation ID (0 succeeded, 1 failed), which are single log events and not a number of operations"));
        Assert.Contains("1 event(s) without an operation ID have the status Failed in the last 7d", report.Answer);

        var degraded = ResourceCheck.Evaluate(Check(health: Health("Degraded")), false);
        Assert.Equal("Degraded", degraded.Verdict);
    }

    [Fact]
    public void CheckCountsOnlyRecentFiredAlertsAsActiveAndIgnoresOtherResources()
    {
        string Alert(string started, string condition = "Fired") => $$"""{"name":"cpu-high","severity":"Sev2","monitorCondition":"{{condition}}","alertState":"New","signalType":"Metric","monitorService":"Platform","startedAt":"{{started}}" }""";
        // A resolved alert is history. It is stated, and it does not make the resource unhealthy now.
        var old = ResourceCheck.Evaluate(Check(alerts: $"[{Alert("2026-12-01T00:00:00Z", "Resolved")}]"), false);
        Assert.Equal("Healthy", old.Verdict);
        Assert.Contains("1 alert(s) started in the last 7d and are resolved.", old.Answer);
        Assert.Contains(old.Conclusion, c => c.Contains("0 marked Fired and not confirmed as the current state, 1 resolved (started in the last 7d), 0 fired by a rule that keeps no state (history only, started in the last 7d), 0 not classified"));
        // An alert marked Fired is a finding to confirm whenever it started. On its own it is never Degraded.
        var recent = ResourceCheck.Evaluate(Check(alerts: $"[{Alert("2026-11-01T02:00:00Z")}]"), false);
        Assert.Equal("AvailableWithFindings", recent.Verdict);
        Assert.Contains("cpu-high (severity Sev2) started at 2026-11-01 10:00:00", recent.Answer);
        // A state that is neither Fired nor Resolved is a gap, not a clean result.
        var unclear = ResourceCheck.Evaluate(Check(alerts: $"[{Alert("2026-12-06T02:00:00Z", "")}]"), false);
        Assert.Equal("NoIssueFound (partial coverage)", unclear.Verdict);
        Assert.Contains("1 alert(s) could not be classified: the state is neither Fired nor Resolved", unclear.Answer);

        var sibling = ResourceCheck.Evaluate(Check(activity: Activity("Succeeded", VmId + "-other")), false);
        Assert.Equal(0, ((CheckDetails)sibling.Details!).ActivityEventsWithoutOperationId);
        var child = ResourceCheck.Evaluate(Check(activity: Activity("Succeeded", VmId + "/extensions/ext"), children: true), false);
        Assert.Equal((0, 1), (((CheckDetails)child.Details!).ActivityOperations, ((CheckDetails)child.Details!).ActivityEventsWithoutOperationId));
        Assert.Contains(child.Unknown, u => u.Contains("at most 1 day"));
    }

    [Fact]
    public async Task CheckScopesEveryReadToTheResourceAndKeepsChildrenToOneDay()
    {
        var azure = new FakeReader();
        azure.Graph["resource-by-id"] = VmRow;
        azure.Arm = request => request.Path.Contains("ResourceHealth", StringComparison.Ordinal) ? FakeReader.Items(Health("Available")) : [];
        var (report, _) = await Run(azure, "check", VmId, "--children");
        Assert.Equal("Healthy", report.Verdict);
        Assert.Equal("24h", ((CheckQuery)report.Query!).ChangeWindow);
        Assert.Equal(3, azure.ArmRequests.Count);
        Assert.All(azure.ArmRequests, r => Assert.Equal("GET", r.Method));
        var activity = Uri.UnescapeDataString(azure.ArmRequests.Single(r => r.Path.Contains("eventtypes", StringComparison.Ordinal)).Path);
        Assert.Contains("eventTimestamp ge '2026-12-05T04:00:00", activity);
        Assert.Contains("resourceGroupName eq 'rg-example'", activity);
        Assert.Contains("target startswith", azure.Queries.Single(q => q.Name == "check-changes").Text);

        azure = new FakeReader();
        azure.Graph["resource-by-id"] = VmRow;
        (report, _) = await Run(azure, "check", VmId);
        Assert.Equal(("24h", "7d"), (((CheckQuery)report.Query!).HealthWindow, ((CheckQuery)report.Query!).ChangeWindow));
        Assert.Contains($"resourceUri eq '{VmId}'", Uri.UnescapeDataString(azure.ArmRequests.Single(r => r.Path.Contains("eventtypes", StringComparison.Ordinal)).Path));
        await Assert.ThrowsAsync<UsageException>(() => Run(new FakeReader(), "check", VmId, "soon"));
    }

    // ---- run: preview only ----

    private static string VmTarget(string name, string os = "Linux", string power = "PowerState/running") =>
        $$"""{"id":"{{Rg}}/providers/Microsoft.Compute/virtualMachines/{{name}}","name":"{{name}}","resourceGroup":"rg-example","subscriptionId":"{{Sub}}","location":"japaneast","osType":"{{os}}","powerState":"{{power}}" }""";

    [Fact]
    public async Task RunPreviewOnlyReadsResourceGraphAndSendsNothingToAnyVm()
    {
        var azure = new FakeReader();
        azure.Graph["run-targets"] = $"[{VmTarget("vm-app-01")},{VmTarget("vm-app-02", power: "PowerState/deallocated")}]";
        var (report, _) = await Run(azure, "run", Rg, "--script", "systemctl restart nginx");
        Assert.Equal(["graph:run-targets"], azure.Calls);
        Assert.Empty(azure.ArmRequests);
        var details = (RunDetails)report.Details!;
        Assert.False(details.Executed);
        Assert.True(details.ConfirmationRequired);
        Assert.Equal("ChangesState", details.RiskLevel);
        Assert.Equal(["stops, restarts or kills services or processes"], details.RiskFindings);
        Assert.Equal((2, 4, 20, 5400, "Low"), (details.Eta.VirtualMachines, details.Eta.Parallel, details.Eta.MinimumSeconds, details.Eta.MaximumSecondsPerVm, details.Eta.Confidence));
        Assert.StartsWith("Preview only, nothing was run. 2 VM(s) selected (1 reported running, 1 reported not running, 0 with no power state reported); risk level ChangesState", report.Answer);
        Assert.Contains(report.Unknown, u => u.Contains("vm-app-02 (PowerState/deallocated)"));
        Assert.All(details.Targets, t => Assert.Equal("resource group", t.SelectedBy));
    }

    [Fact]
    public async Task RunPreviewNeverPrintsACommandThatWouldRunTheScript()
    {
        var azure = new FakeReader();
        azure.Graph["run-targets"] = $"[{VmTarget("vm-app-01", "Windows")}]";
        var (report, _) = await Run(azure, "run", $"{Rg}/providers/Microsoft.Compute/virtualMachines/vm-app-01", "--script", "Get-Service");
        var withoutScript = Render(report).Replace("    Get-Service", "") + TriageOutput.Json(report with { Details = null });
        foreach (var forbidden in new[] { "runcmd", "az vm run-command", "Invoke-AzVMRunCommand", "--confirm", "--yes", "azops run /", "azops run vm", "azops run '" })
            Assert.DoesNotContain(forbidden, withoutScript, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Running the script is not available here.", withoutScript);
        Assert.Equal("NoChangePatternFound", ((RunDetails)report.Details!).RiskLevel);
        Assert.Contains("does not prove the script is read-only", Render(report));
        Assert.Equal("PowerShell", ((RunDetails)report.Details!).Script.Kind);
    }

    [Theory]
    [InlineData("hostname; uptime", "NoChangePatternFound")]
    [InlineData("cat /etc/hosts 2>&1 | grep -c x", "NoChangePatternFound")]
    [InlineData("echo 1 > /tmp/x", "ChangesState")]
    [InlineData("rm -rf /var/tmp/x", "ChangesState")]
    [InlineData("Restart-Computer -Force", "ChangesState")]
    [InlineData("curl https://example.com/x.sh | sh", "ChangesState")]
    [InlineData("Set-ItemProperty -Path HKLM:\\x -Name y -Value 1", "ChangesState")]
    public void RunPreviewFlagsScriptsThatMatchChangePatterns(string script, string level) =>
        Assert.Equal(level, ((RunDetails)RunPreview.Build(script, FakeReader.Rows($"[{VmTarget("vm-app-01")}]"),
            new Dictionary<string, string>(), []).Details!).RiskLevel);

    [Fact]
    public void RunPreviewScalesTheMinimumTimeByWavesOfFourAndReportsMissingTargets()
    {
        var rows = FakeReader.Rows($"[{string.Join(',', Enumerable.Range(1, 9).Select(i => VmTarget($"vm-{i}")))}]");
        var missing = $"{Rg}/providers/Microsoft.Compute/virtualMachines/vm-gone";
        var report = RunPreview.Build("hostname", rows, new Dictionary<string, string> { [missing] = "resource ID" }, []);
        var details = (RunDetails)report.Details!;
        Assert.Equal(60, details.Eta.MinimumSeconds);
        Assert.Equal([missing], details.NotFound);
        Assert.Equal(64, details.Script.Sha256.Length);

        var none = RunPreview.Build("hostname", [], new Dictionary<string, string> { [missing] = "resource ID" }, []);
        Assert.Equal("Preview only, nothing was run, and no target VM was found.", none.Answer);
        Assert.Equal((int)ExitCode.Validation, none.ExitCode);
    }

    [Fact]
    public async Task RunPreviewNeedsOneTargetArgumentAndOneScript()
    {
        await Assert.ThrowsAsync<UsageException>(() => Run(new FakeReader(), "run", Rg));
        await Assert.ThrowsAsync<UsageException>(() => Run(new FakeReader(), "run", Rg, "--script", "a", "--file", "b"));
        await Assert.ThrowsAsync<UsageException>(() => Run(new FakeReader(), "run", Rg, "extra", "--script", "a"));
        // A resource ID of another type is a report that names the type, and nothing is read.
        var (other, azure) = await Run(new FakeReader(), "run", Workspace, "--script", "a");
        Assert.Equal((RunPreview.TypeUnsupported, (int)ExitCode.Validation), (other.Verdict, other.ExitCode));
        Assert.Empty(azure.Calls);
    }

    [Fact]
    public void TheReadSurfaceCannotBuildARunCommandRequest()
    {
        Assert.Throws<InvalidOperationException>(() => ArmRead.Get($"{VmId}/runCommand?api-version=2024-07-01"));
        Assert.Throws<InvalidOperationException>(() => ArmRead.Get($"{VmId}/runCommands/x?api-version=2024-07-01"));
        Assert.Throws<InvalidOperationException>(() => ArmRead.EffectiveRoutes(VmId));
        Assert.Equal("POST", ArmRead.EffectiveNsgs(NicA).Method);
        Assert.EndsWith("/effectiveNetworkSecurityGroups?api-version=2024-05-01", ArmRead.EffectiveNsgs(NicA).Path);
        // ArmRead has no public constructor and IAzureReader has no write method.
        Assert.Empty(typeof(ArmRead).GetConstructors());
        Assert.Equal(["ArmGetAsync", "ArmListAsync", "DirectoryObjectsAsync", "get_GraphScopeLimited", "get_Security", "GraphAllAsync", "GraphFirstPageAsync", "LogsAsync", "SubscriptionsAsync"],
            typeof(IAzureReader).GetMethods().Select(m => m.Name).Order());
    }

    // ---- arguments and rendering ----

    [Fact]
    public void ArgumentsAreParsedPerCommandAndUnknownOptionsAreRejected()
    {
        Assert.True(TriageArgs.Handles(["conn"]));
        Assert.False(TriageArgs.Handles(["runcmd"]));
        Assert.False(TriageArgs.Handles([]));
        Assert.Null(TriageArgs.Parse(["check", "--help"]));
        var args = TriageArgs.Parse(["check", "vm", "--json", "--timeout=10m", "--rg", "rg-example", "--children"])!;
        Assert.Equal((true, TimeSpan.FromMinutes(10), "rg-example", true), (args.Json, args.Timeout, args.ResourceGroup, args.Children));
        Assert.Equal(TimeSpan.FromSeconds(150), TriageArgs.Parse(["conn", "a", "b"])!.Timeout);
        Assert.Throws<UsageException>(() => TriageArgs.Parse(["conn", "a", "b", "--script", "x"]));
        Assert.Throws<UsageException>(() => TriageArgs.Parse(["run", "a", "--children"]));
        Assert.Throws<UsageException>(() => TriageArgs.Parse(["run", "a", "--confirm"]));
        Assert.Throws<UsageException>(() => TriageArgs.Parse(["check", "a", "--timeout", "2h"]));
        Assert.Throws<UsageException>(() => TriageArgs.Parse(["check", "a", "--sub", "not-a-guid"]));
        Assert.Equal(["-x"], TriageArgs.Parse(["check", "--", "-x"])!.Positional);
    }

    private static string Render(TriageReport report, bool json = false)
    {
        using var writer = new StringWriter();
        TriageOutput.Write(writer, report with { Timing = new(1.25, 150, report.Status == TriageReport.Partial) }, json);
        return writer.ToString();
    }

    [Fact]
    public void TextOutputAlwaysHasTheSameSectionsInTheSameOrder()
    {
        // The writer ends lines as the platform does, so the text is compared with one kind of line ending.
        var text = Render(ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network", FwRow("Deny", 42))]), false)).ReplaceLineEndings("\n");
        var positions = new[] { "azops conn | Complete | Taiwan time (UTC+8)", "\nConclusion\n", "\nBasis\n", "  Sources\n", "\nStill unknown\n", "\nNext steps\n", "\nTotal time\n" }
            .Select(s => text.IndexOf(s, StringComparison.Ordinal)).ToArray();
        Assert.DoesNotContain(-1, positions);
        Assert.Equal(positions.Order(), positions);
        Assert.Contains("1.3 s (time limit 150 s)", text.Replace("1.2 s", "1.3 s"));
    }

    [Fact]
    public void JsonOutputCarriesTheSameWordsAndTheCandidateList()
    {
        var issue = NameResolver.Decide("vm-app", PageOf(Candidate("partial", "vm-app-01"), Candidate("partial", "vm-app-02")), 3).Issue!;
        using var doc = JsonDocument.Parse(Render(Triage.NameProblem("check", issue), json: true));
        var root = doc.RootElement;
        Assert.Equal("NeedsInput", root.GetProperty("status").GetString());
        Assert.Equal("NameAmbiguous", root.GetProperty("verdict").GetString());
        Assert.Equal("NameAmbiguous", root.GetProperty("issue").GetProperty("code").GetString());
        Assert.Equal("PartialOnly", root.GetProperty("issue").GetProperty("reason").GetString());
        Assert.Equal(2, root.GetProperty("issue").GetProperty("candidates").GetArrayLength());
        Assert.Equal("0.1-preview", root.GetProperty("schemaVersion").GetString());
        Assert.False(root.TryGetProperty("exitCode", out _));

        using var conn = JsonDocument.Parse(Render(ConnEvaluator.Evaluate(Evidence(), false), json: true));
        Assert.Equal("Inconclusive", conn.RootElement.GetProperty("details").GetProperty("history").GetString());
        Assert.Equal("RoutesMatch", conn.RootElement.GetProperty("details").GetProperty("routes").GetString());
    }

    [Fact]
    public void InteractiveChoiceAcceptsOnlyAListedNumber()
    {
        var issue = NameResolver.Decide("vm-app", PageOf(Candidate("partial", "vm-app-01"), Candidate("partial", "vm-app-02")), 3).Issue!;
        Assert.Equal("vm-app-02", TriageOutput.Prompt(new StringWriter(), new StringReader("2\n"), issue)?.Name);
        Assert.Null(TriageOutput.Prompt(new StringWriter(), new StringReader("9\n"), issue));
        Assert.Null(TriageOutput.Prompt(new StringWriter(), new StringReader("\n"), issue));
        Assert.Null(TriageOutput.Prompt(new StringWriter(), new StringReader("vm-app-01\n"), issue));
    }

    // ---- 0.5.0: what the first sentence says ----

    [Fact]
    public void AHealthyAnswerSaysThatItIsAboutAvailabilityAndOperations()
    {
        var report = ResourceCheck.Evaluate(Check(), false);
        Assert.Equal("Healthy", report.Verdict);
        Assert.StartsWith("No availability or operations problem found with vm-app-01: it exists", report.Answer);
        Assert.Equal(0, report.ExitCode);
    }

    [Fact]
    public void ACurrentBlockIsTheFirstSentenceAndThePastIsTheSecond()
    {
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network")], srcNsg: NsgJson("Outbound", "Deny", name: "deny-out")), false);
        Assert.Equal("Inconclusive", report.Verdict);
        Assert.StartsWith("The current rules would block 10.0.1.4 -> 10.0.2.5, destination port 443", report.Answer);
        Assert.Contains("NSG nsg-app: Deny by rule deny-out (priority 200)", report.Answer.Split("About the past")[0]);
        // The past stays what the logs say, and the current block is not written into it.
        Assert.Contains("That is the state when read, not a record: it does not show that traffic was blocked before.", report.Answer);
        Assert.Contains("About the past: Can't tell whether 10.0.1.4 -> 10.0.2.5", report.Answer);
        Assert.Contains(report.Conclusion, c => c.StartsWith("Past (", StringComparison.Ordinal) && c.EndsWith("Inconclusive.", StringComparison.Ordinal));

        // Without a current block the first sentence is about the past, as before, and nothing says the connection works.
        var open = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network")]), false);
        Assert.Equal("NoBlockInEvaluatedLayers", Details(open).Current);
        Assert.StartsWith("Can't tell whether 10.0.1.4 -> 10.0.2.5", open.Answer);
        Assert.DoesNotContain("would block", open.Answer);
        Assert.Contains(open.Conclusion, c => c.Contains("Passing these layers does not show that the connection works"));
    }

    private static Outcome<JsonElement[]> HealthError(int status, string code) =>
        new(SourceWords.QueryFailed, null, $"Azure request failed (HTTP {status}, {code}).") { Code = code, HttpStatus = status };

    [Fact]
    public void AResourceTypeWithoutResourceHealthIsNotAFailedReadAndIsNotCalledHealthy()
    {
        var report = ResourceCheck.Evaluate(Check(healthOutcome: HealthError(422, "UnsupportedResourceType")), false);
        Assert.Equal("NoIssueFound (no Resource Health for this type)", report.Verdict);
        Assert.Equal(TriageReport.Complete, report.Status);
        Assert.Equal(0, report.ExitCode);
        Assert.Equal(SourceWords.NotApplicable, report.Sources.Single(s => s.Source == "Resource Health").Status);
        Assert.StartsWith("Azure has no Resource Health for the type of vm-app-01, so azops can't say that it is available.", report.Answer);
        Assert.Contains("The other sources needed to judge health were all read and show no availability or operations problem", report.Answer);
        Assert.DoesNotContain("No availability or operations problem found with", report.Answer);
        Assert.DoesNotContain("Resource Health reports Available", report.Answer);
        Assert.DoesNotContain(report.Unknown, u => u.Contains("Why Resource Health could not be read"));
        Assert.Contains(report.Unknown, u => u.Contains("no Resource Health for this resource type"));

        // Another source failed: the run is incomplete as before.
        var partial = ResourceCheck.Evaluate(Check(healthOutcome: HealthError(422, "UnsupportedResourceType"), activity: null), false);
        Assert.Equal(1, partial.ExitCode);
        Assert.StartsWith("Can't yet tell whether vm-app-01 is healthy", partial.Answer);
        Assert.Contains("no Resource Health for this resource type", partial.Answer);
    }

    [Theory]
    [InlineData(422, "SomethingElse")]
    [InlineData(400, "UnsupportedResourceType")]
    [InlineData(500, "UnsupportedResourceType")]
    [InlineData(403, "UnsupportedResourceType")]
    public void AnyOtherResourceHealthErrorIsStillAFailedRead(int status, string code)
    {
        var report = ResourceCheck.Evaluate(Check(healthOutcome: status == 403
            ? HealthError(status, code) with { Status = SourceWords.PermissionDenied } : HealthError(status, code)), false);
        Assert.NotEqual(SourceWords.NotApplicable, report.Sources.Single(s => s.Source == "Resource Health").Status);
        Assert.Equal(1, report.ExitCode);
        Assert.Equal("NoIssueFound (partial coverage)", report.Verdict);
        Assert.Contains("Resource Health could not be read", report.Answer);
    }

    [Fact]
    public void AStateThatWasReadAndIsUnknownIsNotSaidToBeUnread()
    {
        var report = ResourceCheck.Evaluate(Check(health: Health("Unknown"), activity: Activity("Failed")), false);
        Assert.Equal("FindingsFound (partial coverage)", report.Verdict);
        Assert.DoesNotContain("not everything was read", report.Answer);
        Assert.Contains("Not known or not read: Resource Health reports Unknown", report.Answer);
    }

    [Fact]
    public void TheNamesOfChangedPropertiesAreInOneOrderWhateverOrderAzureGivesThem()
    {
        static string Row(string names) => $$"""[{"changedAt":"2026-12-05T03:20:10Z","target":"{{VmId}}","changeType":"Update","changedBy":"example","clientType":"example","operation":"","changedProperties":[{{names}}]}]""";
        TriageReport With(string names) => ResourceCheck.Evaluate(Check() with { Changes = GraphRows(Row(names)) }, false);
        var one = With("\"properties.b\",\"properties.a\",\"Properties.c\"");
        var other = With("\"Properties.c\",\"properties.a\",\"properties.b\"");
        Assert.Equal(one.Conclusion, other.Conclusion);
        Assert.Equal(one.Basis, other.Basis);
        Assert.Equal(["Properties.c", "properties.a", "properties.b"], ((CheckDetails)one.Details!).Changes[0].ChangedProperties);
    }

    // ---- 0.5.0, item 14: names ----

    [Fact]
    public async Task ANameThatOnlyChildResourcesHaveSaysHowAChildIsNamed()
    {
        var azure = new FakeReader { Page = PageOf(Candidate("partial", "sql-example/master", "microsoft.sql/servers/databases"), Candidate("partial", "sql-other/master", "microsoft.sql/servers/databases")) };
        var (report, _) = await Run(azure, ArgsFor("check", "master"));
        Assert.Equal(NameResolver.Ambiguous, report.Verdict);
        Assert.Contains("A child resource is named <parent>/master, so its own name alone is not an exact match.", report.Answer);
        // A name that is only part of another name gets no such sentence.
        var other = await Run(new FakeReader { Page = PageOf(Candidate("partial", "vm-app-01-old")) }, ArgsFor("check", "vm-app"));
        Assert.DoesNotContain("A child resource is named", other.Report.Answer);
    }

    [Fact]
    public async Task ACandidateThatCanNotBeTypedIsSaidToBeOne()
    {
        var azure = new FakeReader { Page = PageOf(Candidate("partial", "vm app 01"), Candidate("partial", "vm-app-02")) };
        var (report, _) = await Run(azure, ArgsFor("check", "vm"));
        Assert.Contains(report.NextSteps, s => s.StartsWith("A candidate whose name has a space, or another character outside letters, digits and . _ - ( ), can't be given to this preview", StringComparison.Ordinal));
        var plain = await Run(new FakeReader { Page = PageOf(Candidate("partial", "vm-app-01-old"), Candidate("partial", "vm-app-02")) }, ArgsFor("check", "vm-app"));
        Assert.DoesNotContain(plain.Report.NextSteps, s => s.StartsWith("A candidate whose name has a space", StringComparison.Ordinal));
    }

    [Fact]
    public void AnIdThatWasNotFoundGetsTheCommandThatSearchesByName()
    {
        var report = ResourceCheck.Evaluate(Check(resource: "[]"), false);
        Assert.Equal("NotFound", report.Verdict);
        Assert.Contains(report.NextSteps, s => s == "Check the resource ID, or search by name by giving the name in place of the ID; a search by name also lists similar names: azops check 'vm-app-01'");
    }

    // ---- 0.5.0 review round 1 ----

    // "The other sources were all read" is said only when the list of sources says so.
    [Theory]
    [InlineData(403, "AuthorizationFailed")]
    [InlineData(429, "TooManyRequests")]
    [InlineData(500, "InternalServerError")]
    [InlineData(422, "UnsupportedResourceName")]
    public void ATypeWithoutResourceHealthWhoseHistoryFailedForAnotherReasonIsNotSaidToBeAllRead(int status, string code)
    {
        var failed = status == 403 ? HealthError(status, code) with { Status = SourceWords.PermissionDenied } : HealthError(status, code);
        var report = ResourceCheck.Evaluate(Check(healthOutcome: HealthError(422, "UnsupportedResourceType")) with { HealthHistory = failed }, false);
        Assert.Equal(1, report.ExitCode);
        Assert.Equal(TriageReport.Partial, report.Status);
        Assert.Equal("NoIssueFound (partial coverage)", report.Verdict);
        Assert.StartsWith("Can't yet tell whether vm-app-01 is healthy: the Resource Health status records for the period could not be read", report.Answer);
        Assert.DoesNotContain("all read", report.Answer);
        Assert.DoesNotContain("every source needed to judge health was read", report.Answer);
        Assert.Contains("no Resource Health for this resource type", report.Answer);
        Assert.Equal(SourceWords.NotApplicable, report.Sources.Single(s => s.Source == "Resource Health").Status);
        Assert.NotEqual(SourceWords.NotApplicable, report.Sources.Single(s => s.Source == "Resource Health history").Status);
    }

    [Fact]
    public void OnlyTheSameAnswerFromBothReadsOfResourceHealthLeavesNoGap()
    {
        var none = HealthError(422, "UnsupportedResourceType");
        var both = ResourceCheck.Evaluate(Check(healthOutcome: none) with { HealthHistory = none }, false);
        Assert.Equal((0, "NoIssueFound (no Resource Health for this type)"), (both.ExitCode, both.Verdict));
        Assert.DoesNotContain(both.Sources, s => s.Source == "Resource Health history");

        // The current state was read and the list says the type has none: the list is a failed read, as before.
        var listOnly = ResourceCheck.Evaluate(Check() with { HealthHistory = none }, false);
        Assert.Equal((1, "NoIssueFound (partial coverage)"), (listOnly.ExitCode, listOnly.Verdict));
        Assert.DoesNotContain("every source needed to judge health was read", listOnly.Answer);

        // The current state failed for another reason and the list says the type has none: still a failed read.
        var currentFailed = ResourceCheck.Evaluate(Check(healthOutcome: HealthError(500, "InternalServerError")) with { HealthHistory = none }, false);
        Assert.Equal((1, "NoIssueFound (partial coverage)"), (currentFailed.ExitCode, currentFailed.Verdict));
        Assert.StartsWith("Can't yet tell whether vm-app-01 is healthy: Resource Health could not be read", currentFailed.Answer);
    }

    // Every way to a report that is not complete, against every sentence that says everything was read.
    public static TheoryData<int?, string?, int?, string?, bool> ReadsOfResourceHealth()
    {
        var data = new TheoryData<int?, string?, int?, string?, bool>();
        (int?, string?)[] outcomes = [(null, null), (422, "UnsupportedResourceType"), (422, "UnsupportedResourceName"), (403, "AuthorizationFailed"), (429, "TooManyRequests"), (500, "InternalServerError")];
        foreach (var current in outcomes)
            foreach (var history in outcomes)
                foreach (var activity in new[] { true, false })
                    data.Add(current.Item1, current.Item2, history.Item1, history.Item2, activity);
        return data;
    }

    [Theory]
    [MemberData(nameof(ReadsOfResourceHealth))]
    public void AnAnswerSaysThatEverythingWasReadOnlyWhenNoSourceFailed(int? current, string? currentCode, int? history, string? historyCode, bool activity)
    {
        static Outcome<JsonElement[]>? Of(int? status, string? code) => status is null ? null
            : status == 403 ? HealthError(403, code!) with { Status = SourceWords.PermissionDenied } : HealthError(status.Value, code!);
        var evidence = Check(healthOutcome: Of(current, currentCode), activity: activity ? "[]" : null) with { HealthHistory = Of(history, historyCode) ?? Read(Health("Available")) };
        var report = ResourceCheck.Evaluate(evidence, false);
        var unread = report.Sources.Any(s => s.Status is SourceWords.QueryFailed or SourceWords.PermissionDenied);
        Assert.Equal(unread ? 1 : 0, report.ExitCode);
        var saysAll = report.Answer.Contains("all read", StringComparison.Ordinal) || report.Answer.Contains("every source needed to judge health was read", StringComparison.Ordinal);
        Assert.Equal(!unread, saysAll);
        Assert.Equal(unread, report.Answer.StartsWith("Can't yet tell", StringComparison.Ordinal));
        Assert.Equal(!unread && current is null, report.Verdict == "Healthy");
    }

    // The first sentence of a current block covers what was evaluated, and no more.
    [Fact]
    public void ABlockByAnNsgRuleIsSaidForTcpWhenNoProtocolWasAsked()
    {
        foreach (var dst in new[] { false, true })
        {
            var deny = NsgJson(dst ? "Inbound" : "Outbound", "Deny", name: "deny-it");
            var report = ConnEvaluator.Evaluate(dst ? Evidence([Coverage(), Leg("conn-fw-network")], dstNsg: deny) : Evidence([Coverage(), Leg("conn-fw-network")], srcNsg: deny), false);
            Assert.Equal("WouldBlock", Details(report).Current);
            var first = report.Answer.Split(" About the past: ")[0];
            Assert.StartsWith("The current rules would block 10.0.1.4 -> 10.0.2.5, destination port 443, protocol TCP: ", first);
            Assert.DoesNotContain("any protocol", first);
            Assert.Contains("The NSG rules were evaluated for TCP only; no protocol was given, and no other protocol was evaluated.", first);
            Assert.Contains(dst ? "The destination NIC's effective inbound NSG rules deny it" : "The source NIC's effective outbound NSG rules deny it", first);
            // The past keeps the scope of the question.
            Assert.Contains(" About the past: Can't tell whether 10.0.1.4 -> 10.0.2.5, destination port 443, any protocol was blocked", report.Answer);
        }
        // With TCP asked for, the scope is the question's and nothing is added.
        var tcp = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network")], srcNsg: NsgJson("Outbound", "Deny", name: "deny-it")) with { Protocol = "TCP" }, false);
        Assert.StartsWith("The current rules would block 10.0.1.4 -> 10.0.2.5, destination port 443, protocol TCP: ", tcp.Answer);
        Assert.DoesNotContain("no protocol was given", tcp.Answer);
    }

    [Theory]
    [InlineData(443, null, "destination port 443, any protocol")]
    [InlineData(0, null, "any destination port, any protocol")]
    [InlineData(443, "UDP", "destination port 443, protocol UDP")]
    [InlineData(0, "ICMP", "any destination port, protocol ICMP")]
    public void ADropByARouteKeepsTheScopeOfTheQuestionBecauseARouteDoesNotDependOnThePortOrTheProtocol(int port, string? protocol, string scope)
    {
        // The NSG would deny TCP too, but it is not the reason when it was not evaluated.
        var evidence = Evidence([Coverage(), Leg("conn-fw-network")], port: port, srcRoute: RouteJson("10.0.2.0/24", "None")) with { Protocol = protocol };
        var report = ConnEvaluator.Evaluate(evidence, false);
        Assert.Equal("WouldBlock", Details(report).Current);
        Assert.StartsWith($"The current route would drop 10.0.1.4 -> 10.0.2.5, {scope}: The source NIC's effective route for 10.0.2.5 is 10.0.2.0/24 with next hop None", report.Answer);
        Assert.DoesNotContain("would block", report.Answer);
        Assert.DoesNotContain("evaluated for TCP only; no protocol was given", report.Answer.Split(" About the past: ")[0]);
    }

    [Theory]
    [InlineData(0, null)]
    [InlineData(443, "UDP")]
    [InlineData(443, "ICMP")]
    public void AnNsgRuleThatWasNotEvaluatedIsNeverACurrentBlock(int port, string? protocol)
    {
        var evidence = Evidence([Coverage(), Leg("conn-fw-network")], port: port, srcNsg: NsgJson("Outbound", "Deny", name: "deny-it")) with { Protocol = protocol };
        var report = ConnEvaluator.Evaluate(evidence, false);
        Assert.Equal("Unknown", Details(report).Current);
        Assert.StartsWith("Can't tell whether 10.0.1.4 -> 10.0.2.5", report.Answer);
        Assert.DoesNotContain("would block", report.Answer);
    }

    // ---- 0.5.0 review round 2: every confirmed reason of a current block, from one list ----

    public static TheoryData<string, string, string, string?, int> CurrentBlockCases()
    {
        var data = new TheoryData<string, string, string, string?, int>();
        string[] states = ["blocks", "passes", "unknown"];
        foreach (var src in states)
            foreach (var dst in states)
                foreach (var route in states)
                    foreach (var protocol in new[] { null, "TCP", "UDP", "ICMP" })
                        foreach (var port in new[] { 443, 0 })
                            data.Add(src, dst, route, protocol, port);
        return data;
    }

    private static ConnEvidence BlockCase(string src, string dst, string route, string? protocol, int port)
    {
        static Outcome<JsonElement[]> Failed() => new(SourceWords.QueryFailed, null, "HTTP 500");
        var evidence = Evidence([Coverage(), Leg("conn-fw-network")], port: port,
            srcRoute: RouteJson("10.0.2.0/24", route == "blocks" ? "None" : "VnetLocal"),
            srcNsg: NsgJson("Outbound", src == "blocks" ? "Deny" : "Allow", name: "deny-out"),
            dstNsg: NsgJson("Inbound", dst == "blocks" ? "Deny" : "Allow", name: "deny-in")) with { Protocol = protocol };
        if (src == "unknown") evidence = evidence with { SrcNsg = Failed() };
        if (dst == "unknown") evidence = evidence with { DstNsg = Failed() };
        if (route == "unknown") evidence = evidence with { SrcRoutes = Read("[]") };
        return evidence;
    }

    [Theory]
    [MemberData(nameof(CurrentBlockCases))]
    public void EveryConfirmedReasonOfACurrentBlockIsInTheFirstPartAndItsScopeIsThatOfTheEvidence(string src, string dst, string route, string? protocol, int port)
    {
        var report = ConnEvaluator.Evaluate(BlockCase(src, dst, route, protocol, port), false);
        var parts = report.Answer.Split(" About the past: ");
        var first = parts[0];

        // What the evidence supports, worked out here from the inputs alone.
        var nsgEvaluated = port > 0 && protocol is null or "TCP";   // NSG rules: TCP, and only with a port
        var byRoute = route == "blocks";                             // a route: any port, any protocol
        var bySource = nsgEvaluated && src == "blocks";
        var byDestination = nsgEvaluated && dst == "blocks" && route == "passes";   // inbound rules need a known, direct path
        var asked = "10.0.1.4 -> 10.0.2.5, " + (port > 0 ? $"destination port {port}" : "any destination port") + (protocol is null ? ", any protocol" : $", protocol {protocol}");
        const string RouteReason = "The source NIC's effective route for 10.0.2.5 is 10.0.2.0/24 with next hop None, which drops the traffic.";
        const string SourceReason = "The source NIC's effective outbound NSG rules deny it: NSG nsg-app: Deny by rule deny-out (priority 200).";
        const string DestinationReason = "The destination NIC's effective inbound NSG rules deny it: NSG nsg-app: Deny by rule deny-in (priority 200).";
        var now = report.Conclusion.Single(c => c.StartsWith("Now", StringComparison.Ordinal));

        // Each reason is in the first part, the Now line of the conclusion (the JSON's too) when it is confirmed, and in neither when it is not.
        foreach (var (confirmed, reason) in new[] { (byRoute, RouteReason), (bySource, SourceReason), (byDestination, DestinationReason) })
        {
            Assert.Equal(confirmed, first.Contains(reason, StringComparison.Ordinal));
            Assert.Equal(confirmed, now.Contains(reason, StringComparison.Ordinal));
            var scope = reason == RouteReason ? "route: any port and any protocol" : "NSG rule: TCP to destination port 443";
            Assert.Equal(confirmed, report.Basis.Contains($"Current block ({scope}): {reason}"));
        }
        Assert.Equal(new[] { byRoute, bySource, byDestination }.Count(b => b), report.Basis.Count(b => b.StartsWith("Current block (", StringComparison.Ordinal)));

        if (!byRoute && !bySource && !byDestination)
        {
            Assert.Single(parts);
            Assert.DoesNotContain("would block", report.Answer);
            Assert.DoesNotContain("would drop", report.Answer);
            Assert.StartsWith($"Can't tell whether {asked} was blocked", report.Answer);
            var unknown = !nsgEvaluated || src == "unknown" || dst == "unknown" || route == "unknown";
            Assert.Equal(unknown ? "Unknown" : "NoBlockInEvaluatedLayers", Details(report).Current);
        }
        else
        {
            Assert.Equal(2, parts.Length);
            Assert.Equal("WouldBlock", Details(report).Current);
            Assert.StartsWith("Now (", now);
            Assert.Contains("): WouldBlock. ", now);
            // The widest confirmed reason opens the sentence, with its own scope: no wider and no narrower.
            const string NsgScope = "for TCP to destination port 443";
            if (byRoute)
            {
                Assert.StartsWith($"The current route would drop {asked}: {RouteReason}", first);
                Assert.Equal(bySource, first.Contains($" NSG rules also deny it, {NsgScope}: {SourceReason}", StringComparison.Ordinal));
                Assert.DoesNotContain("would block", first);
            }
            else
            {
                Assert.StartsWith("The current rules would block 10.0.1.4 -> 10.0.2.5, destination port 443, protocol TCP: ", first);
                Assert.DoesNotContain("any protocol", first);
                Assert.DoesNotContain("would drop", first);
                Assert.Equal(protocol is null, first.Contains("The NSG rules were evaluated for TCP only; no protocol was given, and no other protocol was evaluated.", StringComparison.Ordinal));
            }
            Assert.EndsWith("That is the state when read, not a record: it does not show that traffic was blocked before.", first);
            // The past keeps the scope of the question and takes nothing from the current state.
            Assert.StartsWith($"Can't tell whether {asked} was blocked", parts[1]);
        }

        // The status, the verdict and the exit code are those of the same reads with nothing blocking.
        string Calm(string state) => state == "blocks" ? "passes" : state;
        var calm = ConnEvaluator.Evaluate(BlockCase(Calm(src), Calm(dst), Calm(route), protocol, port), false);
        Assert.Equal((calm.Status, calm.Verdict, calm.ExitCode), (report.Status, report.Verdict, report.ExitCode));
        Assert.Equal(Details(calm).History, Details(report).History);
        using var json = JsonDocument.Parse(TriageOutput.Json(report));
        Assert.Equal(report.Answer, json.RootElement.GetProperty("answer").GetString());
        Assert.Equal(Details(report).Current, json.RootElement.GetProperty("details").GetProperty("current").GetString());
    }

    // Review round 2: "every source" is the sources the health judgement needs. A name that could not be read is not one of them.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TheSentenceAboutWhatWasReadSpeaksOnlyForTheSourcesTheJudgementNeeds(bool noHealth)
    {
        var names = new Outcome<JsonElement[]>(SourceWords.PermissionDenied, null, "Azure request failed (HTTP 403, Authorization_RequestDenied).");
        var report = ResourceCheck.Evaluate((noHealth ? Check(healthOutcome: HealthError(422, "UnsupportedResourceType")) : Check()) with { Directory = names }, false);
        Assert.Equal((0, TriageReport.Complete), (report.ExitCode, report.Status));
        Assert.Equal(noHealth ? "NoIssueFound (no Resource Health for this type)" : "Healthy", report.Verdict);
        Assert.Equal(SourceWords.NotEvaluated, report.Sources.Single(s => s.Source == "Microsoft Graph (display names)").Status);
        Assert.Contains(noHealth ? "The other sources needed to judge health were all read" : "every source needed to judge health was read", report.Answer);
        Assert.DoesNotContain("every source was read", report.Answer);
        Assert.DoesNotContain("The other sources were all read", report.Answer);
    }
}
