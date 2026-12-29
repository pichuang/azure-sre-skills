using System.Net;
using System.Text.Json;
using Azure.Core;

namespace AzOps.Tests;

// Round 1 of the review of the setting checks. Each test is a case in which a reply that is not complete, not about
// the resource, or not well formed was used as if it were. All data is synthetic.
public class SecuritySettingsReviewRound1Tests
{
    private static readonly SettingRule S1 = SecurityRules.For(Cfg.StorageType)[0];
    private static readonly SettingRule K5 = SecurityRules.For(Cfg.VaultType)[4];

    private static SecurityRead HighUnhealthy(SettingRule rule, string resource) =>
        Sec.Rows(Sec.Assessment(rule.AssessmentKey!, rule.Name, severity: "High", resource: resource));

    private static JsonElement Security(RunOutput run) => run.Json().GetProperty("security");
    private static string State(RunOutput run, string source) => SecAzure.SourceOf(run, source).GetProperty("state").GetString()!;

    // ---- 1. A contradiction and a "no hit" need a row that is whole, of the resource, and single ----

    [Theory]
    [InlineData("PagingIncomplete")]
    [InlineData("ScopePartial")]
    public void R1_ASettingFromAReadThatIsNotCompleteNeverContradictsDefenderAndIsNeverANoHit(string name)
    {
        var problem = Enum.Parse<ReadProblem>(name);
        var row = Sec.Rows(problem, Cfg.Row(Cfg.Storage, Cfg.StorageType));
        var report = Cfg.Report(Cfg.Storage, row, HighUnhealthy(S1, Cfg.Storage));
        var item = Assert.Single(report.Findings);
        // The verdict keeps its class. The check of the same key that was not read is named beside it, and never as a value.
        Assert.Equal((FindingClass.ConfirmedRisk, false), (item.Class, item.Contradiction));
        Assert.Equal([EvidenceKind.DefenderVerdict, EvidenceKind.SettingNotRead], item.Evidence.Select(e => e.Kind));
        Assert.DoesNotContain(report.CheckedNoneFound, n => n.Kind == CheckedNoneKind.SettingNoHit);
        Assert.All(SecurityRules.For(Cfg.StorageType), rule => Assert.Equal("NotRead", Cfg.Where(report, rule.Id)));
        Assert.DoesNotContain("found nothing to flag", Sec.Text(report));
    }

    [Theory]
    [InlineData("PagingIncomplete")]
    [InlineData("ScopePartial")]
    public void R1_AHitFromAReadThatIsNotCompleteStaysAndSaysWhatIsMissing(string name)
    {
        var problem = Enum.Parse<ReadProblem>(name);
        var row = Sec.Rows(problem, Cfg.Row(Cfg.Storage, Cfg.StorageType, ("supportsHttpsTrafficOnly", false)));
        var report = Cfg.Report(Cfg.Storage, row);
        var item = Cfg.Found(report, "S1")!;
        Assert.Equal(FindingClass.ConfirmedRisk, item.Class);
        Assert.Contains($"The read of the settings was not complete ({problem})", Sec.Text(report));
        // The other rules read a value that meets no rule. From this read that is not a "no hit".
        Assert.All(SecurityRules.For(Cfg.StorageType).Skip(1), rule => Assert.Equal("NotRead", Cfg.Where(report, rule.Id)));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void R1_TwoRowsOfTheResourceThatDifferAreUnknownInEitherOrder(bool goodFirst)
    {
        var good = Cfg.Row(Cfg.Storage, Cfg.StorageType);
        var bad = Cfg.Row(Cfg.Storage, Cfg.StorageType, ("supportsHttpsTrafficOnly", false));
        var report = Cfg.Report(Cfg.Storage, goodFirst ? Sec.Rows(good, bad) : Sec.Rows(bad, good), HighUnhealthy(S1, Cfg.Storage));
        var item = Assert.Single(report.Findings);
        Assert.Equal((FindingKind.Defender, FindingClass.ConfirmedRisk, false), (item.Kind, item.Class, item.Contradiction));
        Assert.DoesNotContain(report.CheckedNoneFound, n => n.Kind == CheckedNoneKind.SettingNoHit);
        Assert.All(SecurityRules.For(Cfg.StorageType), rule => Assert.Equal("NotRead", Cfg.Where(report, rule.Id)));
        Assert.Contains("S1 \"Secure transfer to storage accounts should be enabled\": ConflictingRows", Sec.Text(report));
    }

    [Fact]
    public void R1_TheSameRowTwiceIsOneRow()
    {
        var row = Cfg.Row(Cfg.Storage, Cfg.StorageType);
        var report = Cfg.Report(Cfg.Storage, Sec.Rows(row, row));
        Assert.All(SecurityRules.For(Cfg.StorageType), rule => Assert.Equal("NoHit", Cfg.Where(report, rule.Id)));
    }

    [Fact]
    public void R1_ARowOfAnotherResourceNextToTheOwnRowLeavesHitsAndTakesAwayNoHits()
    {
        var other = Cfg.Row(Cfg.Storage.Replace("stexample01", "stexample02"), Cfg.StorageType);
        var report = Cfg.Report(Cfg.Storage, Sec.Rows(Cfg.Row(Cfg.Storage, Cfg.StorageType, ("allowSharedKeyAccess", true)), other), HighUnhealthy(S1, Cfg.Storage));
        Assert.Equal("Hit", Cfg.Where(report, "S5"));
        Assert.Equal("NotRead", Cfg.Where(report, "S1"));
        Assert.DoesNotContain(report.Findings, f => f.Contradiction);
        Assert.Equal(SourceState.RowsNotUsed, report.Sources.Single(s => s.Source == SourceKind.ResourceSettings).State);
        Assert.Equal(SecurityStatus.Partial, report.Status);
    }

    // ---- 2. The identity of a row is checked before anything else is done with it ----

    [Theory]
    [InlineData("\"\"")]
    [InlineData("null")]
    [InlineData("7")]
    [InlineData("\"/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/rg-example/providers/microsoft.compute/virtualmachines/vm-other\"")]
    public void R2_ARowWithoutTheResourceCantHideARowOfTheResourceWithTheSameId(string resourceId)
    {
        var real = Sec.Assessment("h1", "Example high severity recommendation");
        using var doc = JsonDocument.Parse(real);
        var fields = doc.RootElement.EnumerateObject().Select(p => p.Name == "resourceId" ? $"\"resourceId\":{resourceId}" : p.Name == "statusCode" ? "\"statusCode\":\"Healthy\"" : $"\"{p.Name}\":{p.Value.GetRawText()}");
        var stranger = "{" + string.Join(",", fields) + "}";
        foreach (var rows in new[] { Sec.Rows(stranger, real), Sec.Rows(real, stranger) })
        {
            var report = SecurityCheck.Evaluate(Sec.Ev(assessments: rows));
            var item = Assert.Single(report.Findings);
            Assert.Equal((FindingClass.ConfirmedRisk, Severity.High), (item.Class, item.Severity));
            Assert.Equal((1, 1, 0), (report.Assessments!.Total, report.Assessments.Unhealthy, report.Assessments.Healthy));
            var source = report.Sources.Single(s => s.Source == SourceKind.DefenderAssessments);
            Assert.Equal((SourceState.RowsNotUsed, 1, 1), (source.State, source.Rows, source.NotUsed));
            Assert.Equal(1, Sec.NotChecked(report, NotCheckedWhat.DefenderAssessments, NotCheckedWhy.NotThisResource)!.Count);
        }
    }

    [Fact]
    public void R2_AnAlertWithoutTheResourceCantHideAnAlertOfTheResourceWithTheSameId()
    {
        var real = Sec.Alert("/alerts/a1", "Example alert");
        var stranger = Sec.Alert("/alerts/a1", "Example alert of another resource", resource: Sec.Vm.Replace("vm-app-01", "vm-app-02"));
        foreach (var rows in new[] { Sec.Rows(stranger, real), Sec.Rows(real, stranger) })
        {
            var report = SecurityCheck.Evaluate(Sec.Ev(alerts: rows));
            Assert.Equal("Example alert", Assert.Single(report.Alerts).Name.Value);
            var source = report.Sources.Single(s => s.Source == SourceKind.DefenderAlerts);
            Assert.Equal((SourceState.RowsNotUsed, 1, 1), (source.State, source.Rows, source.NotUsed));
        }
    }

    [Fact]
    public void R2_TwoRowsWithTheSameIdThatDifferAreBothKept()
    {
        var report = SecurityCheck.Evaluate(Sec.Ev(assessments: Sec.Rows(
            Sec.Assessment("h1", "Example recommendation", "Healthy"), Sec.Assessment("h1", "Example recommendation", "Unhealthy"))));
        Assert.Equal((2, 1, 1), (report.Assessments!.Total, report.Assessments.Unhealthy, report.Assessments.Healthy));
        Assert.Single(report.Findings);
        Assert.DoesNotContain(report.CheckedNoneFound, n => n.Kind == CheckedNoneKind.DefenderNoUnhealthy);
    }

    [Fact]
    public async Task R2_APolicyRowOfAnotherResourceAsksForNoNameTakesNoPlaceAndTheSourceIsNotComplete()
    {
        static string Definition(int n) => $"/providers/microsoft.authorization/policydefinitions/00000000-0000-0000-0000-0000000000{n:x2}";
        var elsewhere = Sec.Vm.Replace("vm-app-01", "vm-app-02");
        // Five rows of another resource, newer than the one row of this resource. Without the check they take all five names.
        var rows = Enumerable.Range(1, 5).Select(i => Sec.Policy(assignment: $"/assignments/x{i}", definition: Definition(i), at: "2026-01-14T12:00:00Z",
                definitionName: Definition(i).Split('/')[^1], resource: elsewhere))
            .Append(Sec.Policy(assignment: "/assignments/own", definition: Definition(9), at: "2026-01-01T00:00:00Z", definitionName: Definition(9).Split('/')[^1])).ToArray();
        var azure = new SecAzure
        {
            On = (source, r, _) => source switch
            {
                "policy" => Sec.Graph(rows),
                "definition" => RecordingHandler.Ok(JsonSerializer.Serialize(new { id = r.Path, type = "Microsoft.Authorization/policyDefinitions", properties = new { displayName = "Example definition " + r.Path[^2..] } })),
                _ => null
            }
        };
        var run = await azure.RunAsync(json: true);
        var asked = run.Requests.Where(r => SecAzure.Source(r) == "definition").Select(r => r.Path).ToArray();
        Assert.Equal([Definition(9)], asked, StringComparer.OrdinalIgnoreCase);
        var source = SecAzure.SourceOf(run, "PolicyStates");
        Assert.Equal(("RowsNotUsed", 1, 5), (source.GetProperty("state").GetString(), source.GetProperty("rows").GetInt32(), source.GetProperty("notUsed").GetInt32()));
        Assert.Equal("Partial", Security(run).GetProperty("status").GetString());
        Assert.Equal("Example definition 09", Assert.Single(Security(run).GetProperty("findings").EnumerateArray().ToArray()).GetProperty("name").GetString());
        Assert.False(Security(run).TryGetProperty("policyDisplayNamesNotAsked", out var left) && left.GetInt32() > 0);
    }

    // ---- 3. A row of a list is used only when it is whole: the ID of a direct child, its type, its values ----

    public static TheoryData<string, string> BadDiagnosticRows => new()
    {
        { "an ID with more segments", Cfg.Diagnostic("extra/nested", ("AuditEvent", null, true)) },
        { "an ID of another vault", Cfg.Diagnostic("x", ("AuditEvent", null, true)).Replace("kv-example-01", "kv-example-02") },
        { "an ID that ends at the list", Cfg.Diagnostic("", ("AuditEvent", null, true)) },
        { "another type", Cfg.Diagnostic("x", ("AuditEvent", null, true)).Replace("Microsoft.Insights/diagnosticSettings", "Microsoft.Insights/other") },
        { "no type", Cfg.Diagnostic("x", ("AuditEvent", null, true)).Replace("\"type\":\"Microsoft.Insights/diagnosticSettings\",", "") },
        { "logs that are not a list", """{"id":"ID","type":"Microsoft.Insights/diagnosticSettings","properties":{"logs":{"category":"AuditEvent","enabled":true}}}""".Replace("ID", (Cfg.Vault + "/providers/microsoft.insights/diagnosticSettings/x").ToLowerInvariant()) },
        { "a log that is not an object", """{"id":"ID","type":"Microsoft.Insights/diagnosticSettings","properties":{"logs":["AuditEvent"]}}""".Replace("ID", (Cfg.Vault + "/providers/microsoft.insights/diagnosticSettings/x").ToLowerInvariant()) }
    };

    [Theory]
    [MemberData(nameof(BadDiagnosticRows))]
    public void R3_ADiagnosticSettingThatIsNotAWholeRowOfTheVaultProvesNothing(string what, string row)
    {
        // Alone: neither "an audit log is on" nor "none is".
        var alone = Cfg.Report(Cfg.Vault, arm: (SourceKind.DiagnosticSettings, Sec.Rows(row)));
        Assert.True(Cfg.Where(alone, "K5") == "NotRead", what);
        Assert.Equal(SourceState.RowsNotUsed, alone.Sources.Single(s => s.Source == SourceKind.DiagnosticSettings).State);
        // Next to a whole row with an audit log: the list is still not complete, so it is not a "no hit".
        var beside = Cfg.Report(Cfg.Vault, arm: (SourceKind.DiagnosticSettings, Sec.Rows(row, Cfg.Diagnostic("to-workspace", ("AuditEvent", null, true)))));
        Assert.True(Cfg.Where(beside, "K5") == "NotRead", what);
        Assert.Contains("enabled audit log = found", Sec.Text(beside));
        // With the Unhealthy assessment of the same key nothing is merged and nothing contradicts.
        var under = Cfg.Report(Cfg.Vault, null, HighUnhealthy(K5, Cfg.Vault), (SourceKind.DiagnosticSettings, Sec.Rows(row)));
        Assert.Equal((FindingKind.Defender, false), (Assert.Single(under.Findings).Kind, under.Findings[0].Contradiction));
    }

    [Theory]
    [InlineData("PagingIncomplete")]
    [InlineData("RowsRejected")]
    public void R3_AnAuditLogInAListThatIsNotCompleteIsShownAndIsNotANoHit(string name)
    {
        var problem = Enum.Parse<ReadProblem>(name);
        var report = Cfg.Report(Cfg.Vault, arm: (SourceKind.DiagnosticSettings, Sec.Rows(problem, Cfg.Diagnostic("to-workspace", ("AuditEvent", null, true)))));
        Assert.Equal("NotRead", Cfg.Where(report, "K5"));
        Assert.Contains("enabled audit log = found", Sec.Text(report));
    }

    public static TheoryData<string, string> BadFirewallRows => new()
    {
        { "words in place of addresses", Cfg.Firewall("a", "first", "last") },
        { "an address with five parts", Cfg.Firewall("a", "10.0.0.0.1", "10.0.0.2") },
        { "a part over 255", Cfg.Firewall("a", "10.0.0.256", "10.0.1.1") },
        { "a short form", Cfg.Firewall("a", "10.1", "10.2") },
        { "an IPv6 address", Cfg.Firewall("a", "::1", "::2") },
        { "an end before the start", Cfg.Firewall("a", "10.0.0.9", "10.0.0.1") },
        { "spaces", Cfg.Firewall("a", " 0.0.0.0", "255.255.255.255") },
        { "an ID with more segments", Cfg.Firewall("a/b", "0.0.0.0", "255.255.255.255") },
        { "an ID of another server", Cfg.Firewall("a", "0.0.0.0", "255.255.255.255", Cfg.Server.Replace("sql-example-01", "sql-example-02")) },
        { "another type", Cfg.Firewall("a", "0.0.0.0", "255.255.255.255").Replace("servers/firewallRules\"", "servers/other\"") },
        { "no type", Cfg.Firewall("a", "0.0.0.0", "255.255.255.255").Replace("\"type\":\"Microsoft.Sql/servers/firewallRules\",", "") }
    };

    [Theory]
    [MemberData(nameof(BadFirewallRows))]
    public void R3_AFirewallRuleThatIsNotAWholeRowOfTheServerIsCountedAsNotReadable(string what, string row)
    {
        var report = Cfg.Report(Cfg.Server, Sec.Rows(Cfg.Row(Cfg.Server, Cfg.ServerType, ("publicNetworkAccess", "Enabled"))),
            arm: (SourceKind.SqlFirewallRules, Sec.Rows(row, Cfg.Firewall("office", "10.0.0.1", "10.0.0.9"))));
        var fields = Cfg.Fields(Cfg.Found(report, "Q1")!.Evidence[0].Fields!);
        Assert.True(fields.Contains("firewall rules that cover every IPv4 address (count) = 0", StringComparison.Ordinal), what + ": " + fields);
        Assert.Contains("other firewall rules (count) = 1", fields);
        Assert.Contains("firewall rules azops can't read (count) = 1", fields);
        var source = report.Sources.Single(s => s.Source == SourceKind.SqlFirewallRules);
        Assert.Equal((SourceState.RowsNotUsed, 1, 1), (source.State, source.Rows, source.NotUsed));
        Assert.DoesNotContain("10.0.0", Sec.Everything(report));
    }

    [Fact]
    public void R3_FirewallRulesAreCountedOnceAndTwoRulesWithOneIdThatDifferAreNotReadable()
    {
        var all = Cfg.Firewall("all", "0.0.0.0", "255.255.255.255");
        var report = Cfg.Report(Cfg.Server, Sec.Rows(Cfg.Row(Cfg.Server, Cfg.ServerType, ("publicNetworkAccess", "Enabled"))),
            arm: (SourceKind.SqlFirewallRules, Sec.Rows(all, all, Cfg.Firewall("x", "10.0.0.1", "10.0.0.2"), Cfg.Firewall("x", "0.0.0.0", "0.0.0.0"))));
        var fields = Cfg.Fields(Cfg.Found(report, "Q1")!.Evidence[0].Fields!);
        Assert.Contains("firewall rules that cover every IPv4 address (count) = 1", fields);
        Assert.Contains("which allow Azure services (count) = 0", fields);
        Assert.Contains("other firewall rules (count) = 0", fields);
        Assert.Contains("firewall rules azops can't read (count) = 2", fields);
    }

    [Theory]
    [InlineData("firewall", "Q1", "SqlFirewallRules")]
    [InlineData("auditlogs", "K5", "DiagnosticSettings")]
    [InlineData("roles", "", "RoleAssignments")]
    public async Task R3_ARowOfAnArmListThatIsNotAnObjectIsCountedAndTheRowsBesideItAreKept(string source, string rule, string name)
    {
        var id = source == "firewall" ? Cfg.Server : source == "auditlogs" ? Cfg.Vault : Cfg.Storage;
        var good = source switch
        {
            "firewall" => Cfg.Firewall("all", "0.0.0.0", "255.255.255.255"),
            "auditlogs" => Cfg.Diagnostic("to-workspace", ("AuditEvent", null, true)),
            _ => Sec.Role(1, id)
        };
        var plan = SecurityRules.Plan(id, Cfg.Type(id))!;
        var azure = new SecAzure
        {
            Target = (id, Cfg.Type(id)),
            On = (s, _, _) => s == source ? Sec.List([good, "null", "7", "\"text\"", "[]"])
                : s == "config" ? Sec.Graph([Cfg.Row(plan.TargetId, plan.TargetType, source == "firewall" ? [("publicNetworkAccess", "Enabled")] : [])]) : null
        };
        var run = await azure.RunAsync(json: true);
        var reported = SecAzure.SourceOf(run, name);
        Assert.Equal(("RowsNotUsed", 1, 4), (reported.GetProperty("state").GetString(), reported.GetProperty("rows").GetInt32(), reported.GetProperty("notUsed").GetInt32()));
        Assert.Equal("Partial", Security(run).GetProperty("status").GetString());
        if (source == "firewall")
            Assert.Contains("firewall rules that cover every IPv4 address (count) = 1", run.Json().GetRawText().Replace("\"},{\"field\":\"", "; ").Replace("\",\"value\":\"", " = "));
        if (source == "auditlogs")
            // The audit log of the whole row is shown, and the list is not said to hold one for sure.
            Assert.Contains(Security(run).GetProperty("notChecked").EnumerateArray(), n => n.TryGetProperty("rule", out var r) && r.GetProperty("id").GetString() == rule);
        if (source == "roles")
        {
            // The numbers are of the row that was used, and the rows that were not are counted beside them.
            var roles = Security(run).GetProperty("roleAssignments");
            Assert.Equal((1, 4, 0, 0), (roles.GetProperty("total").GetInt32(), roles.GetProperty("notObjects").GetInt32(), roles.GetProperty("conflicting").GetInt32(), roles.GetProperty("idMismatch").GetInt32()));
        }
    }

    [Theory]
    [InlineData("assessments", "DefenderAssessments")]
    [InlineData("alerts", "DefenderAlerts")]
    [InlineData("policy", "PolicyStates")]
    [InlineData("plans", "DefenderPlans")]
    [InlineData("config", "ResourceSettings")]
    public async Task R3_ARowOfAGraphReplyThatIsNotAnObjectIsCountedAndTheRowsBesideItAreKept(string source, string name)
    {
        var good = source switch
        {
            "assessments" => Sec.Assessment("h1", "Example recommendation", resource: Cfg.Storage),
            "alerts" => Sec.Alert("/alerts/a1", "Example alert", resource: Cfg.Storage),
            "policy" => Sec.Policy(resource: Cfg.Storage),
            "plans" => Sec.Plan("StorageAccounts", "Standard"),
            _ => Cfg.Row(Cfg.Storage, Cfg.StorageType, ("allowSharedKeyAccess", true))
        };
        var azure = new SecAzure
        {
            Target = (Cfg.Storage, Cfg.StorageType),
            On = (s, _, _) => s == source ? Sec.Graph([good, "null", "7"]) : s == "config" ? Sec.Graph([Cfg.Row(Cfg.Storage, Cfg.StorageType)]) : null
        };
        var run = await azure.RunAsync(json: true);
        var reported = SecAzure.SourceOf(run, name);
        Assert.Equal(("RowsNotUsed", 1, 2), (reported.GetProperty("state").GetString(), reported.GetProperty("rows").GetInt32(), reported.GetProperty("notUsed").GetInt32()));
        Assert.Equal("Partial", Security(run).GetProperty("status").GetString());
        var json = Security(run);
        switch (source)
        {
            case "assessments":
                Assert.Equal(1, json.GetProperty("assessments").GetProperty("unhealthy").GetInt32());
                break;
            case "alerts":
                Assert.Equal(1, json.GetProperty("alerts").GetArrayLength());
                break;
            case "policy":
                Assert.Equal(1, json.GetProperty("policy").GetProperty("nonCompliant").GetInt32());
                break;
            case "config":
                // The hit stays; what met no rule is not a "no hit" of a reply with rows that were not usable.
                Assert.Contains(json.GetProperty("findings").EnumerateArray(), f => f.TryGetProperty("rule", out var r) && r.GetProperty("id").GetString() == "S5");
                Assert.DoesNotContain(json.GetProperty("checkedNoneFound").EnumerateArray(), n => n.TryGetProperty("rule", out _));
                break;
        }
    }

    // ---- 4. No request whose documented reply can hold a secret ----

    [Fact]
    public void R4_TheConfigurationOfASiteAndTheAuditingSettingsOfAServerAreNotAmongTheAllowedRequests()
    {
        const string Host = "https://management.azure.com";
        foreach (var path in new[]
        {
            Cfg.Site + "/config/web", Cfg.Slot + "/config/web", Cfg.Site.ToLowerInvariant() + "/config/web", Cfg.Site + "/config", Cfg.Slot + "/config",
            Cfg.Server + "/auditingSettings/default", Cfg.Server + "/auditingSettings", Cfg.Server + "/extendedAuditingSettings/default",
            Cfg.Database + "/auditingSettings/default"
        })
            foreach (var method in new[] { RequestMethod.Get, RequestMethod.Post, RequestMethod.Put })
                Assert.False(AzureOperations.SecurityAllowed(method, new($"{Host}{path}?api-version=2023-12-01")), $"{method} {path}");
        Assert.All(new[] { Cfg.Site, Cfg.Slot, Cfg.Server, Cfg.Database, Cfg.Storage, Cfg.Vault }, id =>
            Assert.DoesNotContain(SecurityRules.Plan(id, Cfg.Type(id))!.Arm, read => read.Request.Path.Contains("/config", StringComparison.OrdinalIgnoreCase) ||
                read.Request.Path.Contains("auditingSettings", StringComparison.OrdinalIgnoreCase)));
    }

    [Theory]
    [InlineData("site")]
    [InlineData("slot")]
    [InlineData("server")]
    [InlineData("database")]
    public async Task R4_NoRunSendsARequestForTheSiteConfigurationOrTheAuditingSettings(string resource)
    {
        var id = resource switch { "site" => Cfg.Site, "slot" => Cfg.Slot, "server" => Cfg.Server, _ => Cfg.Database };
        var run = await new SecAzure { Target = (id, Cfg.Type(id)) }.RunAsync(json: true);
        Assert.DoesNotContain(run.Requests, r => r.Path.Contains("/config/", StringComparison.OrdinalIgnoreCase) || r.Path.EndsWith("/config", StringComparison.OrdinalIgnoreCase) ||
            r.Path.Contains("auditingSettings", StringComparison.OrdinalIgnoreCase) || r.Path.Contains("/list", StringComparison.OrdinalIgnoreCase));
        Assert.All(run.Requests, r => Assert.True(r.Method == "GET" || r.Path.EndsWith("/providers/Microsoft.ResourceGraph/resources", StringComparison.Ordinal), r.Path));
    }

    // ---- 5. What did not block: faults, perimeters, names, keys ----

    private sealed class FaultyReader(bool later) : ISecurityReader
    {
        public int Asked;
        private Task<SecurityRead> Fail()
        {
            Asked++;
            return later ? Task.FromException<SecurityRead>(new InvalidOperationException("synthetic fault")) : throw new InvalidOperationException("synthetic fault");
        }
        public Task<SecurityRead> GraphAsync(KqlQuery query, string[] subscriptions, SecurityBudget budget) => Fail();
        public Task<SecurityRead> ArmListAsync(ArmRead request, SecurityBudget budget) => Fail();
        public Task<JsonElement?> ArmObjectAsync(ArmRead request, SecurityBudget budget) => throw new InvalidOperationException("synthetic fault");
        public Task<SecurityRead> ArmFieldsAsync(ArmRead request, IReadOnlyList<string> keep, SecurityBudget budget) => Fail();
    }

    [Theory]
    [InlineData("storage", false)]
    [InlineData("vault", true)]
    [InlineData("site", false)]
    [InlineData("server", true)]
    public async Task R5_AFaultInAnyReadOfTheSettingChecksCostsOnlyTheSettingChecks(string resource, bool later)
    {
        var id = resource switch { "storage" => Cfg.Storage, "vault" => Cfg.Vault, "site" => Cfg.Site, _ => Cfg.Server };
        using var none = new CancellationTokenSource();
        var budget = new SecurityBudget(none.Token, () => TimeSpan.FromSeconds(30), none.Token);
        var reader = new FaultyReader(later);
        var run = SecurityRules.Begin(id, Cfg.Type(id), reader, budget);
        Assert.False(run.Fault);
        Assert.True(reader.Asked > 0);
        // What the other sources said: one unhealthy assessment and one alert of the resource.
        var general = Sec.Ev(assessments: Sec.Rows(Sec.Assessment("k-other", "Example risk that must stay", resource: id)),
            alerts: Sec.Rows(Sec.Alert("/alerts/1", "Example alert that must stay", resource: id)), type: Cfg.Type(id)) with { Id = id };
        var report = SecurityCheck.Evaluate(await SecurityRules.FinishAsync(general, run));
        Assert.Contains(report.Findings, f => f.Name?.Value == "Example risk that must stay");
        Assert.Contains(report.Alerts, a => a.Name.Value == "Example alert that must stay");
        // Every rule is "not read"; none is a hit, a no-hit or a contradiction.
        Assert.All(SecurityRules.For(Cfg.Type(id)), rule => Assert.Equal("NotRead", Cfg.Where(report, rule.Id)));
        Assert.DoesNotContain(report.CheckedNoneFound, n => n.Rule is not null);
    }

    [Fact]
    public async Task R5_AFaultInPlanningOrJudgingTheSettingChecksIsSaidOnceAndTheOtherSourcesStay()
    {
        var general = Sec.Ev(assessments: Sec.Rows(Sec.Assessment("k-other", "Example risk that must stay", resource: Cfg.Vault)), type: Cfg.VaultType) with { Id = Cfg.Vault };
        var faulted = await SecurityRules.FinishAsync(general, new SettingsRun(null, [], true));
        var thrown = SecurityRules.Guarded(general, _ => throw new InvalidOperationException("synthetic fault"));
        foreach (var evidence in new[] { faulted, thrown })
        {
            var report = SecurityCheck.Evaluate(evidence);
            Assert.Contains(report.Findings, f => f.Name?.Value == "Example risk that must stay");
            Assert.NotNull(Sec.NotChecked(report, NotCheckedWhat.TypeSettings, NotCheckedWhy.Failed));
            Assert.DoesNotContain(report.CheckedNoneFound, n => n.Rule is not null);
            Assert.DoesNotContain("this version has no setting checks", Sec.Text(report));
        }
        // Cancelling is not a fault of the setting checks: it is the user's, and it goes on.
        Assert.Throws<OperationCanceledException>(() => SecurityRules.Guarded(general, _ => throw new OperationCanceledException()));
    }

    [Theory]
    [InlineData("storage", "S3")]
    [InlineData("vault", "K3")]
    [InlineData("server", "Q1")]
    public void R5_AResourceBehindANetworkSecurityPerimeterNeedsConfirmationAndSaysThatThePerimeterWasNotRead(string resource, string rule)
    {
        var id = resource switch { "storage" => Cfg.Storage, "vault" => Cfg.Vault, _ => Cfg.Server };
        foreach (var value in new[] { "SecuredByPerimeter", "securedbyperimeter" })
        {
            var report = Cfg.With(id, ("publicNetworkAccess", value), ("defaultAction", "Allow"));
            Assert.Equal("Unconfirmed", Cfg.Where(report, rule));
            var item = Cfg.Found(report, rule)!;
            Assert.Equal((FindingClass.NeedsConfirmation, SettingNote.PerimeterRulesNotRead), (item.Class, item.Evidence[0].Note));
            Assert.Null(Cfg.None(report, rule));
            var line = Sec.Text(report).Split('\n').Single(l => l.Contains("publicNetworkAccess = SecuredByPerimeter"));
            Assert.Contains("A network security perimeter decides who can reach the resource, and azops did not read the perimeter's access rules, so it can't say whether the resource is open.", line);
            Assert.DoesNotContain("It meets the condition of the rule", line);
        }
    }

    [Theory]
    [InlineData("Unhealthy")]
    [InlineData("Healthy")]
    public void R5_TheTlsRuleIsNamedAfterItsOwnThresholdAndDefendersNameIsOnDefendersLine(string state)
    {
        var a2 = SecurityRules.For(Cfg.SiteType).Single(r => r.Id == "A2");
        Assert.Equal("Web app should use TLS 1.2 or newer", a2.Name);
        Assert.DoesNotContain(SecurityRules.All, r => r.Id is "A2" or "A2s" && r.Name.Contains("latest", StringComparison.OrdinalIgnoreCase));
        const string Defender = "TLS should be updated to the latest version for web apps";
        var report = Cfg.Report(Cfg.Site, null, Sec.Rows(Sec.Assessment(a2.AssessmentKey!, Defender, state, resource: Cfg.Site)),
            (SourceKind.SiteConfig, Sec.Rows(Cfg.Config(Cfg.Site, tls: "1.0"))));
        var text = Sec.Text(report);
        var title = text.Split('\n').Single(l => l.Contains("Setting check A2 "));
        Assert.Contains("Setting check A2 \"Web app should use TLS 1.2 or newer\"", title);
        Assert.DoesNotContain("latest", title);
        Assert.Contains(state == "Unhealthy" ? $"Defender verdict for \"{Defender}\": Unhealthy" : $"Note: Defender's status for the same check (\"{Defender}\") is Healthy", text);
        Assert.Contains("minTlsVersion = 1.0", text);
    }

    [Fact]
    public void R5_TwoAssessmentsWithTheKeyOfARuleAreNeverTiedToTheSettingInEitherOrder()
    {
        var k2 = SecurityRules.For(Cfg.VaultType).Single(r => r.Id == "K2");
        var unhealthy = Sec.Assessment(k2.AssessmentKey!, "Example soft delete A", severity: "High", resource: Cfg.Vault);
        var healthy = Sec.Assessment(k2.AssessmentKey!, "Example soft delete B", "Healthy", "High", resource: Cfg.Vault).Replace("/assessments/" + k2.AssessmentKey, "/assessments/" + k2.AssessmentKey + "/subAssessments/x");
        string? first = null;
        foreach (var rows in new[] { new[] { unhealthy, healthy }, [healthy, unhealthy] })
            foreach (var soft in new object[] { false, true })
            {
                var report = Cfg.Report(Cfg.Vault, Sec.Rows(Cfg.Row(Cfg.Vault, Cfg.VaultType, ("enableSoftDelete", soft))), Sec.Rows(rows));
                // The setting item carries no line of Defender, and nothing is called a contradiction.
                if (Cfg.Found(report, "K2") is { } item)
                    Assert.DoesNotContain(item.Evidence, e => e.Kind is EvidenceKind.DefenderVerdict or EvidenceKind.DefenderNote);
                Assert.DoesNotContain("disagree", Sec.Text(report), StringComparison.OrdinalIgnoreCase);
                var note = Assert.Single(report.NotChecked, n => n.Why == NotCheckedWhy.AmbiguousAssessment);
                Assert.Equal(("K2", 2), (note.Rule!.Id, note.Count));
                // The unhealthy assessment is still reported, on its own.
                Assert.Contains(report.Findings, f => f.Name?.Value == "Example soft delete A" && f.Rule is null);
                Assert.Contains("More than one Defender assessment has the key of this check, so azops tied none of them to the setting.", Sec.Text(report));
                if (!(bool)soft)
                    Assert.Equal(first ??= Sec.Text(report), Sec.Text(report));
            }
    }

    // ---- 6. The table of assessment keys, against what was read from Defender and Azure Policy ----

    private static string Fixture()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "global.json")))
            root = Path.GetDirectoryName(root) ?? throw new InvalidOperationException("The repository root was not found.");
        return File.ReadAllText(Path.Combine(root, ".github", "plugins", "azure-sre", "tools", "azops", "tests", "Fixtures", "defender-assessment-keys.json"));
    }

    [Fact]
    public void R5_TheRuleTableAgreesWithTheRecordedAssessmentKeysNamesAndSeverities()
    {
        var text = Fixture();
        using var doc = JsonDocument.Parse(text);
        Assert.Matches(@"^\d{4}-\d{2}-\d{2}$", doc.RootElement.GetProperty("readOn").GetString()!);
        Assert.False(string.IsNullOrWhiteSpace(doc.RootElement.GetProperty("source").GetString()));
        // Nothing of an environment: no subscription, resource group, tenant, address or account.
        Assert.DoesNotMatch(@"(?i)/subscriptions/|resourceGroups|tenant[^.]|@|\b\d{1,3}(\.\d{1,3}){3}\b", text);
        var checks = doc.RootElement.GetProperty("checks").EnumerateArray().ToArray();
        string Get(JsonElement c, string name) => c.TryGetProperty(name, out var v) ? v.GetString()! : "";
        Assert.Equal(checks.Length, checks.Select(c => Get(c, "assessmentKey")).Distinct().Count());
        Assert.Equal(checks.Length, checks.Select(c => Get(c, "policyDefinitionId")).Distinct().Count());
        Assert.All(checks, c => Assert.Matches(@"^/providers/Microsoft\.Authorization/policyDefinitions/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$", Get(c, "policyDefinitionId")));
        Assert.All(checks, c => Assert.False(string.IsNullOrWhiteSpace(Get(c, "policyDisplayName"))));

        // Every rule with a key is in the file, and every row of the file is a rule: neither has one the other lacks.
        var rules = SecurityRules.All.Where(r => r.AssessmentKey is not null).ToArray();
        Assert.Equal(rules.Select(r => r.Id + " " + r.AssessmentKey).Order(StringComparer.Ordinal), checks.Select(c => Get(c, "rule") + " " + Get(c, "assessmentKey")).Order(StringComparer.Ordinal));
        foreach (var rule in rules)
        {
            var check = checks.Single(c => Get(c, "assessmentKey") == rule.AssessmentKey);
            // The rule has Defender's name, unless the file says azops names it after its own condition.
            Assert.Equal(Get(check, "azopsName") is { Length: > 0 } own ? own : Get(check, "defenderName"), rule.Name);
            // A rule that has a severity has Defender's. A rule that takes it from the assessment when read has none.
            Assert.True(rule.Severity == Severity.NotRated || rule.Severity.ToString() == Get(check, "defenderSeverity"), rule.Id);
            // A rule may disagree with Defender only where the policy definition was read and matches the condition.
            Assert.Equal(check.TryGetProperty("contradictionChecked", out var checkedOn) && checkedOn.GetBoolean(), rule.CanContradict);
        }
        // The web app and the function app of one rule are told apart.
        Assert.All(checks.Where(c => Get(c, "rule").StartsWith('A')), c => Assert.Contains(Get(c, "appKind"), new[] { "web", "function" }));
    }
}
