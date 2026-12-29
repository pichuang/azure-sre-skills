using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure.Core;
using Azure.Core.Pipeline;

namespace AzOps.Tests;

// The setting checks, run the way Main runs them, against synthetic replies. What is tested here is what is sent,
// what of a reply is kept, and that a reply of any form changes only the rules that read it.
public class SecuritySettingsIntegrationTests
{
    private const string Marker = "ZZ-MARKER-7c1d";
    private const string Graph = "/providers/Microsoft.ResourceGraph/resources";

    private static string With(string row, string extra) => row[..^1] + "," + extra + "}";

    /// <summary>Azure for one resource whose settings meet no rule. change can replace a reply of a setting source.</summary>
    private static SecAzure Azure(string id, Func<string, Recorded, int, HttpResponseMessage?>? change = null)
    {
        var type = Cfg.Type(id);
        var plan = SecurityRules.Plan(id, type)!;
        return new()
        {
            Target = (id, type),
            On = (source, r, n) => change?.Invoke(source, r, n) ?? source switch
            {
                "config" => Sec.Graph([Cfg.Row(plan.TargetId, plan.TargetType)]),
                "siteconfig" => Sec.Graph([Cfg.Config(id, type == Cfg.SlotType)]),
                "auditlogs" => Sec.List([Cfg.Diagnostic("to-workspace", ("AuditEvent", null, true))]),
                _ => null
            }
        };
    }

    private static JsonElement Security(RunOutput run) => run.Json().GetProperty("security");
    /// <summary>The rules of a type that are judged from what is read. Q5 is in the table and is never read.</summary>
    private static IEnumerable<string> Judged(string id) => SecurityRules.For(Cfg.Type(id)).Select(r => r.Id).Where(r => r != "Q5").Order();
    private static (string, string)[] Withheld(string id) => Cfg.Type(id) is Cfg.ServerType or Cfg.DatabaseType ? [("Q5", "Withheld")] : [];
    private static string Page(params string[] rows) => $$"""{"totalRecords":{{rows.Length}},"count":{{rows.Length}},"data":[{{string.Join(",", rows)}}],"resultTruncated":"false"}""";
    private static string State(RunOutput run, string source) => SecAzure.SourceOf(run, source).GetProperty("state").GetString()!;
    private static string[] Hits(RunOutput run) => Security(run).GetProperty("findings").EnumerateArray()
        .Where(f => f.TryGetProperty("rule", out _)).Select(f => f.GetProperty("rule").GetProperty("id").GetString()!).Order().ToArray();
    private static string[] NoHits(RunOutput run) => Security(run).GetProperty("checkedNoneFound").EnumerateArray()
        .Where(f => f.TryGetProperty("rule", out _)).Select(f => f.GetProperty("rule").GetProperty("id").GetString()!).Order().ToArray();
    private static (string Rule, string Why)[] Unchecked(RunOutput run) => Security(run).GetProperty("notChecked").EnumerateArray()
        .Where(f => f.TryGetProperty("rule", out _)).Select(f => (f.GetProperty("rule").GetProperty("id").GetString()!, f.GetProperty("why").GetString()!)).Order().ToArray();

    // ---- what is sent (case 41, and the request numbers of the design) ----

    public static TheoryData<string, int, string[]> Sent => new()
    {
        { Cfg.Storage, 5, [] },
        { Cfg.Vault, 5, ["/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview"] },
        { Cfg.Site, 6, [] },
        { Cfg.Slot, 6, [] },
        { Cfg.Server, 5, ["/firewallRules?api-version=2021-11-01"] },
        { Cfg.Database, 5, ["/firewallRules?api-version=2021-11-01"] }
    };

    [Theory]
    [MemberData(nameof(Sent))]
    public async Task T41_ASupportedTypeSendsOneMoreQueryAndOnlyTheGetsOfItsPlan(string id, int queries, string[] gets)
    {
        var azure = Azure(id);
        var run = await azure.RunAsync(json: true);
        Assert.Equal(0, run.Exit);
        var target = SecurityRules.Plan(id, Cfg.Type(id))!.TargetId;
        Assert.All(run.Requests, r => Assert.Equal(("https", "management.azure.com", 443), (r.Uri.Scheme, r.Uri.Host, r.Uri.Port)));
        // The health part reads the diagnostic settings once; everything after the health part is the security part.
        var diagnostics = run.Requests.Where(r => SecAzure.Source(r) == "diagnostics").ToArray();
        Assert.Equal(Cfg.Type(id) == Cfg.VaultType ? 2 : 1, diagnostics.Length);
        var security = run.Requests.Where(r => SecAzure.IsSecurity(SecAzure.Source(r))).Concat(diagnostics.Skip(1)).ToArray();
        Assert.Equal(queries, security.Count(r => r.Method == "POST"));
        Assert.All(security.Where(r => r.Method == "POST"), r => Assert.Equal(Graph, r.Path));
        string[] posts = queries == 6 ? ["alerts", "assessments", "config", "plans", "policy", "siteconfig"] : ["alerts", "assessments", "config", "plans", "policy"];
        Assert.Equal(posts, security.Where(r => r.Method == "POST").Select(SecAzure.Source).Order());
        if (queries == 6)
        {
            // The web configuration is asked of Resource Graph, by the ID of the configuration, and only four fields of it are projected.
            var web = security.Single(r => SecAzure.Source(r) == "siteconfig").Json().GetProperty("query").GetString()!;
            Assert.Contains($"tolower(id) == \"{target.ToLowerInvariant()}/config/web\"", web);
            Assert.EndsWith("| project id, type = tolower(type), minTlsVersion = properties.MinTlsVersion, scmMinTlsVersion = properties.ScmMinTlsVersion, ftpsState = properties.FtpsState, remoteDebuggingEnabled = properties.RemoteDebuggingEnabled | order by id asc",
                Regex.Replace(web, @"\s+", " ").Trim());
        }
        var sentGets = security.Where(r => r.Method != "POST").ToArray();
        Assert.All(sentGets, r => Assert.Equal("GET", r.Method));
        Assert.Equal(gets.Select(g => target + g).Append(id + "/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=atScope()").Order(),
            sentGets.Select(r => r.Path + r.Query).Order());
        // The query for the settings is about the target only, and is sent to its subscription.
        var config = security.Single(r => SecAzure.Source(r) == "config").Json();
        Assert.Contains($"tolower(id) == \"{target.ToLowerInvariant()}\"", config.GetProperty("query").GetString());
        Assert.Equal([Azops.Sub], config.GetProperty("subscriptions").EnumerateArray().Select(s => s.GetString()));
        // Nothing that returns a secret is ever asked for, by any part of the command.
        Assert.All(run.Requests, r => Assert.DoesNotMatch(@"(?i)listkeys|appsettings|connectionstrings|publishingcredentials|publishxml|listAccountSas|listServiceSas|/secrets|/keys|vault\.azure\.net|/list\b", r.Uri.ToString()));
        Assert.All(sentGets, r => Assert.True(AzureOperations.SecurityAllowed(RequestMethod.Get, r.Uri)));
        // Every rule of the type was judged, and none was met.
        Assert.Equal(Judged(id), NoHits(run));
        Assert.Equal("Complete", Security(run).GetProperty("status").GetString());
    }

    [Fact]
    public void T41_OnlyTheWholePathsOfThePlanAreAllowedAndNoPathThatReturnsASecret()
    {
        const string Host = "https://management.azure.com";
        foreach (var path in new[]
        {
            Cfg.Vault + "/providers/Microsoft.Insights/diagnosticSettings", Cfg.Server + "/firewallRules", Cfg.Vault.ToLowerInvariant() + "/providers/microsoft.insights/diagnosticsettings"
        })
        {
            Assert.True(AzureOperations.SecurityAllowed(RequestMethod.Get, new($"{Host}{path}?api-version=2023-12-01")), path);
            foreach (var method in new[] { RequestMethod.Post, RequestMethod.Put, RequestMethod.Patch, RequestMethod.Delete })
                Assert.False(AzureOperations.SecurityAllowed(method, new($"{Host}{path}?api-version=2023-12-01")), $"{method} {path}");
            Assert.False(AzureOperations.SecurityAllowed(RequestMethod.Get, new($"https://example.org{path}")), path);
        }
        foreach (var path in new[]
        {
            Cfg.Site + "/config/web", Cfg.Slot + "/config/web", Cfg.Server + "/auditingSettings/default", Cfg.Site.ToLowerInvariant() + "/config/web",
            Cfg.Site + "/config/appsettings/list", Cfg.Site + "/config/appsettings", Cfg.Site + "/config/connectionstrings/list", Cfg.Site + "/config/connectionstrings",
            Cfg.Site + "/config/publishingcredentials/list", Cfg.Site + "/config/metadata/list", Cfg.Site + "/config/authsettings/list", Cfg.Site + "/config",
            Cfg.Site + "/config/web/snapshots", Cfg.Site + "/config/web/", Cfg.Site + "/publishxml", Cfg.Site + "/host/default/listkeys", Cfg.Site + "/functions/f1/listkeys",
            Cfg.Site, Cfg.Slot + "/config/appsettings/list", Cfg.Site + "/slots/a/b/config/web", Cfg.Site + "/slots//config/web", Cfg.Site + "/config/web%2Fx",
            Cfg.Site + "/x/../config/appsettings/list", Cfg.Site + "/config/web/../appsettings/list", Cfg.Site + "/config/web%00",
            Cfg.Storage, Cfg.Storage + "/listKeys", Cfg.Storage + "/listAccountSas", Cfg.Storage + "/config/web", Cfg.Storage + "/firewallRules",
            Cfg.Vault, Cfg.Vault + "/secrets/example", Cfg.Vault + "/keys/example", Cfg.Vault + "/providers/Microsoft.Insights/diagnosticSettings/to-workspace",
            Cfg.Vault + "/providers/Microsoft.Insights/metrics", Cfg.Vault + "/accessPolicies",
            Cfg.Server, Cfg.Server + "/firewallRules/office", Cfg.Server + "/auditingSettings", Cfg.Server + "/auditingSettings/other", Cfg.Server + "/administrators",
            Cfg.Server + "/connectionPolicies/default", Cfg.Database + "/firewallRules", Cfg.Database + "/auditingSettings/default", Cfg.Server + "/keys",
            Cfg.Site.Replace(Azops.Sub, "not-a-guid") + "/config/web", "/config/web", Cfg.Site.Replace("/resourceGroups/rg-example", "") + "/config/web"
        })
            Assert.False(AzureOperations.SecurityAllowed(RequestMethod.Get, new($"{Host}{path}?api-version=2023-12-01")), path);
    }

    // ---- what of a reply is kept (case 43) ----

    public static TheoryData<string, bool> Kept => new()
    {
        { Cfg.Storage, false }, { Cfg.Storage, true }, { Cfg.Vault, false }, { Cfg.Vault, true }, { Cfg.Site, false }, { Cfg.Site, true },
        { Cfg.Slot, true }, { Cfg.Server, false }, { Cfg.Server, true }, { Cfg.Database, true }
    };

    [Theory]
    [MemberData(nameof(Kept))]
    public async Task T43_NothingOfAReplyButTheNamedFieldsReachesTheOutput(string id, bool json)
    {
        var type = Cfg.Type(id);
        var plan = SecurityRules.Plan(id, type)!;
        var secrets = $$$"""
            "appSettings":[{"name":"{{{Marker}}}","value":"{{{Marker}}}"}],"connectionStrings":[{"name":"{{{Marker}}}","connectionString":"{{{Marker}}}"}],"publishingUsername":"{{{Marker}}}",
            "azureStorageAccounts":{"{{{Marker}}}":{"accessKey":"{{{Marker}}}"}},"storageEndpoint":"{{{Marker}}}","storageAccountAccessKey":"{{{Marker}}}","workspaceId":"{{{Marker}}}",
            "storageAccountId":"{{{Marker}}}","eventHubAuthorizationRuleId":"{{{Marker}}}","administratorLogin":"{{{Marker}}}","{{{Marker}}}":"{{{Marker}}}","minTlsCipherSuite":"{{{Marker}}}"
            """;
        string Deep(string body) => With(body.Replace("\"properties\":{", "\"properties\":{" + secrets + ","), $"\"name\":\"{Marker}\",\"tags\":{{\"{Marker}\":\"{Marker}\"}},\"location\":\"{Marker}\"");
        // Every type is given values that are hits, so that the fields are printed.
        var row = With(type switch
        {
            Cfg.StorageType => Cfg.Row(id, type, ("supportsHttpsTrafficOnly", false), ("defaultAction", "Allow"), ("bypass", Marker), ("minimumTlsVersion", Marker)),
            Cfg.VaultType => Cfg.Row(id, type, ("enableRbacAuthorization", false), ("publicNetworkAccess", Marker)),
            Cfg.SiteType or Cfg.SlotType => Cfg.Row(id, type, ("httpsOnly", false), ("identityType", Marker)),
            _ => Cfg.Row(plan.TargetId, plan.TargetType, ("publicNetworkAccess", "Enabled"), ("administratorType", Marker))
        }, secrets);
        var azure = Azure(id, (source, r, n) => source switch
        {
            "config" => Sec.Graph([row]),
            "siteconfig" => Sec.Graph([With(Cfg.Config(id, type == Cfg.SlotType, tls: "1.0", ftps: Marker), secrets)]),
            "firewall" => n == 1
                ? Sec.List([Deep(Cfg.Firewall(Marker, "203.0.113.7", "203.0.113.9")), Deep(Cfg.Firewall("all", "0.0.0.0", "255.255.255.255"))], r.Uri + "&$skiptoken=next")
                : Sec.List([Deep(Cfg.Firewall("home", "198.51.100.20", Marker))]),
            "auditlogs" => Sec.List([Deep(Cfg.Diagnostic("d1", (Marker, null, true), ("AzurePolicyEvaluationDetails", Marker, true)))]),
            _ => null
        });
        var run = await azure.RunAsync(json);
        Assert.Equal(0, run.Exit);
        Assert.DoesNotContain(Marker, run.Out + run.Error);
        Assert.DoesNotContain("203.0.113", run.Out);
        Assert.DoesNotContain("198.51.100", run.Out);
        // The hits were read: the report is not empty because everything was dropped.
        Assert.Contains(type switch
        {
            Cfg.StorageType => "supportsHttpsTrafficOnly", Cfg.VaultType => "enableRbacAuthorization", Cfg.SiteType or Cfg.SlotType => "minTlsVersion",
            _ => "other firewall rules (count)"
        }, run.Out);
    }

    [Fact]
    public void TheFieldAllowListKeepsOnlyNamedFieldsThatAreSingleValues()
    {
        using var doc = JsonDocument.Parse($$$"""
            {"id":"a","type":{"x":"{{{Marker}}}"},"name":"{{{Marker}}}","properties":{"state":"Enabled","storageEndpoint":"{{{Marker}}}","logs":[{"category":"AuditEvent","enabled":true,"retentionPolicy":{"days":"{{{Marker}}}"}},"{{{Marker}}}",7,
            {"category":["{{{Marker}}}"],"categoryGroup":{"x":"{{{Marker}}}"}}],"state2":"{{{Marker}}}"},"PROPERTIES":{"state":"{{{Marker}}}"}}
            """);
        var kept = FieldAllowList.Keep(doc.RootElement, ["id", "type", "properties.state", "properties.logs[].category", "properties.logs[].enabled", "properties.missing.x"]);
        Assert.Equal("""{"id":"a","properties":{"state":"Enabled","logs":[{"category":"AuditEvent","enabled":true},{},{},{}]}}""", kept.GetRawText());
        // A value that is not an object gives an empty object; an array where an object is expected, or the reverse, gives nothing.
        using var odd = JsonDocument.Parse("[{\"properties\":[\"" + Marker + "\"]},{\"properties\":{\"logs\":{\"category\":\"" + Marker + "\"}}},\"" + Marker + "\"]");
        Assert.All(odd.RootElement.EnumerateArray(), item => Assert.DoesNotContain(Marker, FieldAllowList.Keep(item, ["properties.state", "properties.logs[].category"]).GetRawText()));
    }

    [Fact]
    public async Task TheReaderDropsEveryFieldThatIsNotNamedBeforeTheChecksSeeTheReply()
    {
        var secret = $"\"appSettings\":[{{\"value\":\"{Marker}\"}}],\"connectionStrings\":[\"{Marker}\"],\"publishingUsername\":\"{Marker}\"";
        var handler = new RecordingHandler((r, _) => Task.FromResult(r.Path.EndsWith("/diagnosticSettings", StringComparison.Ordinal)
            ? Sec.List([Cfg.Diagnostic("d1", ("AuditEvent", null, true)).Replace("\"properties\":{", "\"properties\":{" + secret + ",\"storageAccountId\":\"" + Marker + "\",")])
            : Sec.List([With(Cfg.Firewall("office", "203.0.113.7", "203.0.113.9"), $"\"name\":\"{Marker}\"")])));
        ISecurityReader reader = new AzureOperations(new FakeCredential(), new AppHost { Transport = new HttpClientTransport(new HttpClient(handler)), MaxRetries = 0 });
        using var none = new CancellationTokenSource();
        var budget = new SecurityBudget(none.Token, () => TimeSpan.FromSeconds(30), none.Token);
        var plan = SecurityRules.Plan(Cfg.Vault, Cfg.VaultType)!.Arm.Single();
        var config = await reader.ArmFieldsAsync(plan.Request, plan.Keep, budget);
        Assert.Equal("{\"id\":\"" + (Cfg.Vault + "/providers/microsoft.insights/diagnosticSettings/d1").ToLowerInvariant() + "\",\"type\":\"Microsoft.Insights/diagnosticSettings\",\"properties\":{\"logs\":[{\"category\":\"AuditEvent\",\"categoryGroup\":null,\"enabled\":true}]}}",
            Assert.Single(config.Rows).GetRawText());
        var firewall = SecurityRules.Plan(Cfg.Server, Cfg.ServerType)!.Arm.Single(a => a.Source == SourceKind.SqlFirewallRules);
        var rules = await reader.ArmFieldsAsync(firewall.Request, firewall.Keep, budget);
        Assert.DoesNotContain(Marker, Assert.Single(rules.Rows).GetRawText());
        Assert.DoesNotContain("\"name\"", rules.Rows[0].GetRawText());
        // Only a GET is sent, and a path outside the plan is refused before anything is sent.
        await Assert.ThrowsAsync<InvalidOperationException>(() => reader.ArmFieldsAsync(ArmRead.EffectiveRoutes($"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers/Microsoft.Network/networkInterfaces/nic-example"), plan.Keep, budget));
        await Assert.ThrowsAsync<InvalidOperationException>(() => reader.ArmFieldsAsync(ArmRead.Get($"{Cfg.Site}/config/appsettings/list?api-version=2023-12-01"), ["id"], budget));
        // The whole configuration of a site and the auditing settings of a server are refused too: their documented replies have a field for a secret.
        await Assert.ThrowsAsync<InvalidOperationException>(() => reader.ArmFieldsAsync(ArmRead.Get($"{Cfg.Site}/config/web?api-version=2023-12-01"), ["id"], budget));
        await Assert.ThrowsAsync<InvalidOperationException>(() => reader.ArmFieldsAsync(ArmRead.Get($"{Cfg.Slot}/config/web?api-version=2023-12-01"), ["id"], budget));
        await Assert.ThrowsAsync<InvalidOperationException>(() => reader.ArmFieldsAsync(ArmRead.Get($"{Cfg.Server}/auditingSettings/default?api-version=2021-11-01"), ["id"], budget));
        Assert.Equal(2, handler.Requests.Length);
    }

    // ---- a refused or malformed reply changes only the rules that read it ----

    [Theory]
    [InlineData("site", "siteconfig", "SiteConfig", "A2,A2s,A3,A4", "A1,A5")]
    [InlineData("slot", "siteconfig", "SiteConfig", "A2,A2s,A3,A4", "A1,A5")]
    [InlineData("vault", "auditlogs", "DiagnosticSettings", "K5", "K1,K2,K3,K4")]
    public async Task EachArmGetThatIsRefusedWith403LeavesItsRulesNotCheckedAndTheHealthReportAsItWas(string resource, string refused, string source, string unread, string judged)
    {
        var id = resource switch { "site" => Cfg.Site, "slot" => Cfg.Slot, "server" => Cfg.Server, _ => Cfg.Vault };
        var good = await Azure(id).RunAsync(json: true);
        var run = await Azure(id, (s, _, _) => s == refused ? RecordingHandler.Error(HttpStatusCode.Forbidden, "AuthorizationFailed") : null).RunAsync(json: true);
        Assert.Equal(0, run.Exit);
        Assert.Equal("Denied", State(run, source));
        Assert.Equal(403, SecAzure.SourceOf(run, source).GetProperty("httpStatus").GetInt32());
        Assert.Equal(unread.Split(',').Select(r => (r, "Denied")), Unchecked(run));
        Assert.Equal(judged.Split(','), NoHits(run));
        Assert.Equal("Partial", Security(run).GetProperty("status").GetString());
        // A 403 is not retried, and the health report is the same with and without it.
        Assert.Equal(1, refused == "auditlogs" ? run.Requests.Count(r => SecAzure.Source(r) == "diagnostics") - 1 : run.Requests.Count(r => SecAzure.Source(r) == refused));
        Assert.Equal(Sec.HealthJson(good.Out), Sec.HealthJson(run.Out));
    }

    [Fact]
    public async Task TheFirewallRulesRefusedWith403LeaveThePublicAccessHitInPlace()
    {
        var run = await Azure(Cfg.Server, (s, _, _) => s switch
        {
            "config" => Sec.Graph([Cfg.Row(Cfg.Server, Cfg.ServerType, ("publicNetworkAccess", "Enabled"))]),
            "firewall" => RecordingHandler.Error(HttpStatusCode.Forbidden, "AuthorizationFailed"),
            _ => null
        }).RunAsync();
        Assert.Equal(0, run.Exit);
        Assert.Contains("publicNetworkAccess = Enabled; firewall rules = NotChecked. It meets the condition of the rule.", run.Out);
        Assert.Contains("- Firewall rules of the SQL server: Denied (HTTP 403, AuthorizationFailed), 0 rows in 0 pages. The service refused the read.", run.Out);
    }

    public static TheoryData<string, string, string, string> Malformed => new()
    {
        { "site", "siteconfig", "[]", "Failed" }, { "site", "siteconfig", "\"text\"", "Failed" }, { "site", "siteconfig", "not json", "Failed" }, { "site", "siteconfig", "{}", "Failed" },
        { "site", "siteconfig", Page("""{"id":7,"type":[],"minTlsVersion":"1.0"}"""), "NotThisResource" },
        { "site", "siteconfig", Page(Cfg.Config(Cfg.Site, tls: "1.0").Replace("app-example-01", "app-example-02")), "NotThisResource" },
        { "site", "siteconfig", Page(Cfg.Config(Cfg.Site, tls: "1.0", id: Cfg.Site + "/config/appsettings")), "NotThisResource" },
        { "site", "siteconfig", Page(Cfg.Config(Cfg.Site, tls: "1.0", type: "microsoft.web/sites/slots/config")), "NotThisResource" },
        { "site", "siteconfig", Page(Cfg.Config(Cfg.Site), Cfg.Config(Cfg.Site, tls: "1.0")), "ConflictingRows" },
        { "site", "siteconfig", Page(Cfg.Config(Cfg.Site, tls: "1.0"), Cfg.Config(Cfg.Site)), "ConflictingRows" },
        { "site", "siteconfig", Page(), "ZeroRows" },
        { "slot", "siteconfig", Page(Cfg.Config(Cfg.Site, tls: "1.0")), "NotThisResource" },
        { "slot", "siteconfig", Page(Cfg.Config(Cfg.Slot, slot: false, tls: "1.0")), "NotThisResource" },
        { "vault", "auditlogs", """{"value":{}}""", "Failed" }, { "vault", "auditlogs", """{"value":[7]}""", "NotThisResource" }, { "vault", "auditlogs", "{}", "Failed" }
    };

    [Theory]
    [MemberData(nameof(Malformed))]
    public async Task AReplyOfAnotherFormOrAboutAnotherResourceIsNotUsedAndSpoilsNothingElse(string resource, string source, string body, string why)
    {
        var id = resource switch { "site" => Cfg.Site, "slot" => Cfg.Slot, "server" => Cfg.Server, _ => Cfg.Vault };
        var run = await Azure(id, (s, _, _) => s == source ? RecordingHandler.Ok(body) : null).RunAsync(json: true);
        Assert.Equal(0, run.Exit);
        var expected = source switch { "siteconfig" => new[] { "A2", "A2s", "A3", "A4" }, _ => ["K5"] };
        Assert.Equal(expected.Select(r => (r, why)), Unchecked(run));
        Assert.Empty(Hits(run));
        Assert.Equal(SecurityRules.For(Cfg.Type(id)).Select(r => r.Id).Except(expected).Order(), NoHits(run));
        // The security part was done: nothing here turns it into "not checked".
        Assert.NotEqual("NotChecked", Security(run).GetProperty("status").GetString());
    }

    [Fact]
    public async Task AMalformedRowAmongTheFirewallRulesIsCountedAndTheOthersAreStillRead()
    {
        var run = await Azure(Cfg.Server, (s, _, _) => s switch
        {
            "config" => Sec.Graph([Cfg.Row(Cfg.Server, Cfg.ServerType, ("publicNetworkAccess", "Enabled"))]),
            "firewall" => Sec.List(["""{"id":[],"properties":7}""", Cfg.Firewall("all", "0.0.0.0", "255.255.255.255"), Cfg.Firewall("x", "0.0.0.0", "0.0.0.0", Cfg.Server.Replace("sql-example-01", "sql-example-02"))]),
            _ => null
        }).RunAsync();
        Assert.Contains("firewall rules that cover every IPv4 address (count) = 1; firewall rules 0.0.0.0 to 0.0.0.0, which allow Azure services (count) = 0; other firewall rules (count) = 0; firewall rules azops can't read (count) = 2.", run.Out);
    }

    [Fact]
    public async Task TheDiagnosticSettingsAreReadToTheEndAndALaterPageThatFailsIsSaid()
    {
        HttpResponseMessage? Pages(string s, Recorded r, int n, HttpResponseMessage second) => s != "auditlogs" ? null
            : n == 1 ? Sec.List([Cfg.Diagnostic("d1", ("AzurePolicyEvaluationDetails", null, true))], r.Uri + "&$skiptoken=next") : second;
        // The audit log is on the second page.
        var whole = await Azure(Cfg.Vault, (s, r, n) => Pages(s, r, n, Sec.List([Cfg.Diagnostic("d2", (null, "audit", true))]))).RunAsync(json: true);
        Assert.Equal(["K1", "K2", "K3", "K4", "K5"], NoHits(whole));
        Assert.Equal(2, SecAzure.SourceOf(whole, "DiagnosticSettings").GetProperty("pages").GetInt32());
        // The second page fails: nothing is known about the audit log, and it is not called missing.
        var cut = await Azure(Cfg.Vault, (s, r, n) => Pages(s, r, n, RecordingHandler.Error(HttpStatusCode.Forbidden, "AuthorizationFailed"))).RunAsync(json: true);
        Assert.Equal([("K5", "PagingIncomplete")], Unchecked(cut));
        Assert.Empty(Hits(cut));
        Assert.Equal("PagingIncomplete", State(cut, "DiagnosticSettings"));
        // A link to another path is not followed.
        var away = await Azure(Cfg.Vault, (s, r, n) => s != "auditlogs" ? null
            : Sec.List([Cfg.Diagnostic("d1", ("AzurePolicyEvaluationDetails", null, true))], $"https://management.azure.com{Cfg.Vault}/secrets?api-version=1")).RunAsync(json: true);
        Assert.Equal([("K5", "PagingIncomplete")], Unchecked(away));
        Assert.DoesNotContain(away.Requests, r => r.Path.EndsWith("/secrets", StringComparison.Ordinal));
    }

    // ---- the report as a whole ----

    [Fact]
    public async Task TheHitsOfAStorageAccountAreListedWithTheirFieldsAndTheHealthReportIsTheSame()
    {
        var good = await Azure(Cfg.Storage).RunAsync();
        var run = await Azure(Cfg.Storage, (s, _, _) => s != "config" ? null
            : Sec.Graph([Cfg.Row(Cfg.Storage, Cfg.StorageType, ("supportsHttpsTrafficOnly", false), ("allowSharedKeyAccess", true), ("minimumTlsVersion", Cfg.Absent))])).RunAsync();
        Assert.Equal(0, run.Exit);
        Assert.Equal(Sec.HealthPart(good.Out), Sec.HealthPart(run.Out));
        Assert.Contains("Setting check S1 \"Secure transfer to storage accounts should be enabled\" [High]", run.Out);
        Assert.Contains("supportsHttpsTrafficOnly = false. It meets the condition of the rule.", run.Out);
        Assert.Contains("Setting check S5 \"Storage accounts should prevent shared key access\" [Medium]", run.Out);
        Assert.Contains("- Setting S4 \"Storage accounts should have the specified minimum TLS version\": FieldUnknown (minimumTlsVersion = NotReturned).", run.Out);
        Assert.Contains("- Settings of the resource (Resource Graph): Complete, 1 row in 1 page.", run.Out);
        Assert.Contains("Security, a separate part: confirmed risk items 1; items that need confirmation 1;", run.Out);
        Assert.DoesNotContain("azops has no setting checks for this type", run.Out);
    }

    [Fact]
    public async Task ADatabaseReadsItsServerAndSaysWhatItDidNotRead()
    {
        var run = await Azure(Cfg.Database).RunAsync();
        Assert.Equal(0, run.Exit);
        Assert.Contains("- Setting Q5 \"Auditing on SQL server should be enabled\": Withheld. azops does not send this request: the documented reply of the request for this setting has a field for a secret. To check it yourself: in the portal, open the SQL server > Security > Auditing.", run.Out);
        Assert.DoesNotContain(run.Requests, r => r.Path.Contains("auditingSettings", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("- Firewall rules and auditing settings of the database itself (the settings above are those of its server): NotRead. azops does not read this.", run.Out);
        // The general sources are still about the database.
        var assessments = run.Requests.Single(r => SecAzure.Source(r) == "assessments").Json().GetProperty("query").GetString()!;
        Assert.Contains(Cfg.Database.ToLowerInvariant(), assessments);
    }

    [Fact]
    public async Task WhenTheSettingsQueryReturnsNothingNoRuleIsJudgedFromItAndNoneIsCalledSafe()
    {
        var run = await Azure(Cfg.Storage, (s, _, _) => s == "config" ? Sec.Graph([]) : null).RunAsync(json: true);
        Assert.Equal(new[] { "S1", "S2", "S3", "S4", "S5" }.Select(r => (r, "ZeroRows")), Unchecked(run));
        Assert.Empty(NoHits(run));
        Assert.Equal("ZeroRows", State(run, "ResourceSettings"));
        var denied = await Azure(Cfg.Storage, (s, _, _) => s == "config" ? RecordingHandler.Error(HttpStatusCode.Forbidden, "AuthorizationFailed") : null).RunAsync(json: true);
        Assert.Equal(new[] { "S1", "S2", "S3", "S4", "S5" }.Select(r => (r, "Denied")), Unchecked(denied));
        // A row of another resource is not the answer.
        var other = await Azure(Cfg.Storage, (s, _, _) => s == "config"
            ? Sec.Graph([Cfg.Row(Cfg.Storage.Replace("stexample01", "stexample02"), Cfg.StorageType, ("supportsHttpsTrafficOnly", false))]) : null).RunAsync(json: true);
        Assert.Equal(new[] { "S1", "S2", "S3", "S4", "S5" }.Select(r => (r, "NotThisResource")), Unchecked(other));
        Assert.Empty(Hits(other));
    }

    [Fact]
    public void T42_TheSettingQueriesFilterOnTheResourceAndProjectItsIdAndType()
    {
        foreach (var name in new[] { "check-sec-config-storage", "check-sec-config-keyvault", "check-sec-config-web", "check-sec-config-sql" })
        {
            var text = Kql.Load(name, ("id", "'x'")).Text;
            Assert.StartsWith("resources\n| where type ", text);
            Assert.Contains("| where tolower(id) == 'x'", text);
            Assert.Contains("| project id, type = tolower(type), resourceKind = tostring(kind),", text);
            // A field is projected as it is stored. A conversion would turn a missing field into an empty text or a false.
            Assert.DoesNotMatch(@"= (tostring|tobool|toint|coalesce|iff|iif)\(properties", text);
            // "kind" is a reserved word of the query language: as the name of a column it is refused with HTTP 400 (seen in the lab).
            Assert.DoesNotMatch(@"(?m)[|,]\s*(kind|type|project|where|order|by|asc|desc|in|on|and|or|not|contains|has)\s*=(?!=)(?<!type =)", text);
        }
        // The three general queries that are about one resource return the resource they matched, so each row can be checked.
        Assert.Contains("resourceId = tolower(tostring(properties.resourceDetails.Id))", Kql.Load("check-sec-assessments", ("id", "'x'")).Text);
        Assert.Contains("resourceId = tolower(tostring(identifier.AzureResourceId))", Kql.Load("check-sec-alerts", ("id", "'x'"), ("start", "datetime(2026-01-01)"), ("end", "datetime(2026-01-02)")).Text);
        Assert.Contains("resourceId = tolower(tostring(properties.resourceId))", Kql.Load("check-sec-policy", ("id", "'x'")).Text);
    }

    [Fact]
    public async Task RowsOfTheGeneralSourcesThatNameAnotherResourceAreNotUsed()
    {
        var azure = new SecAzure
        {
            On = (source, _, _) => source switch
            {
                "assessments" => Sec.Graph([Sec.Assessment("k1", "Example healthy", "Healthy"), Sec.Assessment("k2", "Example elsewhere", resource: Cfg.Storage)]),
                "policy" => Sec.Graph([Sec.Policy("Compliant"), Sec.Policy("NonCompliant", definitionName: "example-elsewhere").Replace("\"resourceId\"", "\"other\"")]),
                "alerts" => Sec.Graph([Sec.Alert("/alerts/1", "Example alert elsewhere", resource: Cfg.Storage)]),
                _ => null
            }
        };
        var run = await azure.RunAsync();
        Assert.Equal(0, run.Exit);
        Assert.DoesNotContain("elsewhere", run.Out);
        Assert.DoesNotContain("none is unhealthy", run.Out);
        Assert.DoesNotContain("are Compliant", run.Out);
        Assert.Contains("- Defender assessments: NotThisResource, 1 row. The reply, or some of its rows, were not whole or could not be tied to this resource, so they were not used. Nothing is said about what was not found.", run.Out);
        Assert.Contains("- Defender assessments: RowsNotUsed, 1 row in 1 page; 1 more row of the reply was not used.", run.Out);
        Assert.Contains("- Defender alerts: RowsNotUsed, 0 rows in 1 page; 1 more row of the reply was not used.", run.Out);
        Assert.Contains("- Policy states: NotThisResource, 1 row.", run.Out);
        Assert.Contains("- Defender alerts: NotThisResource, 1 row.", run.Out);
        Assert.Contains("Security, a separate part: confirmed risk items 0; items that need confirmation 0;", run.Out);
        Assert.DoesNotMatch(new Regex("stexample01", RegexOptions.IgnoreCase), run.Out);
    }
}
