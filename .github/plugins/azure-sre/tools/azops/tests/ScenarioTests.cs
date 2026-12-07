using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;

namespace AzOps.Tests;

public class ScenarioTests
{
    [Theory]
    [InlineData("other", "default action", "Possible missing allow rule")]
    [InlineData("deny-example", null, "Denied by rule")]
    [InlineData("named-rule", null, "Denied by rule")]
    [InlineData("", null, "Unclassified")]
    public void DenialsSeparateNamedRulesFromDefaultAction(string rule, string? reason, string classification) =>
        Assert.Equal(classification, FirewallDiagnostics.Classify(rule, reason));

    [Fact]
    public void DenialSummaryCombinesRulesAndLooksUpSourceHosts()
    {
        var t = Scenario.Local(DateTimeOffset.Parse("2026-12-06T10:00Z"));
        FirewallHit Hit(string ip, long count, DateTimeOffset measured) =>
            new("AZFWApplicationRule", "example.com", ip, "Deny", "policy", "group", "collection", "rule", "", false,
                count, measured, "Denied by rule");
        var dest = Assert.Single(FirewallDiagnostics.Summarize([
            Hit("2001:db8::2", 2, t), Hit("2001:db8::2", 5, t.AddMinutes(1)), Hit("2001:db8:1::1", 3, t)
        ], ExampleProfile()));
        Assert.Equal("example.com", dest.Destination);
        Assert.Equal(10, dest.Count);
        Assert.Equal(t.AddMinutes(1), dest.LastSeen);
        Assert.Collection(dest.Sources, first => Assert.Equal(new("2001:db8::2", "vm", "client", 7), first),
            second => Assert.Equal(new("2001:db8:1::1", null, null, 3), second));
    }

    [Fact]
    public void ProfileValidatesRequiredFieldsInsteadOfUsingEmptyValues()
    {
        var error = Assert.Throws<UsageException>(() => OpsProfile.Parse(ProfileJson.Replace("\"identities\": {}", "\"other\": {}")));
        Assert.Contains("identities", error.Message);
        Assert.Empty(ExampleProfile().Identities);
    }

    [Fact]
    public void ActivityUsesTerminalStatusAndKeepsUncorrelatedEventsSeparate()
    {
        var t = DateTimeOffset.Parse("2026-12-06T10:00Z");
        var fail = new ActivityError("Conflict", "busy");
        var failed = new ActivityEvent("CORR", "op", "/target/child/one", null, null, "write", "Failed", t.AddMinutes(2), fail);
        var operations = ActivityChanges.Merge([
            failed, failed with { CorrelationId = "corr", Time = t, Caller = "actor", Status = "Started", Error = null },
            failed with { Time = t.AddMinutes(3), Status = "Accepted", Error = null },
            failed with { CorrelationId = null, OperationId = null }, failed with { CorrelationId = null, OperationId = null }
        ]);
        Assert.Equal(3, operations.Length);
        var combined = Assert.Single(operations, o => o.CorrelationId is not null);
        Assert.Equal("actor", combined.Caller);
        Assert.Equal("Failed", combined.Status);
        Assert.Equal(fail, combined.Error);
        Assert.Equal(t, combined.StartedAt);
        Assert.Equal(t.AddMinutes(2), combined.EndedAt);
        Assert.Equal(TimeSpan.FromHours(8), combined.EndedAt!.Value.Offset);
        Assert.True(ActivityChanges.InScope("/target/child/one", "/TARGET", true));
        Assert.False(ActivityChanges.InScope("/target-second", "/target", true));
    }

    [Theory]
    [InlineData("""{"error":{"code":"Conflict","message":"busy"}}""", "Conflict", "busy")]
    [InlineData("""{"Message":"Invalid request","ModelState":{"resource":["{\"Error\":{\"Code\":\"InvalidFqdn\",\"Message\":\"bad host\"}}"]}}""",
        "InvalidFqdn", "bad host")]
    [InlineData("""{"code":"TopLevel","message":"direct"}""", "TopLevel", "direct")]
    [InlineData("no JSON", null, "no JSON")]
    public void ParsesActivityStatusMessageObjectsAndNestedJsonStrings(string raw, string? code, string expected)
    {
        using var quoted = JsonDocument.Parse(JsonSerializer.Serialize(raw));
        Assert.Equal(new(code, expected), ActivityChanges.ParseStatusMessage(quoted.RootElement));
        if (raw.StartsWith('{'))
        {
            using var parsed = JsonDocument.Parse(raw);
            Assert.Equal(new(code, expected), ActivityChanges.ParseStatusMessage(parsed.RootElement));
        }
    }

    [Fact]
    public void ScenarioTextAndJsonPreserveTaiwanTimeAndReplayEvidence()
    {
        var time = Scenario.Local(DateTimeOffset.Parse("2026-12-06T10:00Z"));
        var result = new ScenarioResult("fw-deny", 2.3, new { time },
            [new("IDPS", "Query failed", true)], [new("Firewall Deny", "POST /query", null, "AZFWApplicationRule\n| count")]);
        using var text = new StringWriter();
        ScenarioOutput.Write(text, result, false, () => text.WriteLine("result detail"));
        Assert.Contains("Taiwan time (UTC+8)", text.ToString());
        Assert.Contains("[Incomplete] IDPS", text.ToString());
        Assert.Contains("[Observed] Firewall Deny: POST /query", text.ToString());
        Assert.EndsWith("| count" + Environment.NewLine, text.ToString());
        using var json = new StringWriter();
        ScenarioOutput.Write(json, result, true, () => throw new InvalidOperationException());
        using var doc = JsonDocument.Parse(json.ToString());
        Assert.EndsWith("+08:00", doc.RootElement.GetProperty("result").GetProperty("time").GetString());
        Assert.Equal("Observed", doc.RootElement.GetProperty("evidence")[0].GetProperty("evidenceLevel").GetString());
    }

    [Fact]
    public void NetPathDoesNotUseAmbientDeniesAsProofForTheProbe()
    {
        var probe = ReadPacket("""
            {"started":"2026-12-06T10:00Z","ended":"2026-12-06T10:01Z","identity":"S-1-5-18","dns":{"ips":["2001:db8:1::1"]},
             "winHttp":{},"winHttp32":{},"machine":{"state":"read"},"defaultUser":{"state":"read"},"proxyTcp":{"ok":true},
             "direct":{"http":"000","exit":35,"connectTime":"0.100","tlsTime":"0.000"},
             "proxy":{"http":"200","connect":"200","exit":0,"tlsTime":"0.100","local":"2001:db8:1::2"}}
            """);
        FirewallHit hit = new("AZFWApplicationRule", "example.com", "2001:db8:1::3", "Deny", "policy", "group", "collection", "rule",
            "", false, 42, probe.Started, "Denied by rule");
        var layers = NetworkPath.Layers(probe, [], [hit], true, new("2001:db8:1::3", 8080));
        Assert.Equal("TLS", Assert.Single(layers, l => l.Status == "Failed").Layer);
        Assert.Contains(layers, l => l.Path == "proxy" && l.Layer == "Firewall" && l.Status == "Records found");
        Assert.Throws<OperationException>(() => NetworkPath.ParseProbe(new(0, "NETPATH1 data", "", "truncated")));
    }

    [Fact]
    public void NetPathDoesNotAttributeTcpTimeoutToADifferentSourceNic()
    {
        var probe = ReadPacket("""
            {"started":"2026-12-06T10:00Z","ended":"2026-12-06T10:01Z","identity":"S-1-5-18","dns":{"ips":["2001:db8:1::1"]},
             "winHttp":{},"winHttp32":{},"machine":{"state":"read"},"defaultUser":{"state":"read"},"proxyTcp":{"ok":true},
             "direct":{"http":"000","exit":28,"local":"2001:db8:1::4"},"proxy":{"http":"200","exit":0}}
            """);
        NicPath differentSource = new("nic", "2001:db8:1::5", "direct", "2001:db8:1::1", 443,
            new("2001:db8:1::/64", "None", [], null), "Deny", []);
        var layers = NetworkPath.Layers(probe, [differentSource], [], true, new("2001:db8:1::3", 8080));
        Assert.Equal("Transport", Assert.Single(layers, l => l.Status == "Failed").Layer);
    }

    [Fact]
    public void EffectiveNsgUsesPriorityAndDoesNotGuessUnexpandedServiceTags()
    {
        using var doc = JsonDocument.Parse("""
            {"networkSecurityGroup":{"id":"/group"},
             "effectiveSecurityRules":[
               {"name":"deny","direction":"Outbound","protocol":"All","priority":200,"access":"Deny","destinationAddressPrefix":"*",
                "sourceAddressPrefix":"*","sourcePortRange":"*","destinationPortRange":"0-65535"},
               {"name":"proxy","direction":"Outbound","protocol":"Tcp","priority":100,"access":"Allow","destinationAddressPrefix":"2001:db8:1::7/128",
                "sourceAddressPrefixes":["2001:db8:1::/64"],"sourcePortRanges":["0-65535"],"destinationPortRanges":["8080-8080"]},
               {"name":"tag","direction":"Outbound","protocol":"Tcp","priority":110,"access":"Allow","destinationAddressPrefix":"VirtualNetwork",
                "sourceAddressPrefix":"*","sourcePortRange":"*","destinationPortRange":"443"}]}
            """);
        var source = IPAddress.Parse("2001:db8:1::8");
        var destination = IPAddress.Parse("2001:db8:1::7");
        Assert.Equal("Allow", NetworkRules.Nsg([doc.RootElement], source, destination, 8080).Access);
        Assert.Equal("Deny", NetworkRules.Nsg([doc.RootElement], source, destination, 80).Access);
        Assert.Equal("Unknown", NetworkRules.Nsg([doc.RootElement], source, destination, 443).Access);
    }

    [Fact]
    public void EffectiveRouteSelectsLongestActivePrefixThenUserOverDefault()
    {
        using var doc = JsonDocument.Parse("""
            [
              {"state":"Active","addressPrefix":["::/0"],"source":"Default","nextHopType":"Internet"},
              {"state":"Active","addressPrefix":["2001:db8:1::/64"],"source":"Default","nextHopType":"VnetLocal"},
              {"state":"Active","addressPrefix":["2001:db8:1::/64"],"source":"User","nextHopType":"VirtualAppliance","nextHopIpAddress":["2001:db8:1::a"]},
              {"state":"Invalid","addressPrefix":["2001:db8:1::7/128"],"source":"User","nextHopType":"None"}
            ]
            """);
        var route = NetworkRules.Route(doc.RootElement.EnumerateArray(), IPAddress.Parse("2001:db8:1::7"));
        Assert.NotNull(route);
        Assert.Equal("2001:db8:1::/64", route.Prefix);
        Assert.Equal("VirtualAppliance", route.NextHop);
        Assert.Equal(["2001:db8:1::a"], route.NextHopIps);
    }

    private static GuestProbe ReadPacket(string json)
    {
        using var buffer = new MemoryStream();
        using (var zip = new GZipStream(buffer, CompressionMode.Compress, leaveOpen: true))
            zip.Write(Encoding.UTF8.GetBytes(json));
        return NetworkPath.ParseProbe(new(0, $"NETPATH1 {Convert.ToBase64String(buffer.ToArray())}", "", "complete"));
    }

    private static OpsProfile ExampleProfile() => OpsProfile.Parse(ProfileJson);

    private const string ProfileJson = """
        {
          "subscriptions": {
            "sandbox": {"id":"00000000-0000-0000-0000-000000000001", "name":"sandbox"},
            "connectivity": {"id":"00000000-0000-0000-0000-000000000002", "name":"connect"},
            "management": {"id":"00000000-0000-0000-0000-000000000003", "name":"manage"}
          },
          "firewallResourceId":"/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/fw",
          "firewallPolicyResourceId":"/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg/providers/Microsoft.Network/firewallPolicies/policy",
          "socWorkspace": {
            "resourceId":"/subscriptions/00000000-0000-0000-0000-000000000003/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/log",
            "customerId":"00000000-0000-0000-0000-000000000004"
          },
          "hosts":{"2001:db8:0:0:0:0:0:2":{"name":"vm","role":"client"}},
          "proxy":{"ip":"2001:db8:1::3","port":8080},
          "identities": {}
        }
        """;
}
