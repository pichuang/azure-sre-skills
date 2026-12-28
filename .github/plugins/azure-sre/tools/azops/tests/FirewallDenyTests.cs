using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzOps.Tests;

// MF item 4: destination and port filters, the legs each option reads, and what an empty result says.
public class FirewallDenyTests
{
    private const string Hit = """
        {"tables":[{"name":"PrimaryResult","columns":[{"name":"Table","type":"string"},{"name":"Destination","type":"string"},
          {"name":"SourceIp","type":"string"},{"name":"Action","type":"string"},{"name":"Policy","type":"string"},
          {"name":"RuleCollectionGroup","type":"string"},{"name":"RuleCollection","type":"string"},{"name":"Rule","type":"string"},
          {"name":"ActionReason","type":"string"},{"name":"IsTlsInspected","type":"bool"},{"name":"Count","type":"long"},
          {"name":"LastSeen","type":"datetime"}],
          "rows":[["AZFWNetworkRule","[2001:db8:1::9]:8443","2001:db8::2","Deny","","","","","Default Action",null,3,"2026-12-20T10:00:00Z"]]}]}
        """;
    private static readonly string NoHits = Regex.Replace(Hit, "\"rows\":\\[\\[.*\\]\\]", "\"rows\":[]");
    private const string Idps = """{"tables":[{"name":"PrimaryResult","columns":[{"name":"Deny","type":"long"},{"name":"Drop","type":"long"}],"rows":[[0,0]]}]}""";

    private static RecordingHandler Logs(string hits) => new(r =>
        r.Path != $"/v1/workspaces/{Azops.Customer}/query" ? RecordingHandler.Error(HttpStatusCode.NotFound, "UnexpectedTestRequest") :
        RecordingHandler.Ok(Kql(r).StartsWith("AZFWIdpsSignature", StringComparison.Ordinal) ? Idps : hits));

    private static string Kql(Recorded request) => request.Json().GetProperty("query").GetString()!.ReplaceLineEndings("\n");

    private static Task<RunOutput> RunAsync(string options, string hits, bool json = false) => Azops.RunAsync(
        ["fw-deny", "--subscription", Azops.NetworkSub, .. options.Split(' ', StringSplitOptions.RemoveEmptyEntries), .. json ? ["--json"] : Array.Empty<string>()],
        Logs(hits), profile: Azops.Profile);

    // The application rule leg and the network rule leg of the deny query that was sent.
    private static (string Application, string Network) Legs(RunOutput run)
    {
        var query = Kql(Assert.Single(run.Requests, r => !Kql(r).StartsWith("AZFWIdpsSignature", StringComparison.Ordinal)));
        var split = query.IndexOf("(AZFWNetworkRule", StringComparison.Ordinal);
        var end = query.IndexOf("| summarize Count=count()", StringComparison.Ordinal);
        Assert.True(query.Contains("(AZFWApplicationRule") && split > 0 && end > split, query);
        return (query[..split], query[split..end]);
    }

    private const string Skip = "| where false";

    private const string Src = "| where SourceIp =~ \"2001:db8::2\"";
    private const string Fqdn = "Fqdn) =~ \"example.com\"";
    private const string Dst = "| where DestinationIp =~ \"2001:db8:1::9\"";
    private const string Port = "| where DestinationPort == 8443";

    // Each leg must hold every filter listed for it and none of the others. `-` marks a leg that is not read.
    [Theory]
    [InlineData("", "", "")]
    [InlineData("--source 2001:db8::2", Src, Src)]
    [InlineData("--src 2001:db8::2", Src, Src)]
    [InlineData("--fqdn example.com", Fqdn, "-")]
    [InlineData("--dst 2001:db8:1::9", "-", Dst)]
    [InlineData("--port 8443", Port, Port)]
    [InlineData("--dst 2001:db8:1::9 --port 8443", "-", Dst + ";" + Port)]
    [InlineData("--fqdn example.com --port 8443", Fqdn + ";" + Port, "-")]
    [InlineData("--src 2001:db8::2 --dst 2001:db8:1::9 --port 8443", "-", Src + ";" + Dst + ";" + Port)]
    [InlineData("--src 2001:db8::2 --fqdn example.com --port 8443", Src + ";" + Fqdn + ";" + Port, "-")]
    public async Task EachOptionFiltersTheLegItSelects(string options, string application, string network)
    {
        var run = await RunAsync(options, Hit);
        Assert.Equal("", run.Error);
        Assert.Equal(0, run.Exit);
        var legs = Legs(run);
        foreach (var (leg, expected) in new[] { (legs.Application, application), (legs.Network, network) })
        {
            var wanted = expected == "-" ? [Skip] : expected.Split(';', StringSplitOptions.RemoveEmptyEntries);
            foreach (var filter in new[] { Src, Fqdn, Dst, Port, Skip })
                Assert.True(leg.Contains(filter) == (wanted.Contains(filter) || (filter == Src && expected == "-" && options.Contains("2001:db8::2"))),
                    $"{options}: filter `{filter}` in\n{leg}");
        }
    }

    [Theory]
    [InlineData("--dst 2001:db8:1::9 --fqdn example.com", "--dst", "--fqdn")]
    [InlineData("--dst example.com", "--dst", "IP address")]
    [InlineData("--dst fe80::1%eth0", "--dst", "IP address")]
    [InlineData("--port 0", "--port", "1 to 65535")]
    [InlineData("--port 65536", "--port", "1 to 65535")]
    [InlineData("--port https", "--port", "1 to 65535")]
    [InlineData("--src 2001:db8::2 --source 2001:db8::2", "--src", "--source")]
    public async Task InvalidDestinationOptionsExitTwoAndSendNothing(string options, string first, string second)
    {
        var run = await RunAsync(options, Hit);
        Assert.Equal(2, run.Exit);
        Assert.Empty(run.Requests);
        Assert.Contains(first, run.Error);
        Assert.Contains(second, run.Error);
    }

    private static string[] Normalized(RunOutput run) => run.Lines
        .Select(l => Regex.Replace(l, @"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+\+08:00", "<time>")).ToArray();

    [Fact]
    public async Task EmptyResultStatesTheRangeTheScopeTheLegsAndWhatWasNotChecked()
    {
        var run = await RunAsync("--since 2h --dst 2001:db8:1::9 --port 8443", NoHits);
        Assert.Equal(0, run.Exit);
        var lines = Normalized(run);
        var start = Array.IndexOf(lines, "No Firewall Deny record matched.");
        Assert.True(start > 0, run.Out);
        Assert.Equal([
            "No Firewall Deny record matched.",
            "Time range: <time> to <time>",
            $"Firewall: {Azops.Firewall}",
            $"Workspace: {Azops.Workspace}",
            "Network rules (AZFWNetworkRule): read, filtered by DestinationIp 2001:db8:1::9 and DestinationPort 8443",
            "Application rules (AZFWApplicationRule): not read. Its records carry an FQDN, not a destination IP. Use --fqdn <name> to search them.",
            "Not checked: NSG rules, routes, and the destination itself. This result does not show whether the traffic was allowed or blocked.",
            $"Next: azops fw-deny --subscription {Azops.NetworkSub} --since 24h --dst 2001:db8:1::9 --port 8443"
        ], lines[start..(start + 8)]);
        Assert.DoesNotContain(lines, l => l.Contains("matched the time window and filters"));
    }

    [Fact]
    public async Task EmptyResultOverADayOrMoreChecksThatTheFirewallLogsAtAll()
    {
        var run = await RunAsync("--since 24h", NoHits);
        var next = Assert.Single(run.Lines, l => l.StartsWith("Next: ", StringComparison.Ordinal));
        // No double quote in the query: Windows PowerShell 5.1 drops one when it starts a program. The quotes around the
        // query are the ones of the shell the command is printed for.
        var query = $"union AZFWNetworkRule, AZFWApplicationRule | where _ResourceId =~ '{Azops.Firewall}' " +
            "| summarize Records=count(), LastSeen=max(TimeGenerated) by Type";
        Assert.Equal("Next: azops kql " + (OperatingSystem.IsWindows() ? "'" + query.Replace("'", "''") + "'" : $"\"{query}\"") + " " +
            $"--subscription {Azops.NetworkSub} --workspace {Azops.Customer} --since 24h", next);
        Assert.Contains("Network rules (AZFWNetworkRule): read", run.Lines);
        Assert.Contains("Application rules (AZFWApplicationRule): read", run.Lines);
    }

    [Fact]
    public async Task LegsArePrintedWithResultsAndCarriedInJson()
    {
        var text = await RunAsync("--dst 2001:db8:1::9", Hit);
        Assert.Contains(text.Lines, l => l.StartsWith("Application rules (AZFWApplicationRule): not read.", StringComparison.Ordinal) && l.Contains("--fqdn"));
        Assert.Contains("Network rules (AZFWNetworkRule): read, filtered by DestinationIp 2001:db8:1::9", text.Lines);
        Assert.DoesNotContain(text.Lines, l => l.StartsWith("Next: ", StringComparison.Ordinal));

        var json = (await RunAsync("--fqdn example.com --since 2h", NoHits, json: true)).Json().GetProperty("result");
        Assert.False(json.GetProperty("networkRules").GetProperty("read").GetBoolean());
        Assert.True(json.GetProperty("applicationRules").GetProperty("read").GetBoolean());
        Assert.Equal(Azops.Firewall, json.GetProperty("firewall").GetString());
        Assert.Equal(Azops.Workspace, json.GetProperty("workspace").GetString());
        Assert.Equal(["NSG rules", "routes", "the destination itself"],
            json.GetProperty("notChecked").EnumerateArray().Select(e => e.GetString()!).ToArray());
        Assert.Equal($"azops fw-deny --subscription {Azops.NetworkSub} --since 24h --fqdn example.com", json.GetProperty("next").GetString());
    }
}
