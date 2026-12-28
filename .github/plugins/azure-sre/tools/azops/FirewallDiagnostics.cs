using System.Text.Json.Serialization;
using Azure.Monitor.Query;

namespace AzOps;

internal sealed record FirewallDenials(DateTimeOffset From, DateTimeOffset To, FirewallDestination[]? Destinations,
    long? IdpsDeny, long? IdpsDrop)
{
    public string Firewall { get; init; } = "";
    public string Workspace { get; init; } = "";
    public FirewallLeg NetworkRules { get; init; } = new(true, true, [], null);
    public FirewallLeg ApplicationRules { get; init; } = new(true, true, [], null);
    public string[] NotChecked { get; init; } = ["NSG rules", "routes", "the destination itself"];
    // The one command to run next when no record matched.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Next { get; init; }
}
// One table of the firewall query: whether the options select it, whether its query finished, the filters applied,
// and why it was not read. Read is true only when the query finished.
internal sealed record FirewallLeg(bool Selected, bool Read, string[] Filters, string? Reason)
{
    public override string ToString() => !Read ? $"not read. {Reason}" :
        Filters.Length == 0 ? "read" : $"read, filtered by {string.Join(" and ", Filters)}";
}
internal sealed record FirewallDestination(string Destination, long Count, DateTimeOffset LastSeen,
    FirewallSource[] Sources, FirewallHit[] Rules);
internal sealed record FirewallSource(string Ip, string? Name, string? Role, long Count);
internal sealed record FirewallHit(string Table, string Destination, string SourceIp, string Action, string Policy,
    string RuleCollectionGroup, string RuleCollection, string Rule, string ActionReason, bool? IsTlsInspected,
    long Count, DateTimeOffset LastSeen, string? Classification);

internal static class FirewallDiagnostics
{
    /// <summary>
    /// A KQL string for a command that is printed to be pasted. It is single-quoted whatever it holds, because Windows
    /// PowerShell 5.1 drops a double quote inside an argument when it starts a program. The backslash is escaped before
    /// the single quote, so the backslash that escapes a quote is not escaped again.
    /// </summary>
    internal static string KqlString(string value) =>
        "'" + value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("'", "\\'", StringComparison.Ordinal) + "'";

    internal static string Classify(string? rule, string? reason) =>
        string.Equals(reason?.Trim(), "Default Action", StringComparison.OrdinalIgnoreCase) ? "Possible missing allow rule" :
        string.IsNullOrWhiteSpace(rule) ? "Unclassified" : "Denied by rule";

    internal static FirewallDestination[] Summarize(IEnumerable<FirewallHit> hits, OpsProfile profile) => hits
        .GroupBy(hit => hit.Destination, StringComparer.OrdinalIgnoreCase)
        .Select(group => new FirewallDestination(group.Key, group.Sum(h => h.Count), group.Max(h => h.LastSeen),
            group.GroupBy(h => h.SourceIp).Select(source =>
            {
                var host = profile.Host(source.Key);
                return new FirewallSource(source.Key, host?.Name, host?.Role, source.Sum(h => h.Count));
            }).OrderByDescending(s => s.Count).ThenBy(s => s.Ip, StringComparer.Ordinal).ToArray(),
            group.OrderByDescending(h => h.Count).ThenByDescending(h => h.LastSeen).ToArray()))
        .OrderByDescending(d => d.Count).ThenBy(d => d.Destination, StringComparer.Ordinal).ToArray();

    internal static string RulePath(FirewallHit hit) =>
        string.Join(" / ", new[] { hit.Policy, hit.RuleCollectionGroup, hit.RuleCollection, hit.Rule }.Select(s => s.Length == 0 ? "Not reported" : s));

    internal static void Write(TextWriter writer, FirewallDenials result)
    {
        writer.WriteLine($"{result.From:O} to {result.To:O}");
        writer.WriteLine($"IDPS Deny: {result.IdpsDeny?.ToString() ?? "Unknown"}; Drop: {result.IdpsDrop?.ToString() ?? "Unknown"} (entire firewall time window)");
        var empty = result.Destinations is { Length: 0 };
        if (empty)
        {
            writer.WriteLine("No Firewall Deny record matched.");
            writer.WriteLine($"Time range: {result.From:O} to {result.To:O}");
            writer.WriteLine($"Firewall: {Output.SafeText(result.Firewall)}");
            writer.WriteLine($"Workspace: {Output.SafeText(result.Workspace)}");
        }
        writer.WriteLine($"Network rules (AZFWNetworkRule): {Output.SafeText(result.NetworkRules.ToString())}");
        writer.WriteLine($"Application rules (AZFWApplicationRule): {Output.SafeText(result.ApplicationRules.ToString())}");
        if (empty)
        {
            writer.WriteLine($"Not checked: {string.Join(", ", result.NotChecked[..^1])}, and {result.NotChecked[^1]}. " +
                "This result does not show whether the traffic was allowed or blocked.");
            writer.WriteLine($"Next: {Output.SafeText(result.Next ?? "")}");
        }
        if (result.Destinations is null)
            return;
        foreach (var destination in result.Destinations)
        {
            writer.WriteLine($"\n{Output.SafeText(destination.Destination)} | {destination.Count} hits | Last seen: {destination.LastSeen:O}");
            Output.Table(writer, ["Source IP", "Host", "Role", "Count"], destination.Sources.Select(s =>
                new object?[] { s.Ip, s.Name, s.Role, s.Count }));
            Output.Table(writer, ["Source IP", "Classification", "Count", "Last seen", "TLS inspection", "Policy / RCG / Collection / Rule"],
                destination.Rules.Select(h => new object?[]
                    { h.SourceIp, h.Classification, h.Count, h.LastSeen, h.IsTlsInspected, RulePath(h) }), width: 240);
        }
    }
}

internal sealed partial class AzureOperations
{
    private static string LogWindow(string resource, DateTimeOffset from, DateTimeOffset to) =>
        $"| where TimeGenerated between (datetime({Scenario.Utc(from)}) .. datetime({Scenario.Utc(to)}))\n| where _ResourceId =~ {Kusto(resource)}";

    private const string FirewallAggregate = """
        | summarize Count=count(), LastSeen=max(TimeGenerated)
            by Table, Destination, SourceIp, Action, Policy, RuleCollectionGroup, RuleCollection, Rule, ActionReason, IsTlsInspected
        | order by Count desc, LastSeen desc
        """;

    private static string FirewallQuery(OpsProfile profile, DateTimeOffset from, DateTimeOffset to,
        string actionFilter, string sourceFilter, string fqdnFilter, string networkFilter)
    {
        var window = LogWindow(profile.FirewallResourceId, from, to);
        return $$"""
            union
            (AZFWApplicationRule
            {{window}}
            {{actionFilter}}
            {{sourceFilter}}
            {{fqdnFilter}}
            | extend Table="AZFWApplicationRule", Destination=tolower(trim_end(@"\.", Fqdn))),
            (AZFWNetworkRule
            {{window}}
            {{actionFilter}}
            {{sourceFilter}}
            {{networkFilter}}
            | extend Table="AZFWNetworkRule", IsTlsInspected=bool(null),
                Destination=iff(DestinationIp contains ":", strcat("[", DestinationIp, "]:", DestinationPort),
                    strcat(DestinationIp, ":", DestinationPort)))
            """;
    }

    private static FirewallHit[] ReadFirewallHits(IReadOnlyList<Dictionary<string, object?>> rows) =>
        rows.Select(r =>
        {
            string TextOf(string key) => r.GetValueOrDefault(key) as string ?? "";
            var rule = TextOf("Rule");
            var reason = TextOf("ActionReason");
            var action = TextOf("Action");
            if (r.GetValueOrDefault("Count") is not long count || r.GetValueOrDefault("LastSeen") is not DateTimeOffset last)
                throw new OperationException("The firewall KQL query didn't return the expected Count or LastSeen.");
            return new FirewallHit(TextOf("Table"), TextOf("Destination"), TextOf("SourceIp"), action, TextOf("Policy"),
                TextOf("RuleCollectionGroup"), TextOf("RuleCollection"), rule, reason, r.GetValueOrDefault("IsTlsInspected") as bool?,
                count, last, action.Equals("Deny", StringComparison.OrdinalIgnoreCase) ? FirewallDiagnostics.Classify(rule, reason) : null);
        }).ToArray();

    private async Task<FirewallDenials> FirewallDenialsAsync(Scenario context)
    {
        var to = DateTimeOffset.UtcNow;
        var from = to - context.Cli.Since!.Value;
        var cli = context.Cli;
        var source = cli.SourceIp is { } ip ? $"| where SourceIp =~ {Kusto(ip)}" : "";
        var fqdn = cli.Fqdn is { } host ? $"| where trim_end(@'\\.', Fqdn) =~ {Kusto(host)}" : "";
        // --fqdn selects application rules and --dst selects network rules; the parser rejects the pair.
        // --port filters whichever tables are read. A table that is not read gets no other filter.
        var port = cli.DestinationPort is { } number ? $"| where DestinationPort == {number}" : "";
        var destination = cli.DestinationIp is { } address ? $"| where DestinationIp =~ {Kusto(address)}" : "";
        const string skip = "| where false";
        static string Lines(params string[] filters) => string.Join("\n", filters.Where(f => f.Length > 0));
        static string[] Named(params (string Name, object? Value)[] filters) =>
            filters.Where(f => f.Value is not null).Select(f => $"{f.Name} {f.Value}").ToArray();
        var applicationRules = cli.DestinationIp is null
            ? new FirewallLeg(true, true, Named(("SourceIp", cli.SourceIp), ("Fqdn", cli.Fqdn), ("DestinationPort", cli.DestinationPort)), null)
            : new FirewallLeg(false, false, [], "Its records carry an FQDN, not a destination IP. Use --fqdn <name> to search them.");
        var networkRules = cli.Fqdn is null
            ? new FirewallLeg(true, true, Named(("SourceIp", cli.SourceIp), ("DestinationIp", cli.DestinationIp), ("DestinationPort", cli.DestinationPort)), null)
            : new FirewallLeg(false, false, [], "Its records carry a destination IP, not an FQDN. Use --dst <IP> to search them.");
        var rules = FirewallQuery(context.Profile, from, to, """| where Action =~ "Deny" """,
            source, applicationRules.Selected ? Lines(fqdn, port) : skip, networkRules.Selected ? Lines(destination, port) : skip);
        var query = $$"""
            let denied = materialize(
            {{rules}}
            {{FirewallAggregate}}
            );
            let topDestinations = denied
                | summarize Total=sum(Count) by Destination
                | sort by Total desc, Destination asc
                | take {{context.Cli.Top}};
            denied | where Destination in (topDestinations | project Destination)
            """;
        var idps = $"""
            AZFWIdpsSignature
            {LogWindow(context.Profile.FirewallResourceId, from, to)}
            | summarize Deny=countif(Action =~ "Deny"), Drop=countif(Action =~ "Drop")
            """;
        var client = CreateLogsClient();
        var hitsTask = context.CaptureAsync("Firewall Deny", async () => ReadFirewallHits(
            await ScenarioLogsAsync(context, client, "Firewall Deny", query, from, to)));
        var idpsTask = context.CaptureAsync("IDPS", () => ScenarioLogsAsync(context, client, "IDPS", idps, from, to));
        await Task.WhenAll(hitsTask, idpsTask);
        var rows = await idpsTask;
        var counts = rows?.SingleOrDefault();
        if (rows is not null && (counts?.GetValueOrDefault("Deny") is not long || counts.GetValueOrDefault("Drop") is not long))
            context.Issue("IDPS", "The IDPS KQL query didn't return the expected Deny or Drop counts.");
        var destinations = await hitsTask is { } hits ? FirewallDiagnostics.Summarize(hits, context.Profile) : null;
        // A selected table counts as read only when the query finished.
        FirewallLeg Outcome(FirewallLeg leg) => destinations is not null || !leg.Selected ? leg :
            leg with { Read = false, Reason = "The query failed, so no record count is shown." };
        return new(Scenario.Local(from), Scenario.Local(to), destinations,
            counts?.GetValueOrDefault("Deny") as long?, counts?.GetValueOrDefault("Drop") as long?)
        {
            Firewall = context.Profile.FirewallResourceId, Workspace = context.Profile.SocWorkspace.ResourceId,
            NetworkRules = Outcome(networkRules), ApplicationRules = Outcome(applicationRules),
            Next = destinations is { Length: 0 } ? FirewallNext(context) : null
        };
    }

    // A longer window first. After a day with no record, check that the firewall sends logs to this workspace at all.
    private static string FirewallNext(Scenario context)
    {
        var cli = context.Cli;
        var auth = cli.Auth == AuthMode.Sp ? "--auth sp" : $"--subscription {cli.AuthSubscription}";
        if (cli.Since!.Value >= TimeSpan.FromHours(24))
            return "azops kql " + Output.ShellArg("union AZFWNetworkRule, AZFWApplicationRule " +
                $"| where _ResourceId =~ {FirewallDiagnostics.KqlString(context.Profile.FirewallResourceId)} " +
                "| summarize Records=count(), LastSeen=max(TimeGenerated) by Type") +
                $" {auth} --workspace {context.Profile.SocWorkspace.CustomerId} --since 24h";
        string?[] options = [cli.SourceIp is { } s ? $"--src {s}" : null, cli.Fqdn is { } f ? $"--fqdn {f}" : null,
            cli.DestinationIp is { } d ? $"--dst {d}" : null, cli.DestinationPort is { } p ? $"--port {p}" : null,
            cli.Top != 5 ? $"--top {cli.Top}" : null, cli.ProfilePath is { } path ? $"--profile {Output.ShellArg(path)}" : null];
        return string.Join(' ', new[] { $"azops fw-deny {auth} --since 24h" }.Concat(options.Where(o => o is not null)));
    }
}
