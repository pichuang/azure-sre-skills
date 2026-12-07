using Azure.Monitor.Query;

namespace AzOps;

internal sealed record FirewallDenials(DateTimeOffset From, DateTimeOffset To, FirewallDestination[]? Destinations,
    long? IdpsDeny, long? IdpsDrop);
internal sealed record FirewallDestination(string Destination, long Count, DateTimeOffset LastSeen,
    FirewallSource[] Sources, FirewallHit[] Rules);
internal sealed record FirewallSource(string Ip, string? Name, string? Role, long Count);
internal sealed record FirewallHit(string Table, string Destination, string SourceIp, string Action, string Policy,
    string RuleCollectionGroup, string RuleCollection, string Rule, string ActionReason, bool? IsTlsInspected,
    long Count, DateTimeOffset LastSeen, string? Classification);

internal static class FirewallDiagnostics
{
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
        if (result.Destinations is null)
            return;
        if (result.Destinations.Length == 0)
            writer.WriteLine("No Firewall Deny records matched the time window and filters.");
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
        var source = context.Cli.SourceIp is { } ip ? $"| where SourceIp =~ {Kusto(ip)}" : "";
        var fqdn = context.Cli.Fqdn is { } host ? $"| where trim_end(@'\\.', Fqdn) =~ {Kusto(host)}" : "";
        var rules = FirewallQuery(context.Profile, from, to, """| where Action =~ "Deny" """,
            source, fqdn, context.Cli.Fqdn is null ? "" : "| where false");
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
        return new(Scenario.Local(from), Scenario.Local(to), await hitsTask is { } hits ?
            FirewallDiagnostics.Summarize(hits, context.Profile) : null,
            counts?.GetValueOrDefault("Deny") as long?, counts?.GetValueOrDefault("Drop") as long?);
    }
}
