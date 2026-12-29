using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace AzOps;

// azops conn: was traffic between two addresses blocked (logs, the past), would it be
// blocked now (effective NSG and routes), and do the two directions route differently.
// Collection is in Connectivity; every judgement is in ConnEvaluator, which is pure.

internal sealed record ConnEndpoint(string Input, string Ip, string Kind, string? NicId, string? VmId, string? SubnetId);
internal sealed record DiagSetting(string Name, string? WorkspaceId, bool ResourceSpecific, string[] Categories);
internal sealed record FirewallInfo(string Id, string[] PrivateIps, Outcome<DiagSetting[]> Diagnostics);
// Enabled and TaEnabled are null when Resource Graph gave a value that is neither true nor false: not known, which is not "off".
internal sealed record FlowLogInfo(string Id, bool? Enabled, string Target, bool? TaEnabled, string? TaWorkspaceId)
{
    /// <summary>Its Traffic Analytics workspace can be queried: it has one, and nothing says the flow log or Traffic Analytics is off.</summary>
    public bool Queryable => TaWorkspaceId is not null && Enabled != false && TaEnabled != false;
}
internal sealed record LogLeg(string WorkspaceId, string Query, Outcome<LogRows> Result);
internal sealed record ConnEvidence(string Src, string Dst, int Port, TimeSpan Window, DateTimeOffset From, DateTimeOffset To,
    DateTimeOffset AsOf, ConnEndpoint Source, ConnEndpoint Destination, FirewallInfo[] Firewalls, FlowLogInfo[] FlowLogs,
    Outcome<JsonElement[]> SrcRoutes, Outcome<JsonElement[]> SrcNsg, Outcome<JsonElement[]> DstRoutes,
    Outcome<JsonElement[]> DstNsg, LogLeg[] Legs, SourceStatus[] Skipped, int? Subscriptions)
{
    /// <summary>The subscription given with --sub. Endpoints, firewalls and flow logs outside it are not used.</summary>
    public string? SelectedSubscription { get; init; }
    /// <summary>
    /// The ID of every flow log the sign-in can see, in any subscription. A short flow log ID in a log row must name one
    /// of these only. --sub does not make such an ID unique: the row does not say which subscription it is from.
    /// </summary>
    public string[]? VisibleFlowLogIds { get; init; }
    /// <summary>Display names of the subscriptions searched, for the text report. IDs stay in the JSON output.</summary>
    public string[]? SubscriptionNames { get; init; }
    /// <summary>TCP, UDP or ICMP when the user named a protocol. Only records of that protocol then decide.</summary>
    public string? Protocol { get; init; }
    /// <summary>Sources that do not apply to this question. They are listed and do not make the run incomplete.</summary>
    public SourceStatus[] Notes { get; init; } = [];
}

internal sealed record Observation(string Layer, string Workspace, string Resource, string Direction, string Action, long Count,
    string Unit, string FirstSeen, string LastSeen, string? Protocol, string? Port, string? Rule, string? Detail)
{
    /// <summary>InScope decides the answer. Unattributed and CrossesWindow are listed and decide nothing.</summary>
    public string Scope { get; init; } = "InScope";
    public bool IntervalBounds { get; init; }
    public string? ResourceId { get; init; }
    [JsonIgnore] public DateTimeOffset Last { get; init; }
}
internal sealed record RouteView(string Result, string? Prefix, string? NextHopType, string? NextHopIp, string? Source,
    string Hop, string? Reason);
internal sealed record NsgView(string Result, NsgMatch[] Rules, string? Reason);
internal sealed record ConnQuery(string Source, string Destination, string Port, string Window, string HistoryFrom,
    string HistoryTo, string CurrentAsOf, string Assumptions);
internal sealed record ConnDetails(string History, string Current, string Routes, ConnEndpoint Source, ConnEndpoint Destination,
    Observation[] Observations, NsgView SourceOutboundNsg, NsgView DestinationInboundNsg, RouteView ForwardRoute,
    RouteView ReturnRoute, string[] NotEvaluatedLayers);

internal static class Connectivity
{
    public const string Usage = "Use: azops conn <src-ip> <dst-ip> [port] [window] [--proto tcp|udp|icmp]. Example: azops conn 10.0.1.4 10.0.2.5 443 2h. " +
        "Addresses are IPv4; a VM or NIC resource ID or name also works. port is 1-65535. window is a number with m, h or d, " +
        "such as 30m, 2h, 24h or 7d; the default is 24h.";
    private const int MaxFirewalls = 10;
    private const int MaxWorkspaces = 5;
    private static readonly string[] EndpointTypes = ["microsoft.compute/virtualmachines", "microsoft.network/networkinterfaces"];

    public static async Task<TriageReport> RunAsync(TriageContext context)
    {
        var a = context.Args;
        TriageArgs.Require(a.Positional.Length is >= 2 and <= 4, Usage);
        var port = -1;
        var window = a.Since is null ? (TimeSpan?)null : TriageArgs.Duration(a.Since) ?? throw new UsageException("--since takes a window such as 30m, 2h, 24h or 7d.");
        foreach (var extra in a.Positional.Skip(2))
        {
            if (port < 0 && Regex.IsMatch(extra, @"\A[0-9]{1,5}\z") && int.Parse(extra, CultureInfo.InvariantCulture) is >= 1 and <= 65535 and var p)
                port = p;
            else if (window is null && TriageArgs.Duration(extra) is { } d)
                window = d;
            else
                throw new UsageException($"An argument after the destination is not a port (1-65535) or a window (30m, 2h, 24h, 7d). {Usage}");
        }
        var span = window ?? TimeSpan.FromHours(24);
        TriageArgs.Require(span <= TimeSpan.FromDays(90), "The window can be at most 90d.");

        var filter = new NameFilter(EndpointTypes, null, a.ResourceGroup, a.Sub);
        // Both ends are checked before either is looked up, so a bad ID at one end stops the command with nothing read.
        if (NameResolver.Preflight(a.Positional.Take(2), filter) is { } bad)
            return Triage.NameProblem("conn", bad);
        var sourceTask = EndpointAsync(context, a.Positional[0], "source", filter);
        var destinationTask = EndpointAsync(context, a.Positional[1], "destination", filter);
        var (source, sourceResolution, sourceIssue) = await sourceTask;
        var (destination, destinationResolution, destinationIssue) = await destinationTask;
        if ((sourceIssue ?? destinationIssue) is { } issue)
            return Triage.NameProblem("conn", issue, "Choose one and run again with it in place of the name: azops conn <src> <dst> [port] [window]");
        var resolved = new[] { sourceResolution, destinationResolution }.OfType<Resolution>().ToArray();
        var (src, dst) = (source!.Ip, destination!.Ip);
        TriageArgs.Require(src != dst, "Source and destination are the same address.");

        var ct = context.Deadline;
        var to = context.Now;
        var from = to - span;
        // With --sub the lookup itself is limited to that subscription, and the rows are checked again below.
        var endpointsTask = Triage.Observed(context.Azure.GraphAllAsync(Kql.Load("conn-endpoints", ("src", Kql.Str(src)), ("dst", Kql.Str(dst))),
            a.Sub is null ? [] : [a.Sub], ct));
        var infraTask = Triage.Observed(context.Azure.GraphAllAsync(Kql.Load("conn-infra"), [], ct));
        var subscriptions = await context.CaptureAsync(context.Azure.SubscriptionsAsync);
        // --sub limits which endpoints, firewalls and flow logs are used. Workspaces are not limited:
        // logs are often kept in another subscription.
        bool Selected(Dictionary<string, JsonElement> r) => a.Sub is null ||
            (Text(r, "subscriptionId") is { Length: > 0 } s ? s : Text(r, "id").Split('/').ElementAtOrDefault(2) ?? "")
                .Equals(a.Sub, StringComparison.OrdinalIgnoreCase);
        var endpointRows = (await endpointsTask).Where(Selected).ToArray();
        var allInfra = await infraTask;
        var infra = allInfra.Where(r => Text(r, "entry") == "workspace" || Selected(r)).ToArray();

        var firewalls = infra.Where(r => Text(r, "entry") == "firewall").Select(r => (Id: Text(r, "id"),
            Ips: r.TryGetValue("privateIps", out var ips) ? ips.Items().Select(i => i.GetString() ?? "").Where(i => i.Length > 0).ToArray() : []))
            .ToArray();
        var flowLogs = infra.Where(r => Text(r, "entry") == "flowLog").Select(r => new FlowLogInfo(Text(r, "id"), Bool(r, "enabled"),
            Text(r, "target"), Bool(r, "taEnabled"), Text(r, "taWorkspaceResourceId") is { Length: > 0 } w ? w : null)).ToArray();
        var customerIds = infra.Where(r => Text(r, "entry") == "workspace")
            .GroupBy(r => Text(r, "id"), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => Text(g.First(), "customerId"), StringComparer.OrdinalIgnoreCase);

        var (pinnedSource, sourceNics) = Pin(source, endpointRows, firewalls.SelectMany(f => f.Ips));
        var (pinnedDestination, destinationNics) = Pin(destination, endpointRows, firewalls.SelectMany(f => f.Ips));
        foreach (var (endpoint, nics) in new[] { (pinnedSource, sourceNics), (pinnedDestination, destinationNics) })
            if (endpoint is null)
                return Triage.NameProblem("conn", nics!, "Choose one and run again with its NIC resource ID in place of the address: azops conn <src> <dst> [port] [window]") with { Resolved = resolved };
        (source, destination) = (pinnedSource!, pinnedDestination!);

        // Current state: effective settings on both NICs, read while the logs are queried.
        var asOf = DateTimeOffset.UtcNow;
        Task<Outcome<JsonElement[]>> Effective(string? nic, Func<string, ArmRead> request) => nic is null
            ? Task.FromResult(Outcome<JsonElement[]>.NotRun(SourceWords.NotEvaluated, "This address is not on an Azure NIC that this sign-in can read."))
            : context.CaptureAsync(t => context.Azure.ArmListAsync(request(nic), t));
        var srcRoutes = Effective(source.NicId, ArmRead.EffectiveRoutes);
        var srcNsg = Effective(source.NicId, ArmRead.EffectiveNsgs);
        var dstRoutes = Effective(destination.NicId, ArmRead.EffectiveRoutes);
        var dstNsg = Effective(destination.NicId, ArmRead.EffectiveNsgs);

        var skipped = new List<SourceStatus>();
        var notes = new List<SourceStatus>();
        if (context.Azure.GraphScopeLimited)
            skipped.Add(new("Resource Graph (NICs, firewalls, flow logs)", SourceWords.NotEvaluated,
                "The tenant has more subscriptions than one Resource Graph query covers, so NICs, firewalls and flow logs in some subscriptions were not found. Use --sub to search one subscription."));
        foreach (var extra in firewalls.Skip(MaxFirewalls))
            skipped.Add(new($"Azure Firewall {Triage.Last(extra.Id)}", SourceWords.NotEvaluated,
                $"More than {MaxFirewalls} firewalls are readable; this one was not checked."));
        var firewallInfo = await Task.WhenAll(firewalls.Take(MaxFirewalls).Select(async f => new FirewallInfo(f.Id, f.Ips,
            await context.CaptureAsync(async t => ReadDiagnostics(await context.Azure.ArmListAsync(
                ArmRead.Get($"{f.Id}/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview"), t))))));

        // Past: logs. Flow records are queried only when both addresses are private. Then the workspace of a flow log
        // that covers either end comes first, so the limit never drops it for the flow log of another network. With a
        // public address no flow record is queried, and the firewall workspaces come first as they always did.
        var bothPrivate = IsPrivate(src) && IsPrivate(dst);
        string[] Scopes(ConnEndpoint p) => new[] { p.NicId, p.SubnetId, ConnEvaluator.VnetOf(p.SubnetId) }.OfType<string>().ToArray();
        string[] Covered(FlowLogInfo f) => new[] { source, destination }
            .Where(p => Scopes(p).Contains(f.Target, StringComparer.OrdinalIgnoreCase)).Select(p => p.Ip).ToArray();
        var plans = firewallInfo.SelectMany(f => f.Diagnostics.Value ?? []).Where(s => s.WorkspaceId is not null)
            .Select(s => (Id: s.WorkspaceId!, Firewall: true, s.ResourceSpecific, Legacy: !s.ResourceSpecific, Nta: false, Ends: Array.Empty<string>()))
            .Concat(flowLogs.Where(f => f.Queryable)
                .Select(f => (Id: f.TaWorkspaceId!, Firewall: false, ResourceSpecific: false, Legacy: false, Nta: true, Ends: Covered(f))))
            .GroupBy(p => p.Id, StringComparer.OrdinalIgnoreCase)
            .Select(g => (Id: g.First().Id, Firewall: g.Any(p => p.Firewall), ResourceSpecific: g.Any(p => p.ResourceSpecific),
                Legacy: g.Any(p => p.Legacy), Nta: g.Any(p => p.Nta), Ends: g.SelectMany(p => p.Ends).Distinct().ToArray()))
            .OrderByDescending(p => bothPrivate && p.Ends.Length > 0).ThenByDescending(p => p.Firewall).ThenBy(p => p.Id, StringComparer.OrdinalIgnoreCase).ToArray();
        // What a workspace that was left out receives is said with it, every kind of it, so the gap can be judged. Which
        // flow log covers an address is known only when the address is on a NIC that was read.
        var noNic = new[] { source, destination }.Where(p => p.NicId is null).Select(p => p.Ip).ToArray();
        foreach (var extra in plans.Skip(MaxWorkspaces))
        {
            var flow = !extra.Nta ? null
                : extra.Ends.Length > 0 ? $"a flow log that covers {string.Join(" and ", extra.Ends)}"
                : noNic.Length > 0 ? "a flow log"
                : "a flow log that targets neither the NIC, the subnet nor the virtual network of either address";
            var mayHold = extra.Firewall || (bothPrivate && extra.Ends.Length > 0);
            skipped.Add(new($"Workspace {Triage.Last(extra.Id)}", SourceWords.NotEvaluated,
                $"More than {MaxWorkspaces} log workspaces are in scope; this one was not queried. " +
                $"It receives {string.Join(" and ", new[] { extra.Firewall ? "Azure Firewall logs" : null, flow }.OfType<string>())}" +
                (mayHold ? ", so a record of this traffic may be in it." : ".") +
                (extra.Nta && !bothPrivate ? " Flow records are not queried when an address is public."
                    : extra.Nta && extra.Ends.Length == 0 && noNic.Length > 0
                        ? $" Whether that flow log covers {string.Join(" or ", noNic)} is not known, because the address is not on a NIC that this sign-in can read."
                    : "")));
        }

        using var gate = new SemaphoreSlim(5);
        (string, string)[] pair = [("src", Kql.Str(src)), ("dst", Kql.Str(dst))];
        (string, string)[] range = [("start", Kql.Time(from)), ("end", Kql.Time(to))];
        (string, string)[] tuple = [.. pair, ("port", Kql.Int(port)), .. range];
        async Task<LogLeg> Leg(string workspace, string customerId, string name, (string, string)[] values)
        {
            await gate.WaitAsync(CancellationToken.None);
            try
            {
                return new(workspace, name, await context.CaptureAsync(t =>
                    context.Azure.LogsAsync(customerId, Kql.Load(name, values), from.AddHours(-1), to.AddHours(1), t)));
            }
            finally { gate.Release(); }
        }
        var legs = (await Task.WhenAll(plans.Take(MaxWorkspaces).Select(async plan =>
        {
            if (!customerIds.TryGetValue(plan.Id, out var customerId) || !TriageArgs.IsGuid(customerId))
                return [new LogLeg(plan.Id, "conn-table-coverage", Outcome<LogRows>.NotRun(SourceWords.QueryFailed,
                    "This workspace is not readable through Resource Graph with this sign-in, so it could not be queried."))];
            var coverage = await Leg(plan.Id, customerId, "conn-table-coverage", range);
            // A failed coverage query does not stop the main queries; they run from the diagnostic settings alone.
            var tables = (coverage.Result.Value?.Rows ?? []).Select(r => ConnEvaluator.S(r, "TableName")).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var wanted = new List<(string Name, (string, string)[] Values)>();
            if (plan.Firewall && (plan.ResourceSpecific || tables.Any(t => t.StartsWith("AZFW", StringComparison.OrdinalIgnoreCase))))
                wanted.AddRange([("conn-fw-network", tuple), ("conn-fw-nat", tuple), ("conn-fw-threat", tuple),
                    ("conn-fw-application", [("src", Kql.Str(src)), ("port", Kql.Int(port)), .. range])]);
            if (plan.Firewall && (plan.Legacy || tables.Contains("AzureDiagnostics")))
                wanted.Add(("conn-fw-legacy", tuple));
            if (plan.Nta && bothPrivate)
                wanted.Add(("conn-nta-flows", tuple));
            var rest = await Task.WhenAll(wanted.Select(w => Leg(plan.Id, customerId, w.Name, w.Values)));
            return (LogLeg[])[coverage, .. rest];
        }))).SelectMany(l => l).ToArray();
        if (!bothPrivate && plans.Any(p => p.Nta))
            notes.Add(new("Traffic Analytics", SourceWords.NotEvaluated,
                "One address is public. Traffic Analytics keeps public addresses in other fields, which this preview does not query."));

        var evidence = new ConnEvidence(src, dst, port, span, from, to, asOf, source, destination, firewallInfo, flowLogs,
            await srcRoutes, await srcNsg, await dstRoutes, await dstNsg, legs, skipped.ToArray(), subscriptions.Value?.Length)
            {
                SelectedSubscription = a.Sub, VisibleFlowLogIds = allInfra.Where(r => Text(r, "entry") == "flowLog").Select(r => Text(r, "id")).ToArray(),
                Protocol = a.Protocol, Notes = notes.ToArray(),
                SubscriptionNames = a.Sub is null ? Triage.Names(subscriptions.Value)
                    : subscriptions.Value?.FirstOrDefault(s => s?.Id?.Equals(a.Sub, StringComparison.OrdinalIgnoreCase) == true)?.Name is { Length: > 0 } name ? [name] : null
            };
        return ConnEvaluator.Evaluate(evidence, context.DeadlineHit) with { Resolved = resolved };
    }

    private static async Task<(ConnEndpoint? Endpoint, Resolution? Resolution, NameIssue? Issue)> EndpointAsync(
        TriageContext context, string input, string side, NameFilter filter)
    {
        // Each part is plain decimal. A leading zero is rejected, because some parsers read it as octal.
        if (Regex.IsMatch(input, @"\A(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}\z") && IPAddress.TryParse(input, out var ip) &&
            ip.AddressFamily == AddressFamily.InterNetwork)
            return (new(input, ip.ToString(), "unknown", null, null, null), null, null);
        if (Regex.IsMatch(input, @"\A[0-9]{1,3}(\.[0-9]{1,3}){3}\z") && input.Split('.').Any(part => part.Length > 1 && part[0] == '0'))
            throw new UsageException($"The {side} address has a part with a leading zero. Write each part as a plain decimal number, such as 10.0.1.4. {Usage}");
        if (Regex.IsMatch(input, @"\A[0-9a-fA-F.:]+\z") && (input.Contains(':') || Regex.IsMatch(input, @"\A[0-9.]+\z")))
            throw new UsageException($"The {side} is not an IPv4 address such as 10.0.1.4. IPv6 is not supported in this preview. {Usage}");
        var (resolution, issue) = await NameResolver.ResolveAsync(context, input, filter);
        if (issue is not null)
            return (null, null, issue);
        var id = resolution!.ResourceId;
        var type = NameResolver.TypeOf(id);
        if (!EndpointTypes.Contains(type))
            throw new UsageException($"The {side} must be an IPv4 address, a VM, or a NIC. It is a {type ?? "resource of another type"}.");
        // Asked of the resource's own subscription, and a row is used only when its NIC is in that subscription.
        var subscription = id.Split('/')[2];
        var rows = await context.Azure.GraphAllAsync(Kql.Load("conn-endpoint-ips", ("id", Kql.Str(id.ToLowerInvariant()))), [subscription], context.Deadline);
        var addresses = rows.Where(r => IPAddress.TryParse(Text(r, "ip"), out var parsed) && parsed.AddressFamily == AddressFamily.InterNetwork)
            .Where(r => Cli.IsResourceId(Text(r, "nic"), "Microsoft.Network", "networkInterfaces") &&
                Text(r, "nic").Split('/')[2].Equals(subscription, StringComparison.OrdinalIgnoreCase))
            .Select(r => new ConnEndpoint(input, Text(r, "ip"), "nic", Text(r, "nic"), Empty(Text(r, "vm")), Empty(Text(r, "subnet")))).ToArray();
        if (addresses.Length == 1)
            return (addresses[0], resolution, null);
        if (addresses.Length == 0)
            throw new UsageException($"No private IPv4 address was found in Resource Graph for the {side}. Give the IP address instead.");
        var candidates = addresses.Take(NameResolver.MaxCandidates).Select(e => new Candidate("exact", e.NicId!, e.Ip,
            "private IP on a NIC", e.NicId!.Split('/')[4], e.NicId.Split('/')[2], "")).ToArray();
        var choice = new NameIssue(NameResolver.Ambiguous, "MultipleAddresses",
            $"The {side} {id} has {addresses.Length} private IP addresses. azops does not pick one. Choose one and run again with that IP address.",
            candidates, addresses.Length, resolution.Scope);
        return context.Choose?.Invoke(choice) is { } chosen
            ? (addresses.First(e => e.Ip == chosen.Name && e.NicId == chosen.Id), resolution, null)
            : (null, null, choice);
    }

    // Attach the NIC that holds the address. Two NICs in different networks can hold the same address.
    private static (ConnEndpoint? Endpoint, NameIssue? Issue) Pin(ConnEndpoint endpoint,
        IReadOnlyList<Dictionary<string, JsonElement>> rows, IEnumerable<string> firewallIps)
    {
        if (endpoint.NicId is not null)
            return (endpoint, null);
        var nics = rows.Where(r => Text(r, "entry") == "nic" && Text(r, "ip") == endpoint.Ip &&
            Cli.IsResourceId(Text(r, "id"), "Microsoft.Network", "networkInterfaces")).ToArray();
        if (nics.Length == 1)
            return (endpoint with { Kind = "nic", NicId = Text(nics[0], "id"), VmId = Empty(Text(nics[0], "vm")), SubnetId = Empty(Text(nics[0], "subnet")) }, null);
        if (nics.Length > 1)
            return (null, new(NameResolver.Ambiguous, "MultipleNics",
                $"{nics.Length} NICs that you can read use the address {endpoint.Ip}. azops does not pick one. Choose one and run again with its NIC resource ID in place of the address.",
                nics.Take(NameResolver.MaxCandidates).Select(r => new Candidate("exact", Text(r, "id"), $"{endpoint.Ip} on {Triage.Last(Text(r, "id"))}",
                    "microsoft.network/networkinterfaces", Text(r, "id").Split('/')[4], Text(r, "subscriptionId"), Text(r, "location"))).ToArray(),
                nics.Length, null));
        var kind = rows.Any(r => Text(r, "entry") == "publicIp" && Text(r, "ip") == endpoint.Ip) ? "azurePublicIp" :
            firewallIps.Contains(endpoint.Ip) ? "firewall" : "notFoundInAzure";
        return (endpoint with { Kind = kind }, null);
    }

    internal static DiagSetting[] ReadDiagnostics(JsonElement[] settings) => settings.Select(s =>
    {
        var p = s.Field("properties");
        return new DiagSetting(s.String("name") ?? "", p.String("workspaceId") is { Length: > 0 } w ? w : null,
            string.Equals(p.String("logAnalyticsDestinationType"), "Dedicated", StringComparison.OrdinalIgnoreCase),
            p.Field("logs").Items().Where(l => l.Field("enabled").ValueKind == JsonValueKind.True)
                .Select(l => l.String("category") ?? l.String("categoryGroup") ?? "").Where(c => c.Length > 0).ToArray());
    }).ToArray();

    internal static bool IsPrivate(string ip)
    {
        var b = IPAddress.Parse(ip).GetAddressBytes();
        return b[0] == 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 100 && b[1] is >= 64 and <= 127);
    }

    internal static string Text(Dictionary<string, JsonElement> row, string key) =>
        row.TryGetValue(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";
    // Resource Graph returns a bool column as true or false, and as 1 or 0 after a union. Anything else is not known.
    internal static bool? Bool(Dictionary<string, JsonElement> row, string key) =>
        !row.TryGetValue(key, out var v) ? null : v.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.Number when v.TryGetDecimal(out var n) => n == 1 ? true : n == 0 ? false : null,
            JsonValueKind.String => v.GetString()!.Trim().ToLowerInvariant() switch { "true" or "1" => true, "false" or "0" => false, _ => null },
            _ => null
        };
    private static string? Empty(string value) => value.Length == 0 ? null : value;
}

internal static class ConnEvaluator
{
    internal static readonly string[] NotEvaluatedLayers =
    [
        "Azure Firewall policy as it is now (only its past log records are read)", "NVAs and gateways", "on-premises devices",
        "the guest OS firewall", "the application itself", "protocols other than TCP in the NSG check"
    ];
    public const string AllowNote = "An allow record shows only that this layer allowed the traffic. It does not show that the connection succeeded end to end.";
    public const string InScope = "InScope";

    private static readonly Dictionary<string, (string Layer, string[] Tables)> Legs = new()
    {
        ["conn-fw-network"] = ("Azure Firewall network rule log", ["AZFWNetworkRule"]),
        ["conn-fw-application"] = ("Azure Firewall application rule log", ["AZFWApplicationRule"]),
        ["conn-fw-nat"] = ("Azure Firewall DNAT log", ["AZFWNatRule"]),
        ["conn-fw-threat"] = ("Azure Firewall threat intelligence and IDPS log", ["AZFWThreatIntel", "AZFWIdpsSignature"]),
        ["conn-fw-legacy"] = ("Azure Firewall log (AzureDiagnostics)", ["AzureDiagnostics"]),
        ["conn-nta-flows"] = ("Traffic Analytics flow log", ["NTANetAnalytics"])
    };

    public static TriageReport Evaluate(ConnEvidence e, bool deadlineHit)
    {
        // A NIC that is not attached to a running VM has no effective settings to read. That is an answer, not a failed read.
        e = e with
        {
            SrcRoutes = NotRunning(e.SrcRoutes, e.Source, "routes"), SrcNsg = NotRunning(e.SrcNsg, e.Source, "NSG rules"),
            DstRoutes = NotRunning(e.DstRoutes, e.Destination, "routes"), DstNsg = NotRunning(e.DstNsg, e.Destination, "NSG rules")
        };
        // The logs are searched for every protocol; only the NSG check is TCP.
        var pairText = $"{e.Src} -> {e.Dst}, " + (e.Port > 0 ? $"destination port {e.Port}" : "any destination port") +
            (e.Protocol is null ? ", any protocol" : $", protocol {e.Protocol}");
        var windowText = Triage.Span(e.Window);
        var firewallIds = e.Firewalls.Select(f => f.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var nicIds = new[] { e.Source.NicId, e.Destination.NicId }.OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
        var observations = e.Legs.Where(l => l.Result.Ok && Legs.ContainsKey(l.Query))
            .SelectMany(l => l.Result.Value!.Rows.SelectMany(r => Observe(l, r, e, firewallIds, nicIds))).OrderByDescending(o => o.Last).ToArray();
        // Only records from a firewall found in scope, or captured at one of the two NICs by a flow log that targets
        // it, inside the window, decide. When a protocol was named, only records of that protocol decide.
        var deciding = observations.Where(o => o.Scope == InScope && o.Direction == "forward").ToArray();
        var denies = deciding.Where(o => o.Action == "Deny").OrderByDescending(o => o.Count).ThenByDescending(o => o.Last).ToArray();
        var allows = deciding.Where(o => o.Action == "Allow").OrderByDescending(o => o.Count).ThenByDescending(o => o.Last).ToArray();
        var aside = observations.Where(o => o.Scope != InScope && o.Action is "Deny" or "Allow").ToArray();
        var otherProtocol = aside.Count(o => o.Scope == "OtherProtocol");
        var history = (denies.Length, allows.Length) switch
        {
            ( > 0, > 0) => "DenyAndAllowObserved", ( > 0, 0) => "DenyObserved", (0, > 0) => "AllowObserved", _ => "Inconclusive"
        };

        // Current state.
        var source = IPAddress.Parse(e.Src);
        var destination = IPAddress.Parse(e.Dst);
        var firewallsByIp = e.Firewalls.SelectMany(f => f.PrivateIps.Select(ip => (ip, Id: f.Id.ToLowerInvariant())))
            .Distinct().ToLookup(f => f.ip, f => f.Id);
        // Two NICs whose subnets are in one virtual network: both addresses are in that network's address space, which
        // the VirtualNetwork service tag covers. Nothing else is taken to be in the tag.
        var sharedVnet = e.Source.NicId is not null && e.Destination.NicId is not null && InVnet(e.Source.SubnetId) is { } vnetA &&
            vnetA.Equals(InVnet(e.Destination.SubnetId), StringComparison.OrdinalIgnoreCase) ? vnetA : null;
        IPAddress[]? inVirtualNetwork = sharedVnet is null ? null : [source, destination];
        var forwardRoute = Route(e.SrcRoutes, destination, firewallsByIp);
        var returnRoute = Route(e.DstRoutes, source, firewallsByIp);
        var nsgSkip = e.Protocol is not (null or "TCP") ? $"NSG rules are evaluated for TCP only, and the question is about {e.Protocol}."
            : e.Port <= 0 ? "No port was given, so NSG rules were not evaluated." : null;
        var sourceNsg = nsgSkip is not null ? new NsgView("NotEvaluated", [], nsgSkip)
            : Nsg(e.SrcNsg, source, destination, e.Port, "Outbound", inVirtualNetwork);
        // The destination's inbound rules are judged only when the packet is known to arrive with its original address.
        var destinationNsg = nsgSkip is not null ? new NsgView("NotEvaluated", [], nsgSkip)
            : e.Destination.NicId is null ? new NsgView("Unknown", [], e.DstNsg.Error)
            : forwardRoute.Result != "Read" ? new NsgView("Unknown", [], "The forward route is not known, so the address and port that reach the destination are not known.")
            : forwardRoute.Hop != "direct" ? new NsgView("Unknown", [], "The forward route does not go straight to the destination's network. A hop on it may translate the source address, so the destination's inbound rules can't be evaluated for a known address.")
            : Nsg(e.DstNsg, source, destination, e.Port, "Inbound", inVirtualNetwork);
        // Every reason that is confirmed to block the flow now, the widest first. A route with next hop None drops the
        // traffic whatever its port or protocol; an NSG rule was matched for TCP to the port that was given. This one
        // list makes the current state, its reason (the Now line, in the text and in the JSON), and the first
        // sentence of the answer, so a confirmed reason can't be in one and missing from another.
        (bool Route, string Text)[] blocks = e.Source.NicId is null ? [] : new (bool Route, string? Text)[]
        {
            (true, forwardRoute is { Result: "Read", Hop: "dropped" } ? $"The source NIC's effective route for {e.Dst} is {forwardRoute.Prefix} with next hop None, which drops the traffic." : null),
            (false, sourceNsg.Result == "Deny" ? $"The source NIC's effective outbound NSG rules deny it: {RuleText(sourceNsg)}." : null),
            (false, destinationNsg.Result == "Deny" ? $"The destination NIC's effective inbound NSG rules deny it: {RuleText(destinationNsg)}." : null)
        }.Where(b => b.Text is not null).Select(b => (b.Route, b.Text!)).ToArray();
        string current;
        string currentReason;
        if (e.Source.NicId is null)
            (current, currentReason) = ("Unknown", $"The source {e.Src} is not on an Azure NIC that this sign-in can read, so no effective setting was read.");
        else if (blocks.Length > 0)
            (current, currentReason) = ("WouldBlock", string.Join(' ', blocks.Select(b => b.Text)));
        else if (new[] { sourceNsg.Result, destinationNsg.Result }.Any(r => r is "Unknown" or "NotEvaluated") || forwardRoute.Result != "Read")
            (current, currentReason) = ("Unknown", string.Join(' ', new[] { sourceNsg.Result is "Unknown" or "NotEvaluated" ? "Source outbound NSG: " + sourceNsg.Reason : null,
                forwardRoute.Result != "Read" ? "Source route: " + forwardRoute.Reason : null,
                destinationNsg.Result is "Unknown" or "NotEvaluated" ? "Destination inbound NSG: " + destinationNsg.Reason : null }
                .Where(s => s is not null).Distinct()));
        else
            (current, currentReason) = ("NoBlockInEvaluatedLayers", $"The source NIC's outbound NSG rules, the source route, and the destination NIC's inbound NSG rules do not block TCP to port {e.Port}.");
        var returnDropped = returnRoute is { Result: "Read", Hop: "dropped" };

        // Forward and return routes, compared as configuration for an untranslated source address.
        // Only a record from a firewall in scope can change the judgement; one from elsewhere is listed and decides nothing.
        var translated = observations.Any(o => o.Action == "Translated" && o.Scope == InScope);
        var legacyRead = e.Legs.Any(l => l.Query == "conn-fw-legacy" && l.Result.Ok);
        var hops = new[] { forwardRoute.Hop, returnRoute.Hop };
        // Legacy-format logs matter for the routes only when a firewall that is a hop on this path writes them.
        var legacyOnPath = e.Firewalls.Any(f => hops.Contains("firewall:" + f.Id.ToLowerInvariant()) &&
            (f.Diagnostics.Value ?? []).Any(s => s.WorkspaceId is not null && !s.ResourceSpecific));
        // Replies are known to go back to the original source address only when the forward path is direct and no translation was recorded.
        var untranslated = forwardRoute is { Result: "Read", Hop: "direct" } && !translated;
        var both = $"(forward: {RouteText(forwardRoute)}; return: {RouteText(returnRoute)})";
        string routes;
        string routesReason;
        if (forwardRoute.Result != "Read" || returnRoute.Result != "Read")
            (routes, routesReason) = ("Unknown", "Effective routes were not read at both ends" +
                (forwardRoute.Result != "Read" ? $" (source: {forwardRoute.Reason})" : "") + (returnRoute.Result != "Read" ? $" (destination: {returnRoute.Reason})" : "") + ".");
        else if (hops.Contains("ambiguous"))
            (routes, routesReason) = ("Unknown", $"A next hop can't be tied to one device {both}. {forwardRoute.Reason ?? returnRoute.Reason}");
        else if (hops.Any(h => h is "gateway" or "other" or "internet" or "dropped"))
            (routes, routesReason) = ("Unknown", $"One direction leaves through a hop whose routing is not visible here, or is dropped {both}.");
        else if (translated)
            (routes, routesReason) = ("Unknown", "A DNAT record for this source was found in the window, so the destination may see or reply to a translated address. That is a past record; whether translation applies now is not known.");
        else if (legacyOnPath)
            (routes, routesReason) = ("Unknown", $"A firewall is on the path {both} and its logs are in the legacy format, in which DNAT lines are not parsed, so translation can't be ruled out.");
        else if (hops.All(h => h == "direct"))
            (routes, routesReason) = ("RoutesMatch", $"Neither direction passes a firewall or NVA {both}.");
        else if (forwardRoute.Hop == returnRoute.Hop)
            (routes, routesReason) = ("SuspectedMatch", $"Both directions use the same next hop {both}. Source translation at that hop is not visible, so this is not confirmed.");
        else
            (routes, routesReason) = ("SuspectedAsymmetric", $"The two directions use different next hops {both}. If a firewall translates the source address, the return path may still pass it, so this is suspected, not confirmed.");

        // Sources: what was read, what was not, and why.
        var sources = new List<SourceStatus>();
        var unknown = new List<string>();
        var next = new List<string>();
        var inScope = e.SelectedSubscription is null ? Triage.SubscriptionList(e.Subscriptions, e.SubscriptionNames)
            : $"subscription {(e.SubscriptionNames is [var only] ? $"{only} ({e.SelectedSubscription})" : e.SelectedSubscription)} (--sub)";
        // Neither address is anything this sign-in can read: no NIC, no firewall address, no Azure public IP.
        var neitherFound = e.Source.Kind == "notFoundInAzure" && e.Destination.Kind == "notFoundInAzure";
        if (e.Firewalls.Length == 0)
            sources.Add(new("Azure Firewall", SourceWords.NotEvaluated, $"No Azure Firewall is readable in {inScope}, so no firewall log was queried. A firewall this sign-in cannot see may still be on the path."));
        foreach (var firewall in e.Firewalls)
        {
            var name = $"Azure Firewall {Triage.Last(firewall.Id)}";
            if (!firewall.Diagnostics.Ok)
                sources.Add(new($"{name} diagnostic settings", firewall.Diagnostics.Status, firewall.Diagnostics.Error ?? ""));
            else if (firewall.Diagnostics.Value!.All(s => s.WorkspaceId is null))
                sources.Add(new($"{name} logs", SourceWords.NotLogged, "No diagnostic setting of this firewall sends logs to a Log Analytics workspace, so there is nothing here to query. Logs sent only to storage or an event hub are not read."));
            else if (!firewall.Diagnostics.Value!.Where(s => s.WorkspaceId is not null).SelectMany(s => s.Categories).Any(c =>
                c.Equals("allLogs", StringComparison.OrdinalIgnoreCase) || c.Contains("NetworkRule", StringComparison.OrdinalIgnoreCase)))
                sources.Add(new($"{name} network rule logs", SourceWords.NotLogged, "The diagnostic settings that send logs to a workspace do not include the network rule category."));
        }
        foreach (var group in e.Legs.GroupBy(l => l.WorkspaceId, StringComparer.OrdinalIgnoreCase))
        {
            var workspace = Triage.Last(group.Key);
            var coverage = group.FirstOrDefault(l => l.Query == "conn-table-coverage");
            if (coverage is { Result.Ok: false })
            {
                sources.Add(new($"Workspace {workspace} (which tables have rows)", coverage.Result.Status, coverage.Result.Error ?? ""));
                if (coverage.Result.Status == SourceWords.PermissionDenied)
                    next.Add($"Workspace {workspace} refused the query. {Triage.DeniedNote} For a missing role, ask for Log Analytics Reader.");
            }
            else if (coverage is { Result.Value.Partial: true })
            {
                // A cut-short table check is a failed source. Its rows, or its lack of rows, are not used for anything.
                sources.Add(new($"Workspace {workspace} (which tables have rows)", SourceWords.QueryFailed,
                    "Log Analytics returned a partial result for the table check, so it is not used. The log queries ran without it."));
                coverage = null;
            }
            foreach (var leg in group.Where(l => Legs.ContainsKey(l.Query)))
            {
                var (layer, tables) = Legs[leg.Query];
                var label = $"{layer} in workspace {workspace}";
                if (!leg.Result.Ok)
                {
                    sources.Add(new(label, leg.Result.Status, leg.Result.Error ?? ""));
                    continue;
                }
                var rows = leg.Result.Value!.Rows.Count;
                if (leg.Result.Value.Partial)
                {
                    // A cut-short result can hide a Deny, so the source counts as failed; the rows it did return stay listed.
                    sources.Add(new(label, SourceWords.QueryFailed, $"Log Analytics returned a partial result. The {rows} row group(s) it returned are listed; others may be missing."));
                    continue;
                }
                // Rows from another resource in a shared workspace do not show that this path is being logged.
                var flows = leg.Query == "conn-nta-flows";
                long? tableRows = coverage is { Result.Ok: true } ? coverage.Result.Value!.Rows
                    .Where(r => tables.Contains(S(r, "TableName"), StringComparer.OrdinalIgnoreCase) && (flows || firewallIds.Contains(S(r, "ResourceId"))))
                    .Sum(r => L(r, "hits")) : null;
                var from = flows ? "" : " from the firewalls in scope";
                // Other rows in a Traffic Analytics table can come from other NICs or be status rows. They show that the
                // workspace receives something, never that these two NICs are being logged.
                var detail = rows > 0 ? $"{rows} matching row group(s)."
                    : tableRows is null ? $"No record for this pair in the last {windowText}. Whether the table receives rows could not be checked."
                    : tableRows > 0 && flows ? $"No record for this pair in the last {windowText}. The table holds {tableRows} other rows around the window. They can come from other NICs or be status rows, so they do not show that these NICs are being logged."
                    : tableRows > 0 ? $"No record for this pair in the last {windowText}. The table holds {tableRows} other rows{from} around the window, so it is receiving rows from them."
                    : $"No record for this pair in the last {windowText}, and the table holds no rows{from} around the window, so this log may not be arriving.";
                sources.Add(new(label, SourceWords.Queried, detail));
                if (rows == 0 && (flows || tableRows is 0 or null) && leg.Query is "conn-fw-network" or "conn-nta-flows")
                    unknown.Add($"{label} is not shown to record these addresses around the window, so whether it records this traffic is unknown.");
                if (leg.Query == "conn-fw-application")
                    unknown.Add($"{label} is a sample of at most 50 row groups matched on the source address only. It is for reference and is not a complete list.");
            }
        }
        foreach (var endpoint in new[] { e.Source, e.Destination }.Where(p => p.NicId is not null))
        {
            var scopes = new[] { endpoint.NicId, endpoint.SubnetId, VnetOf(endpoint.SubnetId) }.OfType<string>().ToArray();
            var covering = e.FlowLogs.Where(f => scopes.Contains(f.Target, StringComparer.OrdinalIgnoreCase)).ToArray();
            if (covering.Length == 0)
                sources.Add(new($"Flow log for {endpoint.Ip}", SourceWords.NotEvaluated,
                    "No virtual network flow log that this sign-in can read targets this NIC, its subnet or its virtual network. One may exist where this sign-in can't see it. NSG flow logs are not read in this preview."));
            else if (!covering.Any(f => f.Queryable))
            {
                // What Resource Graph said, and no more: off, no workspace, or a state that could not be read.
                var log = covering[0];
                var why = log.Enabled == false ? "is disabled"
                    : log.TaEnabled == false ? "has Traffic Analytics turned off"
                    : "has no Traffic Analytics workspace";
                sources.Add(new($"Flow log for {endpoint.Ip}", SourceWords.NotEvaluated,
                    $"Flow log {Triage.Last(log.Id)} is visible but {why}. Its records, if any, are in storage, which this preview does not read."));
            }
            else if (covering.Where(f => f.Queryable).All(f => f.Enabled is null || f.TaEnabled is null))
            {
                // Names which of the two states could not be read.
                var log = covering.First(f => f.Queryable);
                var what = log.Enabled is not null ? $"Traffic Analytics is enabled on flow log {Triage.Last(log.Id)}"
                    : log.TaEnabled is not null ? $"flow log {Triage.Last(log.Id)} is enabled"
                    : $"flow log {Triage.Last(log.Id)} and its Traffic Analytics are enabled";
                unknown.Add($"Whether {what} (for {endpoint.Ip}): Resource Graph did not return a value that reads as true or false. Its Traffic Analytics workspace was queried anyway.");
            }
        }
        foreach (var (label, outcome) in new[] { ("Source NIC effective routes", e.SrcRoutes), ("Source NIC effective NSG rules", e.SrcNsg),
            ("Destination NIC effective routes", e.DstRoutes), ("Destination NIC effective NSG rules", e.DstNsg) })
            sources.Add(new(label, outcome.Status, outcome.Ok ? $"Read at {Triage.Tw(e.AsOf)}." : outcome.Error ?? ""));
        sources.AddRange(e.Skipped);
        sources.AddRange(e.Notes);

        // Sentences. Past and present are separate statements and never merge into one verdict.
        // One test decides "incomplete" for the status, the wording and the exit code: a failed source, the time limit, or anything skipped.
        var failedSources = sources.Count(s => s.Status is SourceWords.QueryFailed or SourceWords.PermissionDenied);
        var incomplete = Triage.Incomplete(sources, deadlineHit, e.Skipped.Length > 0);
        var gapNote = incomplete ? " Some sources failed, were cut short or were skipped (see Sources), so a Deny may be missing from this answer." : "";
        var queried = e.Legs.Count(l => l.Result.Ok && Legs.ContainsKey(l.Query));
        var asideNote = (aside.Length - otherProtocol > 0 ? $" {aside.Length - otherProtocol} Allow or Deny row group(s) could not be tied to these NICs or firewalls, or cross the edge of the window; they do not decide this answer; see Basis or the full JSON output (--json)." : "") +
            (otherProtocol > 0 ? $" {otherProtocol} Allow or Deny row group(s) are for another protocol than {e.Protocol}, or record no protocol; they do not answer this question; see Basis or the full JSON output (--json)." : "");
        // A firewall record is tied to the firewall, not to a NIC or a path.
        var firewallNote = deciding.Any(o => !o.IntervalBounds && o.Action is "Deny" or "Allow")
            ? " A firewall record shows that this firewall saw this pair of addresses. Without topology evidence it does not show that the traffic came from this NIC or took this path; another network can use the same private addresses."
            : "";
        // Deny rows that do not decide: the other direction, another protocol, outside the window, or not tied to this path.
        var denyAside = observations.Count(o => o.Action == "Deny" && !(o.Scope == InScope && o.Direction == "forward"));
        var denyAsideNote = denyAside == 0 ? "" : $" {denyAside} Deny row group(s) were also returned that do not match this question's direction, protocol, time range or scope. " +
            "They decide nothing, and this answer does not say that no Deny was recorded. See Basis or the full JSON output (--json).";
        // k. Traffic Analytics writes flow records in processing intervals of up to an hour, so the last hour can be incomplete.
        var flowLegs = e.Legs.Where(l => l.Query == "conn-nta-flows" && l.Result.Ok).ToArray();
        var flowRows = flowLegs.Sum(l => l.Result.Value!.Rows.Count);
        var includesLastHour = e.To > e.AsOf - TimeSpan.FromHours(1);
        var lateNote = flowLegs.Length == 0 || !includesLastHour ? null : flowRows > 0
            ? "The time range includes the last hour. Traffic Analytics writes flow records after the traffic, an hour later or more at its default processing interval, so the flow counts given here may be lower than what the last hour will show once it is written."
            : "The time range includes the last hour, and Traffic Analytics writes flow records after the traffic, an hour later or more at its default processing interval. No flow record was returned, which can also mean that records of the last hour are not written yet.";
        var matching = "this question's direction" + (e.Protocol is null ? "" : $", protocol ({e.Protocol})") + ", time range and scope";
        var answer = history switch
        {
            "DenyObserved" => $"Yes, a block was recorded. In the last {windowText}, {Describe(denies[0], e)}{More(denies, "Deny")}",
            "AllowObserved" => $"Evidence that matches {matching} shows Allow at one layer: in the last {windowText}, {Describe(allows[0], e)}{More(allows, "Allow")} Whether the traffic was blocked at another layer is not known.{denyAsideNote}{gapNote} {AllowNote}",
            "DenyAndAllowObserved" => $"Both blocked and allowed records exist in the last {windowText}. Deny: {Describe(denies[0], e)}{More(denies, "Deny")} Allow: {Describe(allows[0], e)}{More(allows, "Allow")}",
            _ when queried == 0 => $"Can't tell whether {pairText} was blocked: no firewall or flow log could be queried for the last {windowText}. That is not evidence that nothing was blocked.",
            _ => $"Can't tell whether {pairText} was blocked: the {queried} log quer{(queried == 1 ? "y" : "ies")} that answered returned no Allow or Deny record that matches {matching} in the last {windowText}. That is not proof that nothing was blocked, because complete log coverage is not proven.{(flowRows == 0 && lateNote is not null ? " " + lateNote : "")}{denyAsideNote}{gapNote}"
        } + firewallNote + asideNote;
        // A block that the current settings show is said first: it is what the reader can act on. It is the state when
        // read and never a record, so the past stays what the logs say, in the second part of the answer.
        // Its scope is what was evaluated, never more and never less. The widest reason opens it: a route with next hop
        // None, with the scope of the question, and then the NSG rules that deny as well, for TCP and the port. With
        // NSG rules alone the sentence says TCP also when no protocol was asked for. It is written from the list of
        // reasons above, so every confirmed reason is in it. The past keeps the scope of the question.
        if (current == "WouldBlock")
        {
            var dropping = string.Join(' ', blocks.Where(b => b.Route).Select(b => b.Text));
            var rules = string.Join(' ', blocks.Where(b => !b.Route).Select(b => b.Text));
            answer = (dropping.Length > 0
                ? $"The current route would drop {pairText}: {dropping}" + (rules.Length > 0 ? $" NSG rules also deny it, for TCP to destination port {e.Port}: {rules}" : "")
                : $"The current rules would block {e.Src} -> {e.Dst}, destination port {e.Port}, protocol TCP: {rules}" +
                  (e.Protocol is null ? " The NSG rules were evaluated for TCP only; no protocol was given, and no other protocol was evaluated." : "")) +
                $" That is the state when read, not a record: it does not show that traffic was blocked before. About the past: {answer}";
        }
        // Replies dropped on the way back are stated on their own; they are not part of the forward-only "now" value.
        // It is a fact only when the reply is known to go back to the original address; otherwise it is a condition.
        if (returnDropped)
            answer += untranslated
                ? $" Separately, replies would be dropped now: the destination NIC's effective route for {e.Src} is {returnRoute.Prefix} with next hop None."
                : $" Separately, if replies go back to the original address {e.Src}, they would be dropped now: the destination NIC's effective route for it is {returnRoute.Prefix} with next hop None. " +
                  "Whether the source address is translated on the way is not known, so this is not a finding that replies are dropped.";
        var conclusion = new List<string>
        {
            $"Asked: {pairText}. NSG rules are evaluated for TCP only." + (e.Protocol is null ? "" : $" Only {e.Protocol} records decide the answer about the past."),
            $"Past (logs from {Triage.Tw(e.From)} to {Triage.Tw(e.To)}): {history}.",
            current switch
            {
                "WouldBlock" => $"Now (effective settings read at {Triage.Tw(e.AsOf)}): WouldBlock. {currentReason}",
                "NoBlockInEvaluatedLayers" => $"Now (effective settings read at {Triage.Tw(e.AsOf)}): NoBlockInEvaluatedLayers. {currentReason} Passing these layers does not show that the connection works; other layers were not evaluated.",
                _ => $"Now: Unknown. {currentReason}"
            },
            $"Forward and return routes (current effective routes, assuming the source address is not translated): {routes}. {routesReason}"
        };
        // Each read is said for itself: one can be refused while the other answered, and that is said too. Whether a read that answered takes part in the answer is for the evaluation to say.
        foreach (var (side, endpoint, reads) in new[]
            {
                ("source", e.Source, new[] { ("routes", e.SrcRoutes), ("NSG rules", e.SrcNsg) }),
                ("destination", e.Destination, new[] { ("routes", e.DstRoutes), ("NSG rules", e.DstNsg) })
            })
        {
            var refusedReads = reads.Where(r => r.Item2.Status == SourceWords.NotApplicable && r.Item2.Code?.StartsWith(NotRunningCode, StringComparison.OrdinalIgnoreCase) == true).ToArray();
            if (refusedReads.Length == 0)
                continue;
            var what = string.Join(" and ", refusedReads.Select(r => r.Item1));
            var answered = reads.Where(r => r.Item2.Ok).Select(r => r.Item1).ToArray();
            conclusion.Add($"The {side} {endpoint.Ip}: Azure answered {refusedReads[0].Item2.Code} to the read of its effective {what}, which Azure gives only for a NIC attached to a running VM. " +
                Attached(endpoint) + $" Its current {what} can't be read, so {(refusedReads.Length == 1 ? "that is" : "they are")} not evaluated." +
                (answered.Length == 0 ? "" : $" The read of its effective {string.Join(" and ", answered)} answered."));
        }
        // c. The two ends, right under the answer, whether they were given as an address or as a name: the NIC and its VM
        // with what the answer's second line needs. An end that was not matched to a NIC says so.
        conclusion.InsertRange(0, new[] { ("Source", e.Source), ("Destination", e.Destination) }.Select(p => p.Item2.NicId is null
            ? $"{p.Item1} {p.Item2.Ip}: not matched to a NIC that this sign-in can read ({p.Item2.Kind}), so it has no resource ID, resource group or subscription to give."
            : $"{p.Item1} {p.Item2.Ip}: NIC {Named(p.Item2.NicId)}; " + (p.Item2.VmId is null ? "Resource Graph lists no VM for this NIC." : $"VM {Named(p.Item2.VmId)}.")));
        // h. Application rule Deny records for the same source. The log has an FQDN and no destination address.
        var appDenies = observations.Where(o => o.Action == "PossiblyRelated" && o.Scope is InScope or "OtherProtocol" && o.Direction == "forward" &&
            o.Detail?.StartsWith("logged action Deny", StringComparison.OrdinalIgnoreCase) == true).ToArray();
        if (appDenies.Length > 0)
            conclusion.Add($"Application rules: {appDenies.Sum(o => o.Count)} Deny record(s) in {appDenies.Length} row group(s) from the source {e.Src} were found on " +
                $"{string.Join(", ", appDenies.Select(o => o.Resource).Distinct())} in the last {windowText}. An application rule log records an FQDN and not the destination IP address, " +
                $"so it is not known whether any of them is the connection to {e.Dst}. They do not decide the answer, and the list is a sample of at most 50 row groups from each workspace query.");
        // k. Flow records are written late.
        // With no flow row the note is part of the Inconclusive answer; every other answer gets it as a line of its own.
        if (lateNote is not null && (flowRows > 0 || history != "Inconclusive" || queried == 0))
            conclusion.Add(lateNote);
        if (history == "DenyAndAllowObserved")
            conclusion.Add(AllowNote);
        if (neitherFound)
            conclusion.Add($"Neither {e.Src} nor {e.Dst} is on a NIC or firewall that this sign-in can read in {inScope}. A longer time range does not change that.");
        else
            conclusion.Add($"Searched: {inScope}.");

        // j. The list is cut at 20 rows, so the records that match the question come first and the ones for reference after.
        var basis = observations.OrderBy(o => o.Scope == InScope && o.Direction == "forward" && o.Action is "Deny" or "Allow" ? 0 : 1).Take(20).Select(o =>
            (o.Scope switch { InScope => "", "CrossesWindow" => "[does not decide: the interval crosses the edge of the window] ",
                "OtherProtocol" => "[does not decide: another protocol than the one asked, or none recorded] ",
                _ => "[does not decide: not tied to a firewall or NIC in scope] " }) +
            $"{o.Layer}, {o.Resource}, workspace {o.Workspace}: {o.Action} ({o.Direction}) {o.Count} {o.Unit}, " +
            (o.IntervalBounds ? $"processing intervals from {o.FirstSeen} to {o.LastSeen} (interval bounds, not event times)" : $"first {o.FirstSeen}, last {o.LastSeen}") +
            (o.Protocol is { Length: > 0 } ? $", protocol {o.Protocol}" : "") + (o.Port is { Length: > 0 } ? $", port {o.Port}" : "") +
            (o.Rule is null ? "" : $", rule {o.Rule}") + (o.Detail is null ? "" : $", {o.Detail}")).ToList();
        if (observations.Length > 20)
            basis.Add($"{observations.Length - 20} more row groups are in the JSON output (--json).");
        if (observations.Any(o => o.Action == "PossiblyRelated"))
            basis.Add("PossiblyRelated rows match the source address only (application rules record an FQDN, not the destination IP) and do not decide the answer.");
        if (observations.Any(o => o.Direction == "reverse"))
            basis.Add("reverse rows have the two addresses swapped. The log does not say which end opened the connection, and these rows do not decide the answer.");
        if (sharedVnet is not null && (sourceNsg.Rules.Length > 0 || destinationNsg.Rules.Length > 0))
            basis.Add($"Both NICs are in virtual network {Triage.Last(sharedVnet)}, so an NSG rule that names the VirtualNetwork service tag is read as matching both addresses. " +
                "For an address outside the NIC's own virtual network the tag is not evaluated.");
        // The confirmed reasons of a current block, from the same list as the answer, each with the scope it was evaluated for.
        foreach (var block in blocks)
            basis.Add($"Current block ({(block.Route ? "route: any port and any protocol" : $"NSG rule: TCP to destination port {e.Port}")}): {block.Text}");
        if (sourceNsg.Rules.Length > 0)
            basis.Add($"Source NIC outbound NSG (now): {sourceNsg.Result}. {RuleText(sourceNsg)}");
        if (destinationNsg.Rules.Length > 0)
            basis.Add($"Destination NIC inbound NSG (now): {destinationNsg.Result}. {RuleText(destinationNsg)}");
        if (forwardRoute.Result == "Read")
            basis.Add($"Forward route at the source NIC (now): {RouteText(forwardRoute)}");
        if (returnRoute.Result == "Read")
            basis.Add($"Return route at the destination NIC (now): {RouteText(returnRoute)}");

        if (deadlineHit)
            unknown.Add("The time limit passed before every source returned. Sources marked QueryFailed with that reason are missing from this answer, and the conclusion may change when they return.");
        // Two ends with the same gap are one sentence.
        if (e.Source.NicId is null && e.Destination.NicId is null && e.Source.Kind == e.Destination.Kind)
            unknown.Add($"Neither the source {e.Source.Ip} nor the destination {e.Destination.Ip} is on a NIC that this sign-in can read ({e.Source.Kind}), so the current NSG rules and routes of both are unknown.");
        else
            foreach (var endpoint in new[] { (Side: "source", P: e.Source), (Side: "destination", P: e.Destination) }.Where(p => p.P.NicId is null))
                unknown.Add($"The {endpoint.Side} {endpoint.P.Ip} is not on a NIC that this sign-in can read ({endpoint.P.Kind}), so its current NSG rules and routes are unknown.");
        if (current != "WouldBlock")
            unknown.Add($"Not evaluated: {string.Join("; ", NotEvaluatedLayers)}.");
        if (history is "Inconclusive" or "AllowObserved")
            unknown.Add("Whether every hop on the path logs to a workspace that was queried. Records can also arrive minutes late (Traffic Analytics up to an hour).");
        if (failedSources > 0)
            unknown.Add("Sources marked QueryFailed or PermissionDenied were not read in full. They are not counted as 'no records'. " + Triage.DeniedNote);
        if (e.Firewalls.Length > 0)
            unknown.Add("Whether a firewall named here is on the path between these two NICs is known only from the effective routes above. A firewall log record on its own ties the traffic to the firewall, not to a NIC.");
        if (legacyRead)
            unknown.Add("Legacy-format firewall logs (AzureDiagnostics) are parsed only for lines with an address and port on both sides. ICMP lines and DNAT lines in that format are not recognized.");
        if (e.SelectedSubscription is not null)
            unknown.Add($"Only NICs, firewalls and flow logs in subscription {e.SelectedSubscription} were used. The same addresses in other subscriptions were not looked at.");

        // Next steps are plain sentences. No command is built from the input.
        if (deadlineHit)
            next.Insert(0, Triage.RunAgain);
        // A port makes the NSG check possible only for TCP, so the hint is not given for another protocol.
        if (e.Port <= 0 && e.Protocol is null or "TCP")
            next.Add("Give the port after the destination so NSG rules can be evaluated (they are evaluated for TCP).");
        if (neitherFound)
        {
            next.Add("Check the two IP addresses. Neither is on a NIC, a firewall or a public IP address that this sign-in can read.");
            next.Add($"Check the tenant and subscription of the Azure CLI sign-in: azops searched {inScope}. The addresses may be in a tenant or subscription that this sign-in does not cover.");
            next.Add("If the addresses are on-premises or in another tenant, ask the people who run that network to check there. azops reads Azure only, and only what this sign-in can read.");
        }
        // A longer time range helps only when a log was really queried.
        if (history == "Inconclusive" && e.Window < TimeSpan.FromDays(7) && queried > 0)
            next.Add("Look further back by giving a longer time range, for example 7d.");
        foreach (var id in denies.Select(d => d.ResourceId).Where(id => id?.StartsWith('/') == true).Distinct().Take(2))
            next.Add($"Use azops check on the resource that recorded the Deny for its state and recent changes: {id}");
        if (sourceNsg.Result == "Deny" || destinationNsg.Result == "Deny")
            next.Add("Review the NSG rule named above. Changing it is outside this read-only tool.");
        if (sources.Any(s => s.Status == SourceWords.NotLogged))
            next.Add("Sources marked NotLogged do not send this traffic's records to a workspace. Turning logging on is a change that this read-only tool does not make.");

        return new("conn", incomplete ? TriageReport.Partial : TriageReport.Complete, history, answer)
        {
            Query = new ConnQuery(e.Src, e.Dst, e.Port > 0 ? e.Port.ToString(CultureInfo.InvariantCulture) : "any", windowText,
                Triage.Tw(e.From), Triage.Tw(e.To), Triage.Tw(e.AsOf), (e.Protocol is null ? "Logs are searched for any protocol." : $"Only {e.Protocol} records decide.") +
                    " NSG rules are evaluated for TCP; routes are compared for an untranslated source address."),
            Conclusion = conclusion,
            Basis = basis,
            Sources = sources,
            Unknown = unknown,
            NextSteps = next.Distinct().ToArray(),
            Details = new ConnDetails(history, current, routes, e.Source, e.Destination, observations, sourceNsg, destinationNsg,
                forwardRoute, returnRoute, NotEvaluatedLayers),
            ExitCode = incomplete ? (int)ExitCode.Failure : (int)ExitCode.Success
        };
    }

    internal const string NotRunningCode = "NicMustBeAttachedToRunningVm";

    private static bool IsNotRunning(Outcome<JsonElement[]> outcome) =>
        !outcome.Ok && outcome.Code?.StartsWith(NotRunningCode, StringComparison.OrdinalIgnoreCase) == true;

    // Azure's own error code is what is known, and only for the read that got it. Whether Resource Graph lists a VM for
    // the NIC is said next to it; that list is not the VM's power state at this moment, so no power state is claimed.
    private static Outcome<JsonElement[]> NotRunning(Outcome<JsonElement[]> outcome, ConnEndpoint endpoint, string what) => !IsNotRunning(outcome) ? outcome :
        new(SourceWords.NotApplicable, null, $"Azure gives effective {what} only for a NIC attached to a running VM, and answered {outcome.Code} to this read for NIC {Triage.Last(endpoint.NicId ?? "")}. " +
            Attached(endpoint)) { Code = outcome.Code, HttpStatus = outcome.HttpStatus };

    private static string Attached(ConnEndpoint endpoint) => endpoint.VmId is not null
        ? $"Resource Graph lists VM {Triage.Last(endpoint.VmId)} for this NIC; its power state was not read here, so a VM that is stopped or deallocated is one explanation and not a finding."
        : "Resource Graph lists no VM for this NIC; the NIC of a private endpoint is one such case.";

    // The record's own protocol and port are always stated, so a UDP Deny is never read as an answer about TCP.
    private static string Describe(Observation o, ConnEvidence e) =>
        $"{o.Layer} on {o.Resource} recorded {o.Action} {o.Count} {o.Unit} for {e.Src} -> {e.Dst}, protocol {o.Protocol ?? "not recorded"}, " +
        $"destination port {o.Port ?? "not recorded"}, " +
        (o.IntervalBounds ? $"in processing intervals between {o.FirstSeen} and {o.LastSeen} (interval bounds, not event times)" : $"most recently at {o.LastSeen}") +
        (o.Rule is null ? "" : $" (rule {o.Rule})") + ".";

    /// <summary>
    /// The protocol a log value names, from a fixed list: T and U are the Traffic Analytics codes, and a firewall
    /// log can add detail after the name ("ICMP Type=8"). Any other value names no known protocol and matches none.
    /// </summary>
    internal static string? ProtocolName(string recorded) =>
        recorded.Split(' ', 2, StringSplitOptions.TrimEntries)[0].ToUpperInvariant() switch
        {
            "T" or "TCP" => "TCP",
            "U" or "UDP" => "UDP",
            "ICMP" => "ICMP",
            _ => null
        };

    // A resource ID with its type, resource group and subscription, as the answer's second line needs them.
    private static string Named(string id) =>
        $"{Triage.Last(id)} | type {NameResolver.TypeOf(id) ?? "not known"} | {id} | resource group {id.Split('/').ElementAtOrDefault(4) ?? "not known"} | subscription {id.Split('/').ElementAtOrDefault(2) ?? "not known"}";

    private static string More(Observation[] group, string action) =>
        group.Length > 1 ? $" {group.Length - 1} more {action} row group(s) are in Basis or the full JSON output (--json)." : "";

    private static IEnumerable<Observation> Observe(LogLeg leg, Dictionary<string, object?> r, ConnEvidence e,
        HashSet<string> firewallIds, HashSet<string> nicIds)
    {
        var (layer, _) = Legs[leg.Query];
        var flows = leg.Query == "conn-nta-flows";
        var workspace = Triage.Last(leg.WorkspaceId);
        var first = T(r, "firstSeen");
        var last = T(r, "lastSeen");
        var resourceId = flows ? CapturePoint(r, e) : S(r, "ResourceId");
        var resource = resourceId.Length == 0 ? "resource not recorded" : Triage.Last(resourceId);
        var rule = string.Join(" / ", new[] { "Policy", "RuleCollectionGroup", "RuleCollection", "Rule" }.Select(k => S(r, k)).Where(v => v.Length > 0));
        var direction = S(r, "Direction") is { Length: > 0 } d ? d : "forward";
        var reason = S(r, "ActionReason");
        // A firewall row must come from a firewall found in scope. A flow row must be captured at one of the two
        // NICs, in intervals that lie inside the window.
        var recorded = S(r, flows ? "L4Protocol" : "Protocol");
        var protocol = ProtocolName(recorded) ?? recorded;
        // A flow row also needs its flow log: one that azops found (so it is in the selected subscription, when one
        // was given), by full resource ID, and whose target is this NIC, its subnet or its virtual network.
        var scope = !(flows ? nicIds : firewallIds).Contains(resourceId) ? "Unattributed"
            : flows && !FlowLogCovers(e, S(r, "FlowLogResourceId"), resourceId) ? "Unattributed"
            : flows && (IsFalse(r.GetValueOrDefault("InWindow")) || first is null || last is null || first < e.From || last > e.To) ? "CrossesWindow"
            : e.Protocol is not null && ProtocolName(recorded) != e.Protocol ? "OtherProtocol"
            : InScope;
        Observation Make(string action, long count, string unit, string? ruleText, string? detail, string? port = null) =>
            new(layer, workspace, resource, direction, action, count, unit, first is null ? "not recorded" : Triage.Tw(first.Value),
                last is null ? "not recorded" : Triage.Tw(last.Value), Empty(protocol),
                port ?? Empty(S(r, "DestinationPort")), ruleText, detail)
            { Last = last ?? default, ResourceId = Empty(resourceId), Scope = scope, IntervalBounds = flows };
        var ruleOrNull = rule.Length > 0 ? rule : null;
        var reasonText = reason.Length > 0 ? $"ActionReason {reason}" : null;
        switch (leg.Query)
        {
            case "conn-fw-network":
                yield return Make(Verdict(S(r, "Action")), L(r, "hits"), "log record(s)", ruleOrNull, reasonText);
                break;
            case "conn-fw-application":
                yield return Make("PossiblyRelated", L(r, "hits"), "log record(s)", ruleOrNull, Join($"logged action {S(r, "Action")}, FQDN {S(r, "Fqdn")}", reasonText));
                break;
            case "conn-fw-nat":
                yield return Make("Translated", L(r, "hits"), "log record(s)", ruleOrNull,
                    $"{S(r, "DestinationIp")}:{S(r, "DestinationPort")} translated to {S(r, "TranslatedIp")}:{S(r, "TranslatedPort")}");
                break;
            case "conn-fw-threat":
                var action = S(r, "Action");
                yield return Make(action.Contains("deny", StringComparison.OrdinalIgnoreCase) || action.Contains("drop", StringComparison.OrdinalIgnoreCase) ? "Deny" : "Alert",
                    L(r, "hits"), "log record(s)", null, Join($"{S(r, "Feed")} logged action {action}", Empty(S(r, "Detail").Trim())));
                break;
            case "conn-fw-legacy":
                var network = S(r, "Category").Equals("AzureFirewallNetworkRule", StringComparison.OrdinalIgnoreCase);
                yield return Make(network ? Verdict(S(r, "Action")) : "PossiblyRelated", L(r, "hits"), "log record(s)", null,
                    network ? null : $"logged action {S(r, "Action")}, destination {S(r, "Destination")}");
                break;
            default:
                var acl = Empty(string.Join(" / ", new[] { S(r, "AclGroup"), S(r, "AclRule") }.Where(v => v.Length > 0).Select(Triage.Last)));
                var flowLog = S(r, "FlowLogResourceId") is { Length: > 0 } f ? $"flow log {Triage.Last(f)}" : null;
                if (L(r, "denied") > 0)
                    yield return Make("Deny", L(r, "denied"), "flow(s)", acl, flowLog, Empty(S(r, "DestPort")));
                if (L(r, "allowed") > 0)
                    yield return Make("Allow", L(r, "allowed"), "flow(s)", acl, flowLog, Empty(S(r, "DestPort")));
                break;
        }
    }

    private static bool IsFalse(object? value) => value is false or 0L or 0 or 0d || value is string s && s.Equals("false", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The NIC a Traffic Analytics row was captured at, as a resource ID, or "" when the row does not say or says two things.
    /// The row's source and destination are first matched to the two ends that were asked about (Direction). FlowDirection
    /// then says which end captured it: Outbound (or O) is the NIC of the row's source address, Inbound (or I) the NIC of its
    /// destination address. That end's subscription and NIC columns must name the NIC azops found, or, when
    /// FlowCapturedAtResourceId is filled in, that ID must be the NIC. The other end's columns rule the row out only
    /// when they have a value that names another NIC; an empty value is not known and rules nothing out. A row without
    /// FlowDirection (the older form) is placed by FlowCapturedAtResourceId alone.
    /// </summary>
    internal static string CapturePoint(Dictionary<string, object?> r, ConnEvidence e)
    {
        var (rowSource, rowDestination) = S(r, "Direction") == "reverse" ? (e.Destination, e.Source) : (e.Source, e.Destination);
        if (Conflicts(rowSource, S(r, "SrcSubscription"), S(r, "SrcNic")) || Conflicts(rowDestination, S(r, "DestSubscription"), S(r, "DestNic")))
            return "";
        var captured = S(r, "CapturedAt");
        // The table writes Inbound and Outbound; I and O are the short forms of the flow log itself. Any other value places nothing.
        var flowDirection = S(r, "FlowDirection").Trim().ToUpperInvariant() switch { "O" or "OUTBOUND" => "O", "I" or "INBOUND" => "I", var other => other };
        if (flowDirection.Length == 0)
            return captured;
        if (flowDirection is not ("O" or "I"))
            return "";
        var (end, subscription, nic) = flowDirection == "O" ? (rowSource, S(r, "SrcSubscription"), S(r, "SrcNic")) : (rowDestination, S(r, "DestSubscription"), S(r, "DestNic"));
        if (end.NicId is null)
            return "";
        if (captured.Length > 0)
            return captured.Equals(end.NicId, StringComparison.OrdinalIgnoreCase) ? end.NicId : "";
        return NicKey(end.NicId) is { } found && TriageArgs.IsGuid(subscription) && NicColumn(nic) is { } named &&
            (subscription.ToLowerInvariant(), named.Group, named.Name) == found ? end.NicId : "";
    }

    // A NIC of a VM: subscription, resource group and name, in lower case. Any other shape is not compared.
    private static (string Subscription, string Group, string Name)? NicKey(string? nicId)
    {
        var p = (nicId ?? "").ToLowerInvariant().Split('/');
        return p.Length == 9 && p[0].Length == 0 && p[1] == "subscriptions" && p[3] == "resourcegroups" && p[5] == "providers" &&
            p[6] == "microsoft.network" && p[7] == "networkinterfaces" && p.Skip(1).All(x => x.Trim().Length > 0) && TriageArgs.IsGuid(p[2]) ? (p[2], p[4], p[8]) : null;
    }

    // The SrcNic or DestNic column: "resource group/NIC name".
    private static (string Group, string Name)? NicColumn(string value)
    {
        var p = value.Trim().ToLowerInvariant().Split('/');
        return p.Length == 2 && p.All(x => x.Length > 0) ? (p[0], p[1]) : null;
    }

    // True only when a column has a value that names another NIC than the one azops found for this end.
    private static bool Conflicts(ConnEndpoint end, string subscription, string nic) =>
        NicKey(end.NicId) is { } found &&
        (subscription.Trim().Length > 0 && !subscription.Trim().Equals(found.Subscription, StringComparison.OrdinalIgnoreCase) ||
         NicColumn(nic) is { } named && named != (found.Group, found.Name));

    // The virtual network of a subnet ID, or null when the ID is not a subnet's.
    private static string? InVnet(string? subnetId) =>
        subnetId is not null && Cli.IsResourceId(VnetOf(subnetId) ?? "", "Microsoft.Network", "virtualNetworks") && VnetOf(subnetId) != subnetId ? VnetOf(subnetId) : null;

    internal static string? VnetOf(string? subnetId) =>
        subnetId?.IndexOf("/subnets/", StringComparison.OrdinalIgnoreCase) is { } at and >= 0 ? subnetId[..at] : subnetId;

    /// <summary>
    /// A flow log ID as subscription, resource group, network watcher and name, in lower case. It reads the full resource
    /// ID and the short forms Traffic Analytics writes: subscription/group/watcher/name, and group/watcher/name, which
    /// has no subscription. Every part must be there: an ID with an empty part is not read.
    /// </summary>
    internal static (string? Subscription, string Group, string Watcher, string Name)? FlowLogKey(string id)
    {
        var p = id.Trim().ToLowerInvariant().Split('/');
        // A full ID starts with "/", so its first part is empty and it has nothing in front of "subscriptions".
        var full = p.Length == 11 && p[0].Length == 0;
        if (p.Skip(full ? 1 : 0).Any(x => x.Trim().Length == 0))
            return null;
        if (full)
            return p[1] == "subscriptions" && TriageArgs.IsGuid(p[2]) && p[3] == "resourcegroups" && p[5] == "providers" && p[6] == "microsoft.network" &&
                p[7] == "networkwatchers" && p[9] == "flowlogs" ? (p[2], p[4], p[8], p[10]) : null;
        return p.Length == 4 && TriageArgs.IsGuid(p[0]) ? (p[0], p[1], p[2], p[3]) : p.Length == 3 ? (null, p[0], p[1], p[2]) : null;
    }

    private static bool FlowLogCovers(ConnEvidence e, string flowLogId, string nicId)
    {
        var endpoint = new[] { e.Source, e.Destination }.FirstOrDefault(p => string.Equals(p.NicId, nicId, StringComparison.OrdinalIgnoreCase));
        var targets = new[] { endpoint?.NicId, endpoint?.SubnetId, VnetOf(endpoint?.SubnetId) }.OfType<string>().ToArray();
        if (FlowLogKey(flowLogId) is not { } row)
            return false;
        // The row's ID must name one flow log among all that the sign-in can see, not only those --sub left: a short ID
        // has no subscription, and --sub does not say which subscription the row is from.
        var named = (e.VisibleFlowLogIds ?? e.FlowLogs.Select(f => f.Id)).Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(id => FlowLogKey(id) is { } found && (found.Group, found.Watcher, found.Name) == (row.Group, row.Watcher, row.Name) &&
                (row.Subscription is null || row.Subscription == found.Subscription)).ToArray();
        // Then it must be one that is used (in the selected subscription, when one was given) and that targets this NIC.
        return named.Length == 1 && e.FlowLogs.Any(f => f.Id.Equals(named[0], StringComparison.OrdinalIgnoreCase) &&
            (e.SelectedSubscription is null || f.Id.Split('/').ElementAtOrDefault(2)?.Equals(e.SelectedSubscription, StringComparison.OrdinalIgnoreCase) == true) &&
            targets.Contains(f.Target, StringComparer.OrdinalIgnoreCase));
    }

    // Only the two words that decide the answer are normalized; anything else is shown as logged.
    private static string Verdict(string action) => action.Equals("Deny", StringComparison.OrdinalIgnoreCase) ? "Deny" :
        action.Equals("Allow", StringComparison.OrdinalIgnoreCase) ? "Allow" : action.Length == 0 ? "ActionNotRecorded" : action;

    // A hop is named only when it can be tied to one device. Several next hop addresses, or an address that
    // more than one readable firewall uses, give "ambiguous".
    private static RouteView Route(Outcome<JsonElement[]> routes, IPAddress target, ILookup<string, string> firewallsByIp)
    {
        if (!routes.Ok)
            return new("Unknown", null, null, null, null, "unknown", routes.Error ?? "Effective routes were not read.");
        var tied = NetworkRules.Routes(routes.Value!, target);
        if (tied.Length == 0)
            return new("Unknown", null, null, null, null, "unknown", "No active effective route covers the address.");
        var match = tied[0];
        // Routes with the same prefix and the same source rank but different next hops: which one is used is not known here.
        if (tied.Select(t => t.NextHop.ToUpperInvariant() + "|" + string.Join(",", t.NextHopIps.Order())).Distinct().Count() > 1)
            return new("Read", match.Prefix, string.Join(" or ", tied.Select(t => t.NextHop).Distinct()),
                string.Join(", ", tied.SelectMany(t => t.NextHopIps).Distinct()) is { Length: > 0 } all ? all : null, match.Source, "ambiguous",
                $"{tied.Length} active routes for {match.Prefix} have the same rank and different next hops.");
        var ips = match.NextHopIps;
        var ip = ips.Length == 1 ? ips[0] : null;
        string? reason = null;
        string hop;
        switch (match.NextHop.ToUpperInvariant())
        {
            case "VIRTUALAPPLIANCE" when ips.Length > 1:
                (hop, reason) = ("ambiguous", $"The route {match.Prefix} lists {ips.Length} next hop addresses.");
                break;
            case "VIRTUALAPPLIANCE" when ip is null:
                (hop, reason) = ("ambiguous", $"The route {match.Prefix} reports no next hop address.");
                break;
            case "VIRTUALAPPLIANCE":
                var owners = firewallsByIp[ip!].ToArray();
                (hop, reason) = owners.Length switch
                {
                    0 => ($"nva:{ip}", null),
                    1 => ($"firewall:{owners[0]}", null),
                    _ => ("ambiguous", (string?)$"{owners.Length} readable firewalls use the address {ip}.")
                };
                break;
            case "VIRTUALNETWORKGATEWAY": hop = "gateway"; break;
            case "VNETLOCAL" or "VNETPEERING" or "VNETGLOBALPEERING": hop = "direct"; break;
            case "NONE": hop = "dropped"; break;
            case "INTERNET": hop = "internet"; break;
            default: hop = "other"; break;
        }
        return new("Read", match.Prefix, match.NextHop, ips.Length == 0 ? null : string.Join(", ", ips), match.Source, hop, reason);
    }

    private static string RouteText(RouteView r) => $"{r.Prefix} via {r.NextHopType}" + (r.NextHopIp is null ? "" : $" {r.NextHopIp}") +
        (r.Hop.StartsWith("firewall:", StringComparison.Ordinal) ? $" (Azure Firewall {Triage.Last(r.Hop)})" : "") + $", route source {r.Source ?? "not reported"}";

    private static NsgView Nsg(Outcome<JsonElement[]> groups, IPAddress source, IPAddress destination, int port, string direction, IPAddress[]? inVirtualNetwork)
    {
        if (!groups.Ok)
            return new("Unknown", [], groups.Error ?? "Effective NSG rules were not read.");
        var (access, rules) = NetworkRules.Nsg(groups.Value, source, destination, port, direction, inVirtualNetwork);
        return access switch
        {
            "NoNsg" => new("Allow", [], "No NSG is associated with the NIC or its subnet."),
            "Unknown" => new("Unknown", rules, "A matching rule uses a service tag or a source port range that could not be evaluated, or no rule matched."),
            _ => new(access, rules, null)
        };
    }

    private static string RuleText(NsgView view) => view.Rules.Length == 0 ? view.Reason ?? "" :
        string.Join("; ", view.Rules.Select(r => $"NSG {r.Group}: {r.Access}" + (r.Rule is null ? " (no rule matched)" : $" by rule {r.Rule} (priority {r.Priority})")));

    internal static string S(Dictionary<string, object?> row, string key) => row.GetValueOrDefault(key) switch
    {
        null => "",
        string s => s,
        IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
        var v => v.ToString() ?? ""
    };
    internal static long L(Dictionary<string, object?> row, string key) => row.GetValueOrDefault(key) switch
    {
        long l => l, int i => i, double d => (long)d, _ => 0
    };
    private static DateTimeOffset? T(Dictionary<string, object?> row, string key) => row.GetValueOrDefault(key) as DateTimeOffset?;
    private static string? Empty(string value) => value.Length == 0 ? null : value;
    private static string? Join(params string?[] parts) => Empty(string.Join(", ", parts.Where(p => !string.IsNullOrEmpty(p))));
}
