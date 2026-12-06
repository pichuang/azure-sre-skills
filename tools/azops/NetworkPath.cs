using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Text.Json;
using Azure.Core;
using Azure.ResourceManager.Compute;

namespace AzOps;

internal sealed record ProbeDns(string[] Ips, string? Error);
internal sealed record ProbeWinHttp(int? Exit, string? Text, string? Error);
internal sealed record ProbeRegistry(string State, string? Enabled, string? Server, string? Pac,
    string? Bypass, string? PerUser, string? Error, string? PolicyError);
internal sealed record ProbeTcp(bool? Ok, string? Error);
internal sealed record ProbeCurl(int? Exit, string? Http, string? Connect, string? Verify, string? Remote,
    string? Local, string? TlsTime, string? ConnectTime, string? Trace, string? Error)
{
    public int HttpStatus => Status(Http);
    public int ConnectStatus => Status(Connect);
    public bool TlsEstablished => PositiveTime(TlsTime);
    public bool TcpConnected => HttpStatus > 0 || ConnectStatus > 0 || PositiveTime(ConnectTime);
    private static bool PositiveTime(string? value) => double.TryParse(value, NumberStyles.AllowDecimalPoint,
        CultureInfo.InvariantCulture, out var seconds) && seconds > 0;
    private static int Status(string? value) => int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : 0;
}
internal sealed record GuestProbe(DateTimeOffset Started, DateTimeOffset Ended, string Identity, ProbeDns Dns,
    ProbeWinHttp WinHttp, ProbeWinHttp WinHttp32, ProbeRegistry Machine, ProbeRegistry DefaultUser, ProbeTcp ProxyTcp,
    ProbeCurl Direct, ProbeCurl Proxy);
internal sealed record HealthStatus(string State, string? Summary, DateTimeOffset? OccurredAt);
internal sealed record PathLayer(string Path, string Layer, string Status, string Detail);
internal sealed record NetPathResult(string VmId, string Fqdn, int Port, string Scheme, string ViaProxy, string? Power,
    HealthStatus? Health, string Proxy, string? FirewallDnsProxy, NicPath[] Paths, GuestProbe? Probe, string? ProbeOutputState,
    DateTimeOffset FirewallFrom, DateTimeOffset FirewallTo, FirewallHit[]? FirewallHits,
    PathLayer[] Layers, PathLayer? FirstFailure, PathLayer[] FirstFailures);

internal static class NetworkPath
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);

    public static string Scheme(int port) => port == 80 ? "http" : "https";

    internal static string ProbeScript(string hostname, int port, ProfileProxy proxy)
    {
        using var stream = typeof(NetworkPath).Assembly.GetManifestResourceStream("AzOps.NetPathProbe.ps1")
            ?? throw new InvalidOperationException("Missing embedded net-path probe.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().Replace("__TARGET__", hostname, StringComparison.Ordinal)
            .Replace("__PORT__", port.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal)
            .Replace("__PROXY_IP__", proxy.Ip, StringComparison.Ordinal)
            .Replace("__PROXY_PORT__", proxy.Port.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal)
            .Replace("__SCHEME__", Scheme(port), StringComparison.Ordinal);
    }

    internal static GuestProbe ParseProbe(ActionOutput output)
    {
        if (output.State != "complete" || output.ExitCode != 0)
        {
            var detail = output.Stderr.Trim();
            throw new OperationException($"Run Command output state: {output.State}. Script exit code: {output.ExitCode?.ToString() ?? "Unknown"}." +
                (detail.Length > 0 ? $" stderr: {detail[..Math.Min(detail.Length, 400)]}" : ""));
        }
        if (output.Stdout.Trim().Split(' ') is not ["NETPATH1", var encoded] || encoded.Length > 3500)
            throw new OperationException("Run Command didn't return a complete NETPATH1 record.");
        try
        {
            using var stream = new MemoryStream(Convert.FromBase64String(encoded));
            using var gzip = new GZipStream(stream, CompressionMode.Decompress);
            // The guest emits a bounded packet; reject oversized or incomplete records.
            using var buffer = new MemoryStream();
            var bytes = new byte[4096];
            int read;
            while ((read = gzip.Read(bytes)) > 0)
            {
                if (buffer.Length + read > 32768)
                    throw new OperationException("The Run Command NETPATH1 record exceeded the size limit.");
                buffer.Write(bytes, 0, read);
            }
            var probe = JsonSerializer.Deserialize<GuestProbe>(buffer.ToArray(), Options);
            if (probe is null || probe.Started == default || probe.Ended < probe.Started ||
                string.IsNullOrWhiteSpace(probe.Identity) || probe.Dns?.Ips is null || probe.Direct is null ||
                probe.Proxy is null || probe.ProxyTcp is null || probe.WinHttp is null || probe.WinHttp32 is null ||
                probe.Machine is null || probe.DefaultUser is null)
                throw new OperationException("The Run Command NETPATH1 record is missing required fields.");
            return probe with { Started = Scenario.Local(probe.Started), Ended = Scenario.Local(probe.Ended) };
        }
        catch (Exception ex) when (ex is FormatException or InvalidDataException or JsonException)
        { throw new OperationException("The Run Command NETPATH1 payload has an invalid format."); }
    }

    internal static PathLayer[] Layers(GuestProbe? probe, NicPath[] paths, FirewallHit[]? hits, bool tls, ProfileProxy proxy)
    {
        var layers = new List<PathLayer>();
        foreach (var mode in new[] { "direct", "proxy" })
        {
            var viaProxy = mode == "proxy";
            void Add(string layer, string state, string detail) => layers.Add(new(mode, layer, state, detail));
            var curl = viaProxy ? probe?.Proxy : probe?.Direct;
            var connected = curl?.TcpConnected == true;
            var candidates = paths.Where(p => p.Path == mode).ToArray();
            if (curl?.Local is { Length: > 0 } local)
                candidates = candidates.Where(p => p.SourceIp == local).ToArray();
            if (!viaProxy && curl?.Remote is { Length: > 0 } remote)
                candidates = candidates.Where(p => p.DestinationIp == remote).ToArray();
            var ips = probe?.Dns.Ips ?? [];
            if (viaProxy)
                Add("DNS", "Not applicable", "The explicit proxy uses an IP address and resolves the destination name.");
            else
                Add("DNS", ips.Length > 0 ? "Passed" : curl?.Exit == 6 ? "Failed" : "Unknown",
                    ips.Length > 0 ? string.Join(", ", ips) : probe?.Dns.Error ?? "No destination IP address was resolved.");
            var noRoute = candidates.Length > 0 && candidates.All(p => p.Route?.NextHop.Equals("None", StringComparison.OrdinalIgnoreCase) == true);
            var routesKnown = candidates.Length > 0 && candidates.All(p => p.Route is not null &&
                !p.Route.NextHop.Equals("None", StringComparison.OrdinalIgnoreCase) && p.Route.NextHop != "Unknown");
            Add("Route", routesKnown ? "Route found" : noRoute && !connected ? "Failed" : "Unknown",
                candidates.Length == 0 ? "No source and destination IP addresses to compare." : string.Join("; ", candidates.Select(p =>
                    $"{p.SourceIp} -> {p.DestinationIp} {p.Route?.Prefix ?? "No prefix available"} {p.Route?.NextHop ?? "Unknown"} " +
                    $"{string.Join(", ", p.Route?.NextHopIps ?? [])}".TrimEnd())));
            var denied = candidates.Length > 0 && candidates.All(p => p.NsgDecision == "Deny");
            Add("NSG", denied && !connected ? "Failed" : candidates.Length > 0 &&
                candidates.All(p => p.NsgDecision is "Allow" or "NoNsg") ? "Passed" : "Unknown",
                candidates.Length == 0 ? "No effective outbound rules to compare." : string.Join("; ", candidates.Select(p =>
                    $"{p.DestinationIp}:{p.Port} {p.NsgDecision} " +
                    $"{string.Join(", ", p.NsgRules.Select(r => $"{r.Group}/{r.Priority}/{r.Rule} ({r.Access})"))}".TrimEnd())));
            var refused = curl is { ConnectStatus: >= 300 } && curl.ConnectStatus != 470;
            if (viaProxy)
                Add("proxy", refused || probe?.ProxyTcp.Ok == false && !connected ? "Failed" :
                    probe?.ProxyTcp.Ok == true || connected ? "Passed" : "Unknown",
                    $"TCP {proxy.Ip}:{proxy.Port} {probe?.ProxyTcp.Ok?.ToString() ?? "Unknown"}, CONNECT {curl?.ConnectStatus ?? 0}" +
                    (probe?.ProxyTcp.Error is { } error ? $" ({error})" : ""));
            else
                Add("proxy", "Not applicable", "curl --noproxy \"*\"");
            var pathHits = hits?.Where(h => viaProxy ? h.SourceIp == proxy.Ip :
                paths.Any(p => p.Path == "direct" && p.SourceIp == h.SourceIp) || curl?.Local == h.SourceIp).ToArray();
            var firewall470 = curl is { HttpStatus: 470 } or { ConnectStatus: 470 };
            Add("Firewall", firewall470 ? "Failed" : pathHits is { Length: > 0 } ? "Records found" : "Unknown",
                firewall470 ? "The probe received HTTP 470." : pathHits switch
                {
                    null => "Firewall logs were unavailable.",
                    { Length: 0 } => "No matching logs in this window. Ingestion might still be pending.",
                    _ => $"Records in the same window: Allow {pathHits.Where(h => h.Action.Equals("Allow", StringComparison.OrdinalIgnoreCase)).Sum(h => h.Count)}, " +
                         $"Deny {pathHits.Where(h => h.Action.Equals("Deny", StringComparison.OrdinalIgnoreCase)).Sum(h => h.Count)}. These records might describe other requests."
                });
            var tlsFailed = curl?.Exit is 35 or 51 or 58 or 59 or 60 or 64 or 66 or 77 or 80 or 82 or 83 or 90 or 91 or 98;
            Add("TLS", !tls ? "Not applicable" : curl?.TlsEstablished == true ? "Passed" : tlsFailed ? "Failed" : "Unknown",
                !tls ? "The HTTP HEAD request didn't use TLS." : $"curl exit {curl?.Exit?.ToString() ?? "Unknown"}, verify {curl?.Verify ?? "Unknown"}; {curl?.Trace ?? curl?.Error ?? "No TLS details."}");
            Add("HTTP", curl is { HttpStatus: >= 400 } ? "Failed" : curl is { HttpStatus: > 0 } ? "Response received" : "Unknown",
                curl is { HttpStatus: > 0 } ? $"HEAD HTTP {curl.HttpStatus}" :
                    $"{curl?.Error ?? curl?.Trace ?? "No HTTP response."} (curl exit {curl?.Exit?.ToString() ?? "Unknown"})");
            if (!layers.Any(row => row.Path == mode && row.Status == "Failed") && curl is { Exit: 7 or 28 or 52 or 55 or 56 })
                Add("Transport", "Failed", $"curl exit {curl.Exit}. The evidence doesn't identify a specific network layer.");
        }
        return layers.ToArray();
    }

    internal static void Write(TextWriter writer, NetPathResult result)
    {
        writer.WriteLine($"{Output.SafeText(result.VmId)} -> {result.Scheme}://{result.Fqdn}:{result.Port} ({result.ViaProxy})");
        writer.WriteLine($"PowerState: {Output.SafeText(result.Power ?? "Unknown")}; Resource Health: {Output.SafeText(result.Health?.State ?? "Unknown")}" +
            (result.Health?.Summary is { } health ? $" ({Output.SafeText(health)})" : ""));
        if (result.Probe is { } guest)
        {
            writer.WriteLine($"Run Command: {Output.SafeText(guest.Identity)} (S-1-5-18 is SYSTEM), {result.ProbeOutputState}, {guest.Started:O} to {guest.Ended:O}");
            Output.Table(writer, ["Proxy settings", "Result"], [
                ["WinHTTP", guest.WinHttp.Error ?? guest.WinHttp.Text],
                ["WinHTTP (32-bit)", guest.WinHttp32.Error ?? guest.WinHttp32.Text],
                ["HKLM", ProxySettings(guest.Machine)],
                ["HKU\\.DEFAULT", ProxySettings(guest.DefaultUser)]
            ], width: 300);
        }
        Output.Table(writer, ["Path", "Layer", "Status", "Evidence"],
            result.Layers.Select(l => new object?[] { l.Path, l.Layer, l.Status, l.Detail }), width: 180);
        writer.WriteLine($"Firewall time window: {result.FirewallFrom:O} to {result.FirewallTo:O}");
        if (result.FirewallHits is { Length: > 0 } hits)
            Output.Table(writer, ["Table", "Source IP", "Destination", "Action", "Count", "TLS inspection", "Rule"],
                hits.Select(h => new object?[] { h.Table, h.SourceIp, h.Destination, h.Action, h.Count,
                    h.IsTlsInspected, FirewallDiagnostics.RulePath(h) }), width: 240);
        if (result.FirstFailure is { } first)
            writer.WriteLine($"First failure supported by evidence: {Output.SafeText($"{first.Path}/{first.Layer}: {first.Detail}")}");
        else if (result.FirstFailures.Length > 0)
            writer.WriteLine("First failure supported by evidence (by path): " + string.Join("; ", result.FirstFailures.Select(f =>
                Output.SafeText($"{f.Path}/{f.Layer}: {f.Detail}"))));
        else
            writer.WriteLine("No failure was observed, or the evidence is insufficient to locate one.");
    }

    private static string ProxySettings(ProbeRegistry r) => r.Error ?? (r.State != "read" ? r.State :
        $"enabled={r.Enabled}; server={r.Server}; PAC={r.Pac}; bypass={r.Bypass}; perUser={r.PerUser ?? r.PolicyError}");
}

internal sealed partial class AzureOperations
{
    private const string NetworkApiVersion = "2024-05-01";
    private sealed record NicInventory(string Id, string[] Ips, JsonElement[]? Routes, JsonElement[]? Nsgs);
    private sealed record ProbeResult(GuestProbe? Guest, string? OutputState);

    private async Task<NetPathResult> NetPathAsync(Scenario context)
    {
        var cli = context.Cli;
        var target = cli.Targets[0];
        var host = cli.Fqdn!;
        var profile = context.Profile;
        var proxy = profile.Proxy;
        var fullId = target.StartsWith('/');
        var search = $"Resources | where type =~ 'microsoft.compute/virtualmachines' | where {(fullId ? "id" : "name")} =~ {Kusto(target)} " +
            "| project id, os=tostring(properties.storageProfile.osDisk.osType) | order by id asc";
        var inventory = await ScenarioGraphAsync(context, "VM resource", search, fullId ? [target.Split('/')[2]] : profile.SubscriptionIds);
        if (inventory.Rows.Count != 1)
            throw new UsageException("Resource Graph didn't find exactly one VM. Check the name or provide the ARM resource ID.");
        var vm = inventory.Rows[0];
        var id = Text(vm, "id");
        if (!Cli.IsResourceId(id, "Microsoft.Compute", "virtualMachines"))
            throw new OperationException("Resource Graph didn't return a valid ARM resource ID for the VM.");
        if (!Text(vm, "os").Equals("Windows", StringComparison.OrdinalIgnoreCase))
            throw new UsageException("The net-path probe uses Action Run Command and supports only Windows VMs.");

        var start = DateTimeOffset.UtcNow;
        var powerUri = ApiUri(id + "/instanceView?api-version=2024-11-01");
        var powerTask = context.CaptureAsync("PowerState", async () =>
        {
            var view = await ReadObjectAsync(context, "PowerState", powerUri);
            return view.Field("statuses").Items().Select(s => s.String("code"))
                .FirstOrDefault(s => s?.StartsWith("PowerState/", StringComparison.OrdinalIgnoreCase) == true)
                ?? throw new OperationException("The VM instance view didn't report a power state.");
        });
        var healthUri = ApiUri(id + "/providers/Microsoft.ResourceHealth/availabilityStatuses/current?api-version=2024-02-01");
        var healthTask = context.CaptureAsync("Resource Health", async () =>
        {
            var response = await ReadObjectAsync(context, "Resource Health", healthUri);
            var props = response.Field("properties");
            var state = props.String("availabilityState") ?? throw new OperationException("Resource Health didn't return availabilityState.");
            return new HealthStatus(state, props.String("summary"),
                DateTimeOffset.TryParse(props.String("occurredTime"), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var occurred)
                    ? Scenario.Local(occurred) : null);
        });
        var nicsTask = context.CaptureAsync("NIC", () => ReadNicsAsync(context, id));
        var probeTask = ProbeAsync();
        var firewallTask = ReadFirewallAsync();

        async Task<ProbeResult> ProbeAsync()
        {
            var power = await powerTask;
            if (power is null || !Running(power))
            {
                context.Issue("Run Command", $"Skipped the probe. Power state: {power ?? "Unknown"}.");
                return new(null, null);
            }
            string? outputState = null;
            var guest = await context.CaptureAsync("Run Command", async () =>
            {
                var script = NetworkPath.ProbeScript(host, cli.Port, proxy);
                ActionRunCommand.ValidatePowerShellLength(script);
                var marker = "AZOPS_" + Guid.NewGuid().ToString("N");
                context.Add("Run Command", $"POST {ManagementEndpoint}{id}/runCommand?api-version=2024-11-01",
                    new { commandId = "RunPowerShellScript", scriptTemplate = "NetPathProbe.ps1",
                        target = host, port = cli.Port, proxy.Ip, proxyPort = proxy.Port });
                var resource = arm.GetVirtualMachineResource(new ResourceIdentifier(id));
                var raw = await InvokeActionAsync(resource, ScriptKind.PowerShell, ActionRunCommand.Wrap(script, ScriptKind.PowerShell, marker), context.Token);
                var output = ActionRunCommand.Parse(raw, marker);
                outputState = output.State;
                return NetworkPath.ParseProbe(output);
            });
            if (guest is not null)
            {
                foreach (var (item, error) in new[] { ("WinHTTP", guest.WinHttp.Error), ("WinHTTP 32", guest.WinHttp32.Error),
                    ("HKLM", guest.Machine.Error), ("HKLM proxy policy", guest.Machine.PolicyError),
                    ("HKU\\.DEFAULT", guest.DefaultUser.Error), ("proxy TCP", guest.ProxyTcp.Error),
                    ("direct curl", guest.Direct.Error), ("proxy curl", guest.Proxy.Error) })
                    if (error is not null)
                        context.Issue(item, error);
                if (guest.WinHttp.Exit is not 0 || guest.WinHttp32.Exit is not 0)
                    context.Issue("WinHTTP", $"netsh exit codes: native {guest.WinHttp.Exit?.ToString() ?? "Unknown"}, 32-bit {guest.WinHttp32.Exit?.ToString() ?? "Unknown"}.");
            }
            return new(guest, outputState);
        }

        async Task<(DateTimeOffset From, DateTimeOffset To, FirewallHit[]? Hits)> ReadFirewallAsync()
        {
            var probe = (await probeTask).Guest;
            var finished = DateTimeOffset.UtcNow;
            var nics = await nicsTask;
            var from = (probe?.Started ?? start).AddMinutes(-2);
            var to = (probe?.Ended ?? finished).AddMinutes(2);
            var sources = (nics?.SelectMany(n => n.Ips) ?? []).Append(probe?.Direct.Local).Append(probe?.Proxy.Local)
                .Append(proxy.Ip).Where(s => IPAddress.TryParse(s, out _)).Distinct(StringComparer.Ordinal).Select(s => Kusto(s!));
            var destinations = (probe?.Dns.Ips ?? []).Append(probe?.Direct.Remote)
                .Where(s => IPAddress.TryParse(s, out _)).Distinct(StringComparer.Ordinal).Select(s => Kusto(s!)).ToArray();
            var port = cli.Port.ToString(CultureInfo.InvariantCulture);
            var query = FirewallQuery(profile, from, to, "", $"| where SourceIp in ({string.Join(", ", sources)})",
                $"| where trim_end(@'\\.', Fqdn) =~ {Kusto(host)} and DestinationPort == {port}",
                destinations.Length == 0 ? "| where false" :
                $"| where DestinationIp in ({string.Join(", ", destinations)}) and DestinationPort == {port}") + "\n" + FirewallAggregate;
            var hits = await context.CaptureAsync("Firewall log correlation", async () => ReadFirewallHits(await ScenarioLogsAsync(
                context, CreateLogsClient(), "Firewall log correlation", query, from, to)));
            context.Issue("Firewall log correlation", "Log ingestion can lag. Zero matches don't rule out firewall traversal. The query matches network rules by the probe's destination IP address and port.",
                incomplete: false);
            return (Scenario.Local(from), Scenario.Local(to), hits);
        }

        await Task.WhenAll(powerTask, healthTask, nicsTask, probeTask, firewallTask);
        var observation = await probeTask;
        var guest = observation.Guest;
        var (from, to, hits) = await firewallTask;
        var paths = new List<NicPath>();
        foreach (var nic in await nicsTask ?? [])
        foreach (var source in nic.Ips.Select(IPAddress.Parse))
        {
            AddPath("proxy", IPAddress.Parse(proxy.Ip), proxy.Port);
            foreach (var ip in (guest?.Dns.Ips ?? []).Append(guest?.Direct.Remote)
                .Select(s => IPAddress.TryParse(s, out var address) ? address : null).OfType<IPAddress>().Distinct())
                AddPath("direct", ip, cli.Port);
            void AddPath(string mode, IPAddress destination, int port)
            {
                if (source.AddressFamily != destination.AddressFamily)
                    return;
                var (decision, rules) = NetworkRules.Nsg(nic.Nsgs, source, destination, port);
                paths.Add(new(nic.Id, source.ToString(), mode, destination.ToString(), port,
                    nic.Routes is null ? null : NetworkRules.Route(nic.Routes, destination), decision, rules));
            }
        }
        var scheme = NetworkPath.Scheme(cli.Port);
        var layers = NetworkPath.Layers(guest, paths.ToArray(), hits, scheme == "https", proxy);
        var currentPower = await powerTask;
        var failures = currentPower is not null && !Running(currentPower) ?
            [new PathLayer("VM", "PowerState", "Failed", currentPower)] :
            layers.Where(l => l.Status == "Failed" && (cli.ViaProxy == ProxyMode.Auto ||
                l.Path == (cli.ViaProxy == ProxyMode.Yes ? "proxy" : "direct"))).DistinctBy(l => l.Path).ToArray();
        return new(id, host, cli.Port, scheme, cli.ViaProxy.ToString().ToLowerInvariant(), currentPower, await healthTask,
            new IPEndPoint(IPAddress.Parse(proxy.Ip), proxy.Port).ToString(), profile.FirewallDnsProxy, paths.ToArray(), guest,
            observation.OutputState, from, to, hits, layers, failures.Length == 1 ? failures[0] : null, failures);
    }

    private async Task<JsonElement> ReadObjectAsync(Scenario context, string item, Uri uri)
    {
        context.Add(item, $"GET {uri}");
        var result = await SendApiAsync(management, RequestMethod.Get, uri, context.Token);
        if (result.Pending || result.Body.ValueKind != JsonValueKind.Object)
            throw new OperationException("Azure didn't return the expected JSON object.");
        return result.Body;
    }

    private async Task<NicInventory[]> ReadNicsAsync(Scenario context, string vm)
    {
        var body = await ReadObjectAsync(context, "VM network settings", ApiUri(vm + "?api-version=2024-11-01"));
        var ids = body.Field("properties").Field("networkProfile").Field("networkInterfaces").Items()
            .Select(r => r.String("id")).OfType<string>()
            .Where(id => Cli.IsResourceId(id, "Microsoft.Network", "networkInterfaces")).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (ids.Length == 0)
            throw new OperationException("The VM response didn't contain a valid NIC resource ID.");
        return await Task.WhenAll(ids.Select(async id =>
        {
            var cfg = context.CaptureAsync("NIC IP", async () =>
            {
                var nic = await ReadObjectAsync(context, "NIC IP", ApiUri($"{id}?api-version={NetworkApiVersion}"));
                var ips = nic.Field("properties").Field("ipConfigurations").Items()
                    .Select(c => c.Field("properties").String("privateIPAddress"))
                    .Where(s => IPAddress.TryParse(s, out _)).Select(s => IPAddress.Parse(s!).ToString()).Distinct().ToArray();
                return ips.Length > 0 ? ips : throw new OperationException("The NIC response didn't contain a private IP address.");
            });
            var route = Effective("Effective routes", "effectiveRouteTable");
            var nsg = Effective("Effective NSGs", "effectiveNetworkSecurityGroups");
            await Task.WhenAll(cfg, route, nsg);
            return new NicInventory(id, await cfg ?? [], await route, await nsg);

            Task<JsonElement[]?> Effective(string item, string action)
            {
                var uri = ApiUri($"{id}/{action}?api-version={NetworkApiVersion}");
                context.Add(item, $"POST {uri}");
                return context.CaptureAsync(item, () => ReadArmListAsync(RequestMethod.Post, uri, context.Token));
            }
        }));
    }
}
