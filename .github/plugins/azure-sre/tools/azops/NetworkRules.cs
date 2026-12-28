using System.Globalization;
using System.Net;
using System.Text.Json;

namespace AzOps;

internal sealed record RouteMatch(string Prefix, string NextHop, string[] NextHopIps, string? Source);
internal sealed record NsgMatch(string Group, string Access, int? Priority, string? Rule);
internal sealed record NicPath(string NicId, string SourceIp, string Path, string DestinationIp, int Port,
    RouteMatch? Route, string NsgDecision, NsgMatch[] NsgRules);

internal static class NetworkRules
{
    internal static RouteMatch? Route(IEnumerable<JsonElement> routes, IPAddress ip) => Routes(routes, ip).FirstOrDefault();

    /// <summary>
    /// Every active route that ties for the best match: same prefix length and same source rank.
    /// More than one entry with different next hops means the next hop is not determined here.
    /// </summary>
    internal static RouteMatch[] Routes(IEnumerable<JsonElement> routes, IPAddress ip)
    {
        int Length(RouteMatch r) => r.Prefix.Contains('/') ? int.Parse(r.Prefix.Split('/')[1], CultureInfo.InvariantCulture) : ip.GetAddressBytes().Length * 8;
        static int Rank(RouteMatch r) => r.Source?.ToUpperInvariant() switch { "USER" => 0, "VIRTUALNETWORKGATEWAY" => 1, _ => 2 };
        var ordered = routes
            .Where(r => r.String("state")?.Equals("Active", StringComparison.OrdinalIgnoreCase) == true)
            .SelectMany(r => Values(r, "addressPrefix", "addressPrefixes")
                .Where(prefix => PrefixMatches(prefix, ip) == true)
                .Select(prefix => new RouteMatch(prefix, r.String("nextHopType") ?? "Unknown",
                    Values(r, "nextHopIpAddress", "nextHopIpAddresses"), r.String("source"))))
            .OrderByDescending(Length).ThenBy(Rank).ToArray();
        return ordered.TakeWhile(r => Length(r) == Length(ordered[0]) && Rank(r) == Rank(ordered[0])).ToArray();
    }

    /// <param name="inVirtualNetwork">
    /// Addresses known to be in the address space of the NIC's own virtual network. A rule that names the
    /// VirtualNetwork service tag matches them. For any other address the tag stays unknown unless Azure expanded it.
    /// </param>
    internal static (string Access, NsgMatch[] Rules) Nsg(JsonElement[]? groups, IPAddress source, IPAddress destination, int port,
        string direction = "Outbound", IPAddress[]? inVirtualNetwork = null)
    {
        if (groups is null)
            return ("Unknown", []);
        var results = groups.Select(group =>
        {
            var id = group.Field("networkSecurityGroup").String("id")?.Split('/')[^1] ?? "Unknown";
            foreach (var rule in group.Field("effectiveSecurityRules").Items()
                .Where(r => r.String("direction")?.Equals(direction, StringComparison.OrdinalIgnoreCase) == true)
                .OrderBy(Priority))
            {
                var protocol = rule.String("protocol")?.ToUpperInvariant();
                if (protocol is not ("TCP" or "ALL" or "*") ||
                    !Values(rule, "destinationPortRange", "destinationPortRanges").Any(p => PortMatches(p, port)))
                    continue;
                var src = AddressMatches(rule, "Source", source, inVirtualNetwork);
                var dest = AddressMatches(rule, "Destination", destination, inVirtualNetwork);
                if (src == false || dest == false)
                    continue;
                var sourcePortUnrestricted = Values(rule, "sourcePortRange", "sourcePortRanges").Any(p => p is "*" or "0-65535");
                var access = src is null || dest is null || !sourcePortUnrestricted ? "Unknown" : rule.String("access") ?? "Unknown";
                return new NsgMatch(id, access, Priority(rule), rule.String("name"));
            }
            return new NsgMatch(id, "Unknown", null, null);
        }).ToArray();
        var decision = results.Any(r => r.Access.Equals("Deny", StringComparison.OrdinalIgnoreCase)) ? "Deny" :
            results.Length == 0 ? "NoNsg" :
            results.All(r => r.Access.Equals("Allow", StringComparison.OrdinalIgnoreCase)) ? "Allow" : "Unknown";
        return (decision, results);
    }

    internal static string[] Values(JsonElement item, string singular, string plural) =>
        item.Field(plural).Items().Concat(item.Field(singular).Items()).Append(item.Field(singular))
            .Where(p => p.ValueKind == JsonValueKind.String && p.GetString()!.Length > 0)
            .Select(p => p.GetString()!).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

    private static int Priority(JsonElement r) => r.Field("priority") is { ValueKind: JsonValueKind.Number } n && n.TryGetInt32(out var priority)
        ? priority : int.MaxValue;

    private static bool? AddressMatches(JsonElement rule, string side, IPAddress ip, IPAddress[]? inVirtualNetwork)
    {
        var property = char.ToLowerInvariant(side[0]) + side[1..] + "AddressPrefix";
        var expanded = Values(rule, "expanded" + side + "AddressPrefix", "expanded" + side + "AddressPrefixes");
        var prefixes = Values(rule, property, property + "es");
        if (prefixes.Length == 0)
            return null;
        // The tag covers the virtual network's own address space, so an address known to be in it matches. The tag
        // also covers more (peered networks, on-premises ranges), so for any other address it says nothing here.
        var matches = prefixes.Select(prefix => prefix.Equals("VirtualNetwork", StringComparison.OrdinalIgnoreCase) &&
            inVirtualNetwork?.Contains(ip) == true ? true : PrefixMatches(prefix, ip)).ToArray();
        if (matches.Contains(true) || expanded.Any(prefix => PrefixMatches(prefix, ip) == true))
            return true;
        // The expansion is not keyed by tag; a negative is safe only for a single expanded tag.
        if (matches.Contains(null) && (expanded.Length == 0 || matches.Count(m => m is null) != 1 ||
            !expanded.Any(prefix => PrefixMatches(prefix, ip) == false)))
            return null;
        return false;
    }

    private static bool? PrefixMatches(string prefix, IPAddress ip)
    {
        if (prefix == "*")
            return true;
        if (IPNetwork.TryParse(prefix, out var network))
            return network.Contains(ip);
        return IPAddress.TryParse(prefix, out var address) ? address.Equals(ip) : null;
    }

    private static bool PortMatches(string range, int port)
    {
        if (range == "*")
            return true;
        var bounds = range.Split('-', 2);
        return int.TryParse(bounds[0], out var low) && (bounds.Length == 1 ? port == low :
            int.TryParse(bounds[1], out var high) && port >= low && port <= high);
    }
}
