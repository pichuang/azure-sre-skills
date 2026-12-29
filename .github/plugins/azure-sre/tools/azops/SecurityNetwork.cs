using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzOps;

/// <summary>Where the network checks start: the resource that was asked about.</summary>
internal enum NetworkStart { None, VirtualMachine, NetworkInterface, PublicIp }

/// <summary>What one layer of NSG says about one flow. See SecurityRules.Layer.</summary>
internal enum LayerVerdict
{
    Allowed, NotSeenAllowed,
    /// <summary>Not decided, and a rule of the NSG allows something: part of the flow, or a source azops can't size. It needs confirmation.</summary>
    Evidence,
    /// <summary>Not decided, and nothing that was read allows anything. It is not checked.</summary>
    NotDecided
}

/// <summary>Why a layer of NSG does not decide a flow. None is a verdict.</summary>
internal enum NotDecidedWhy
{
    /// <summary>An allow rule covers any Internet source and only some of the ports that were asked about.</summary>
    PartialPorts,
    /// <summary>An allow rule covers some source addresses only.</summary>
    PartialSources,
    /// <summary>A deny rule covers part of the flow, and a later rule allows all of it.</summary>
    PartialDeny,
    /// <summary>A rule names a service tag azops does not resolve.</summary>
    ServiceTag,
    ApplicationSecurityGroup,
    /// <summary>A rule is limited to some source ports.</summary>
    SourcePort,
    /// <summary>No rule of the NSG decides, so the default rules do; AllowVnetInBound allows the VirtualNetwork tag, which azops does not resolve.</summary>
    DefaultRules,
    /// <summary>A rule has a field azops can't read. It is not skipped.</summary>
    RuleNotReadable,
    /// <summary>Two inbound rules have one priority.</summary>
    DuplicatePriority
}

// The setting checks of a virtual machine, a network interface and a public IP address.
//
// One case only is judged: a public IP attached directly to an IP configuration of a network interface. The unit is
// one IP configuration of one network interface; it has one IP version. For each unit and each of three sets of
// ports (22, 3389, every TCP port) the question is fixed: TCP from any Internet address, any source port, to the
// private address of the unit. Each layer of NSG (the subnet's, the network interface's) answers it on its own, and
// the two answers are put together. The statement is about the NSG settings that were read and nothing more: not
// about whether a connection can be made.
//
// Never read: effective security rules (a POST action), Virtual Network Manager security admin rules, load balancer
// and application gateway front ends, Azure Firewall DNAT rules, routes, UDP, and scale sets. Nothing of osProfile but
// disablePasswordAuthentication is read. No address or address range is printed.
internal static partial class SecurityRules
{
    private const string VmType = "microsoft.compute/virtualmachines";
    private const string NicType = "microsoft.network/networkinterfaces";
    private const string PublicIpType = "microsoft.network/publicipaddresses";
    private const string VnetType = "microsoft.network/virtualnetworks";
    private const string NsgType = "microsoft.network/networksecuritygroups";
    // The types of the items of a list, as Azure gives them with each item.
    private const string IpConfigurationType = "Microsoft.Network/networkInterfaces/ipConfigurations";
    private const string SubnetType = "Microsoft.Network/virtualNetworks/subnets";
    private const string SecurityRuleType = "Microsoft.Network/networkSecurityGroups/securityRules";

    /// <summary>The most IDs azops places in one query of the network checks. With more, that step is not read.</summary>
    internal const int MaxNetworkIds = 50;

    private const string VmId = Group + @"/Microsoft\.Compute/virtualMachines/" + Name;
    private const string NicId = Group + @"/Microsoft\.Network/networkInterfaces/" + Name;
    private const string PublicIpId = Group + @"/Microsoft\.Network/publicIPAddresses/" + Name;
    private const string VnetId = Group + @"/Microsoft\.Network/virtualNetworks/" + Name;
    private const string NsgId = Group + @"/Microsoft\.Network/networkSecurityGroups/" + Name;

    [GeneratedRegex(Ascii + VmId + @"\z", Options)] private static partial Regex VmPath();
    [GeneratedRegex(Ascii + NicId + @"\z", Options)] private static partial Regex NicPath();
    [GeneratedRegex(Ascii + PublicIpId + @"\z", Options)] private static partial Regex PublicIpPath();
    [GeneratedRegex(Ascii + NsgId + @"\z", Options)] private static partial Regex NsgPath();
    [GeneratedRegex(Ascii + "(" + VnetId + @")/subnets/" + Name + @"\z", Options)] private static partial Regex SubnetPath();
    [GeneratedRegex(Ascii + "(" + NicId + @")/ipConfigurations/" + Name + @"\z", Options)] private static partial Regex IpConfigurationPath();
    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9._]{0,79}\z")] private static partial Regex ServiceTagName();
    // What a public IP is on when that is not a network interface: a child of a resource of Microsoft.Network, or a NAT gateway.
    [GeneratedRegex(Ascii + Group + @"/Microsoft\.Network/([A-Za-z]{1,64})/" + Name + "/([A-Za-z]{1,64})/" + Name + @"\z", Options)] private static partial Regex NetworkChildPath();
    [GeneratedRegex(Ascii + Group + @"/Microsoft\.Network/natGateways/" + Name + @"\z", Options)] private static partial Regex NatGatewayPath();

    /// <summary>
    /// The kind of resource a public IP is on, from the type in the ID it names. Only the kind is kept: the ID is
    /// compared with the forms above and is never printed. A kind that is not in the list is NotNamed.
    /// </summary>
    private static PublicIpHolder? HolderOf(JsonElement attached, JsonElement natGateway)
    {
        if (attached.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null)
            return natGateway.ValueKind == JsonValueKind.String && NatGatewayPath().IsMatch(natGateway.GetString()!) ? PublicIpHolder.NatGateway
                : natGateway.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null ? null : PublicIpHolder.NotNamed;
        var match = attached.ValueKind == JsonValueKind.String ? NetworkChildPath().Match(attached.GetString()!) : Match.Empty;
        // The parent type and the child type have to be the pair in which that kind of resource holds a public IP.
        // A parent with any other child (a back-end pool of a load balancer, for example) is not named.
        return !match.Success ? PublicIpHolder.NotNamed : (match.Groups[1].Value.ToLowerInvariant(), match.Groups[2].Value.ToLowerInvariant()) switch
        {
            ("azurefirewalls", "azurefirewallipconfigurations") => PublicIpHolder.AzureFirewall,
            ("bastionhosts", "bastionhostipconfigurations") => PublicIpHolder.Bastion,
            ("loadbalancers", "frontendipconfigurations") => PublicIpHolder.LoadBalancer,
            ("applicationgateways", "frontendipconfigurations") => PublicIpHolder.ApplicationGateway,
            ("virtualnetworkgateways", "ipconfigurations") => PublicIpHolder.VirtualNetworkGateway,
            _ => PublicIpHolder.NotNamed
        };
    }

    private const string NsgDoc = "https://learn.microsoft.com/azure/virtual-network/network-security-group-how-it-works";
    private const string ConfirmNsg = "To check it yourself: in the portal, open the network interface > Effective security rules and review the inbound rules of both NSGs, or use Network Watcher > IP flow verify with a source address on the Internet.";
    private const string NicFields = "network interfaces: ipConfigurations[] (name, privateIPAddressVersion, privateIPAddress (compared, never printed), subnet.id, publicIPAddress.id, numbers of load balancer and application gateway references), networkSecurityGroup.id";
    private const string VnetFields = "virtual networks: subnets[].id, subnets[].networkSecurityGroup.id";
    private const string NsgFields = "network security groups: securityRules[] (name, priority, direction, access, protocol, source and destination prefixes (compared, never printed), ports, numbers of application security groups)";

    // No rule here has an assessment key: none was confirmed against Defender's own data, so none is merged with a
    // Defender assessment and none can disagree with one.
    private static readonly SettingRule[] NetworkRules =
    [
        Rule("V1", "Management ports should be closed on your virtual machines", Severity.Medium, null, false, NsgDoc,
            NicFields, VnetFields, NsgFields, "public IP addresses: sku.name") with { Confirm = ConfirmNsg },
        Rule("V2", "All network ports should be restricted on network security groups associated to your virtual machine", Severity.High, null, false, NsgDoc,
            NicFields, VnetFields, NsgFields, "public IP addresses: sku.name") with { Confirm = ConfirmNsg },
        Rule("V4", "IP forwarding on your virtual machine should be disabled", Severity.Medium, null, false,
            "https://learn.microsoft.com/azure/virtual-network/virtual-network-network-interface#enable-or-disable-ip-forwarding", "network interfaces: enableIPForwarding"),
        Rule("V5", "Authentication to Linux machines should require SSH keys", Severity.Medium, null, false,
            "https://learn.microsoft.com/azure/virtual-machines/linux/create-ssh-keys-detailed", "storageProfile.osDisk.osType", "osProfile.linuxConfiguration.disablePasswordAuthentication")
    ];

    // V2 under another name: a rule allows any Internet source to some of the TCP ports. That is read, so it needs
    // confirmation, and it is not "all network ports".
    private static readonly SettingRule PartOfPorts = NetworkRules[1] with { Name = "An NSG rule allows any Internet source to part of the TCP ports" };

    private static SettingRule[] NetworkRulesFor(NetworkStart start) => start switch
    {
        NetworkStart.VirtualMachine => NetworkRules, NetworkStart.NetworkInterface => NetworkRules[..3], _ => NetworkRules[..2]
    };

    // ---- what is read ----

    private static string IdList(IEnumerable<string> ids) => string.Join(", ", ids.Select(id => Kql.Str(id.ToLowerInvariant())));

    private static SettingsPlan? NetworkPlan(string id, string kind)
    {
        var (start, form, query, slot) = kind switch
        {
            VmType => (NetworkStart.VirtualMachine, VmPath(), "check-sec-config-vm", "id"),
            NicType => (NetworkStart.NetworkInterface, NicPath(), "check-sec-network-nics", "ids"),
            _ => (NetworkStart.PublicIp, PublicIpPath(), "check-sec-network-related", "ids")
        };
        return form.IsMatch(id)
            ? new(id, kind, [new(SourceKind.ResourceSettings, Kql.Load(query, (slot, Kql.Str(id.ToLowerInvariant()))))], []) { Network = start }
            : new(id, kind, [], []) { Network = start };
    }

    private static string[] Subscriptions(IEnumerable<string> ids) => ids.Select(id => id.Split('/')[2].ToLowerInvariant()).Distinct(StringComparer.Ordinal).ToArray();

    /// <summary>
    /// Reads what the network checks need, one step after another: each step asks for the IDs that the step before
    /// returned. A step that has nothing to ask for is not sent. A step that fails ends the chain; what was read is
    /// returned, and the judgement says what is missing. It throws only when the user cancels.
    /// </summary>
    internal static async Task<IReadOnlyDictionary<SourceKind, SecurityRead>> ReadNetworkAsync(SettingsPlan plan, ISecurityReader reader, SecurityBudget budget)
    {
        var reads = new Dictionary<SourceKind, SecurityRead>();
        async Task<bool> Step(SourceKind source, string query, string[] ids)
        {
            if (ids.Length is 0 or > MaxNetworkIds)
                return false;
            reads[source] = await Safely(() => reader.GraphAsync(Kql.Load(query, ("ids", IdList(ids))), Subscriptions(ids), budget), budget);
            return true;
        }
        try
        {
            reads[SourceKind.ResourceSettings] = await Safely(() => reader.GraphAsync(plan.Graph[0].Query, Subscriptions([plan.TargetId]), budget), budget);
            if (plan.Network != NetworkStart.NetworkInterface && !await Step(SourceKind.NetworkInterfaces, "check-sec-network-nics", Network.Of(plan, reads).NicIds))
                return reads;
            if (!await Step(SourceKind.NetworkRelated, "check-sec-network-related", Network.Of(plan, reads).RelatedIds))
                return reads;
            await Step(SourceKind.SubnetNsgs, "check-sec-network-related", Network.Of(plan, reads).SubnetNsgIds);
        }
        catch (OperationCanceledException) when (budget.UserCancel.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            // What was read stays. The judgement finds the step that is missing and says so.
        }
        return reads;
    }

    // ---- the rows ----

    private enum Got
    {
        Whole, Missing, Conflict, NotWhole,
        /// <summary>A row came with the resource and is not an item of it: its ID, name or type is that of something else.</summary>
        NotOwn
    }

    private enum RefState { None, Id, Unknown }

    /// <summary>A reference to another resource. None: the field is missing or null. Unknown: it is there and is not an ID of the expected form.</summary>
    private readonly record struct Ref(RefState State, string Id = "")
    {
        public static Ref Of(JsonElement value, Regex form) => value.ValueKind switch
        {
            JsonValueKind.Undefined or JsonValueKind.Null => new(RefState.None),
            JsonValueKind.String when form.IsMatch(value.GetString()!) => new(RefState.Id, value.GetString()!.ToLowerInvariant()),
            _ => new(RefState.Unknown)
        };
    }

    /// <summary>Id is the ID of the IP configuration, in lowercase. It is compared with the one a public IP names and is never printed.</summary>
    private sealed record IpConfiguration(string Id, SafeText Name, int Version, IPAddress? Address, Ref Subnet, Ref PublicIp, bool Fronted, bool FrontKnown);

    private sealed record Nic(string Id, SafeText Name, Got State, Value Forwarding, Ref Nsg, IpConfiguration[] Configurations);

    /// <summary>Missing says what is wrong with an NSG that is not whole, when that is known.</summary>
    private sealed record Nsg(Got State, NsgRule[] Rules, Fixed? Missing = null);

    private enum Cover { None, Partial, Full, Tag, Group, Ports }

    /// <summary>An inclusive range of ports.</summary>
    private readonly record struct PortRange(int From, int To);

    /// <summary>One prefix of a rule: every address, a service tag, or a range of addresses of one family.</summary>
    private readonly record struct Prefix(bool Any, string? Tag, IPAddress? Network, int Length);

    /// <summary>
    /// One security rule as it was read. Readable is false when any field the judgement uses is missing or has a value
    /// azops does not know. Such a rule is never skipped: a layer that reaches it does not decide.
    /// </summary>
    private sealed record NsgRule(SafeText Name, int? Priority, bool? Inbound, bool? Allow, bool? Tcp, PortRange[]? SourcePorts, PortRange[]? DestinationPorts,
        Prefix[]? Source, Prefix[]? Destination, int? SourceGroups, int? DestinationGroups)
    {
        public bool Readable => Priority is not null && Inbound is not null && Allow is not null && Tcp is not null && SourcePorts is not null &&
            DestinationPorts is not null && Source is not null && Destination is not null && SourceGroups is not null && DestinationGroups is not null &&
            (Source.Length > 0 || SourceGroups > 0) && (Destination.Length > 0 || DestinationGroups > 0);
    }

    // The rows of one resource in a read: those with its ID and its type, the same row twice counted once.
    private static JsonElement[] RowsOf(SecurityRead? read, string id, string type) => read is null ? []
        : read.Rows.Where(r => Same(r, "id", id) && Same(r, "type", type)).GroupBy(Fields, StringComparer.Ordinal).Select(g => g.First()).ToArray();

    /// <summary>
    /// The items of one resource that came back as one row for each item of a list. Whole needs: every row agrees on
    /// the fields of the resource itself; the count is a number; with a count of 0 (or no list) there is the one row
    /// without an item; otherwise each row has a key, no key comes twice, and there are as many rows as the count.
    /// </summary>
    private static (Got State, JsonElement[] Items, int? Count) ItemsOf(JsonElement[] rows, string countField, string keyField, params string[] own)
    {
        if (rows.Length == 0)
            return (Got.Missing, [], null);
        if (own.Append(countField).Any(f => rows.Select(r => SecurityCheck.Canon(r.Field(f))).Distinct(StringComparer.Ordinal).Count() > 1))
            return (Got.Conflict, [], null);
        var counted = rows[0].Field(countField);
        int? count = counted.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null ? null : Number(rows[0], countField) is { } n ? n : -1;
        if (count == -1)
            return (Got.NotWhole, [], null);
        var keys = rows.Select(r => r.Field(keyField)).ToArray();
        if (count is null or 0)
            return rows.Length == 1 && keys[0].ValueKind is JsonValueKind.Undefined or JsonValueKind.Null ? (Got.Whole, [], count) : (Got.Conflict, [], count);
        if (keys.Any(k => k.ValueKind != JsonValueKind.String || k.GetString()!.Length == 0))
            return (Got.NotWhole, [], count);
        if (keys.Select(k => k.GetString()!).Distinct(StringComparer.OrdinalIgnoreCase).Count() != rows.Length)
            return (Got.Conflict, [], count);
        return rows.Length == count ? (Got.Whole, rows, count) : (Got.NotWhole, [], count);
    }

    /// <summary>
    /// The row is an item of the resource it came with: it has a name, its type is that of the list, and its ID is the
    /// ID of the resource, the name of the list and the name of the item. A row that fails this supports nothing.
    /// </summary>
    private static bool Belongs(JsonElement row, string parent, string list, string type, string idField, string nameField) =>
        row.Field(nameField) is { ValueKind: JsonValueKind.String } name && name.GetString() is { Length: > 0 } text && !text.Contains('/') &&
        Same(row, "itemType", type) && Same(row, idField, $"{parent}/{list}/{text}");

    private static IPAddress? Address(string text, int version)
    {
        // The plain forms only: four decimal numbers with dots, or a text with a colon and no zone.
        var plain = version == 4 ? text.Split('.') is { Length: 4 } parts && parts.All(p => p.Length is >= 1 and <= 3 && p.All(char.IsAsciiDigit))
            : text.Contains(':') && !text.Contains('%') && text.All(c => char.IsAsciiHexDigit(c) || c is ':' or '.');
        return plain && IPAddress.TryParse(text, out var address) && address.AddressFamily == (version == 4 ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6)
            ? address : null;
    }

    private static Nic NicOf(SecurityRead? read, string id)
    {
        var name = SafeText.From(id.Split('/')[^1]);
        var (state, items, _) = ItemsOf(RowsOf(read, id, NicType), "ipConfigurationCount", "ipConfigurationName", "enableIPForwarding", "nsgId");
        // A network interface always has an IP configuration. A row without one is not a whole row.
        if (state == Got.Whole && items.Length == 0)
            state = Got.NotWhole;
        if (state == Got.Whole && items.Any(row => !Belongs(row, id, "ipConfigurations", IpConfigurationType, "ipConfigurationId", "ipConfigurationName")))
            state = Got.NotOwn;
        if (state != Got.Whole)
            return new(id, name, state, new(Known.NotReturned), new(RefState.Unknown), []);
        var configurations = items.Select(row =>
        {
            var version = Word(row, "addressVersion", IpVersions) is { State: Known.Yes } word ? word.Index == 0 ? 4 : 6 : 0;
            var address = version != 0 && row.Field("privateAddress") is { ValueKind: JsonValueKind.String } text ? Address(text.GetString()!, version) : null;
            // The query gives 0 when the IP configuration has no such field and the length when the field is a list.
            // A count that is null (the field is there and is not a list), that did not come back, or that is not a
            // number is not 0: whether something is in front is not known.
            int? Front(string field) => Number(row, field);
            int?[] fronts = [Front("loadBalancerPoolCount"), Front("inboundNatRuleCount"), Front("gatewayPoolCount")];
            return new IpConfiguration($"{id}/ipconfigurations/{row.Field("ipConfigurationName").GetString()}".ToLowerInvariant(), TextSafety.Name(row, "ipConfigurationName"), version, address, Ref.Of(row.Field("subnetId"), SubnetPath()),
                Ref.Of(row.Field("publicIpId"), PublicIpPath()), fronts.Any(f => f > 0), fronts.All(f => f is not null));
        }).ToArray();
        // The two booleans of these checks are read as true or false, and as 1 or 0: Resource Graph gives a boolean either way.
        return new(id, name, Got.Whole, Computed(items[0], "enableIPForwarding"), Ref.Of(items[0].Field("nsgId"), NsgPath()), configurations);
    }

    private static readonly Fixed[] IpVersions = [Fixed.Of("IPv4"), Fixed.Of("IPv6")];
    private static readonly Fixed[] Directions = [Fixed.Of("Inbound"), Fixed.Of("Outbound")];
    private static readonly Fixed[] Accesses = [Fixed.Of("Allow"), Fixed.Of("Deny")];
    private static readonly Fixed[] Protocols = [Fixed.Of("*"), Fixed.Of("Tcp"), Fixed.Of("Udp"), Fixed.Of("Icmp"), Fixed.Of("Esp"), Fixed.Of("Ah")];
    private static readonly Fixed[] OsTypes = [Fixed.Of("Linux"), Fixed.Of("Windows")];
    private static readonly Fixed[] Skus = [Fixed.Of("Basic"), Fixed.Of("Standard")];

    // The texts of a field that Azure gives as one text, as a list, or as both: prefixes and ports. Null: a value
    // that is neither. A text may hold several parts with commas between them.
    private static string[]? Parts(JsonElement row, string one, string many)
    {
        var parts = new List<string>();
        var single = row.Field(one);
        if (single.ValueKind == JsonValueKind.String)
            parts.Add(single.GetString()!);
        else if (single.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null))
            return null;
        var list = row.Field(many);
        if (list.ValueKind == JsonValueKind.Array)
        {
            if (list.EnumerateArray().Any(p => p.ValueKind != JsonValueKind.String))
                return null;
            parts.AddRange(list.EnumerateArray().Select(p => p.GetString()!));
        }
        else if (list.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null))
            return null;
        return parts.SelectMany(p => p.Split(',')).Select(p => p.Trim()).Where(p => p.Length > 0).ToArray();
    }

    private static PortRange[]? Ports(JsonElement row, string one, string many)
    {
        if (Parts(row, one, many) is not { Length: > 0 } parts)
            return null;
        var ranges = new List<PortRange>();
        foreach (var part in parts)
        {
            if (part == "*")
            {
                ranges.Add(new(0, 65535));
                continue;
            }
            var ends = part.Split('-');
            if (ends.Length is < 1 or > 2 || ends.Any(e => e.Length is < 1 or > 5 || !e.All(char.IsAsciiDigit)))
                return null;
            var from = int.Parse(ends[0], CultureInfo.InvariantCulture);
            var to = int.Parse(ends[^1], CultureInfo.InvariantCulture);
            if (from > to || to > 65535)
                return null;
            ranges.Add(new(from, to));
        }
        return [.. ranges];
    }

    private static Prefix[]? Prefixes(JsonElement row, string one, string many)
    {
        if (Parts(row, one, many) is not { } parts)
            return null;
        var prefixes = new List<Prefix>();
        foreach (var part in parts)
        {
            if (part == "*")
            {
                prefixes.Add(new(true, null, null, 0));
                continue;
            }
            if (ServiceTagName().IsMatch(part))
            {
                prefixes.Add(new(false, part.ToLowerInvariant(), null, 0));
                continue;
            }
            var pieces = part.Split('/');
            var version = pieces[0].Contains(':') ? 6 : 4;
            var bits = version == 4 ? 32 : 128;
            var length = bits;
            if (pieces.Length > 2 || Address(pieces[0], version) is not { } network ||
                (pieces.Length == 2 && (pieces[1].Length is < 1 or > 3 || !pieces[1].All(char.IsAsciiDigit) || (length = int.Parse(pieces[1], CultureInfo.InvariantCulture)) > bits)))
                return null;
            prefixes.Add(new(false, null, network, length));
        }
        return [.. prefixes];
    }

    /// <summary>The priorities Azure takes for a rule of an NSG's own. The default rules have 65000 and more and are not in the list.</summary>
    internal const int MinPriority = 100, MaxPriority = 4096;

    private static NsgRule RuleOf(JsonElement row)
    {
        bool? Is(string field, Fixed[] words, params int[] yes) => Word(row, field, words) is { State: Known.Yes } word ? yes.Contains(word.Index) : null;
        int? Groups(string field) => row.Field(field).ValueKind is JsonValueKind.Undefined or JsonValueKind.Null ? 0 : Number(row, field);
        return new(TextSafety.Name(row, "ruleName"), Number(row, "rulePriority"), Is("ruleDirection", Directions, 0), Is("ruleAccess", Accesses, 0), Is("ruleProtocol", Protocols, 0, 1),
            Ports(row, "sourcePort", "sourcePorts"), Ports(row, "destinationPort", "destinationPorts"),
            Prefixes(row, "sourcePrefix", "sourcePrefixes"), Prefixes(row, "destinationPrefix", "destinationPrefixes"),
            Groups("sourceGroupCount"), Groups("destinationGroupCount"));
    }

    private static Nsg NsgOf(IEnumerable<SecurityRead?> reads, string id)
    {
        // The same NSG can come back in two steps. Its rows are taken together, so two copies that differ are a conflict.
        var rows = reads.SelectMany(read => RowsOf(read, id, NsgType)).GroupBy(Fields, StringComparer.Ordinal).Select(g => g.First()).ToArray();
        var (state, items, count) = ItemsOf(rows, "itemCount", "ruleName");
        if (state != Got.Whole)
            return new(state, []);
        // No list is not an empty list. An NSG without rules of its own comes back with a list of length 0.
        if (count is null)
            return new(Got.NotWhole, [], Fixed.Of("an NSG whose own list of rules was not returned"));
        // A row that is not a rule of this NSG, or a priority Azure does not take for a rule of an NSG's own, supports neither an allow nor a deny.
        bool OutOfRange(JsonElement row) => row.Field("rulePriority") is { ValueKind: JsonValueKind.Number } priority &&
            !(priority.TryGetInt32(out var n) && n is >= MinPriority and <= MaxPriority);
        if (items.Any(row => !Belongs(row, id, "securityRules", SecurityRuleType, "itemId", "itemName") ||
                row.Field("ruleName").GetString() != row.Field("itemName").GetString() || OutOfRange(row)))
            return new(Got.NotOwn, [], Fixed.Of("an NSG with a row that is not one of its own rules, or a rule whose priority is outside 100 to 4096"));
        return new(Got.Whole, items.Select(RuleOf).ToArray());
    }

    // ---- one layer of NSG and one flow ----

    private static bool InRange(IPAddress address, Prefix prefix)
    {
        if (prefix.Network is null || prefix.Network.AddressFamily != address.AddressFamily)
            return false;
        var (a, n) = (address.GetAddressBytes(), prefix.Network.GetAddressBytes());
        for (var bit = 0; bit < prefix.Length; bit++)
            if (((a[bit / 8] ^ n[bit / 8]) & (0x80 >> (bit % 8))) != 0)
                return false;
        return true;
    }

    // How far the ports of a rule cover the ports that are asked about: all of them, some, or none.
    private static Cover PortCover(PortRange[] ranges, PortRange asked)
    {
        var next = asked.From;
        var some = false;
        foreach (var range in ranges.OrderBy(r => r.From))
        {
            if (range.To < asked.From || range.From > asked.To)
                continue;
            some = true;
            if (range.From <= next)
                next = Math.Max(next, range.To + 1);
        }
        return next > asked.To ? Cover.Full : some ? Cover.Partial : Cover.None;
    }

    // Any Internet address of one IP version as the source. Full: "*", the Internet tag, or the whole family
    // (0.0.0.0/0 for IPv4, ::/0 for IPv6). Partial: a range of the family. Another tag or a group is not resolved.
    private static Cover SourceCover(NsgRule rule, int version)
    {
        var family = version == 4 ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;
        if (rule.Source!.Any(p => p.Any || p.Tag == "internet" || (p.Network?.AddressFamily == family && p.Length == 0)))
            return Cover.Full;
        if (rule.SourceGroups > 0)
            return Cover.Group;
        if (rule.Source!.Any(p => p.Tag is not null))
            return Cover.Tag;
        return rule.Source!.Any(p => p.Network?.AddressFamily == family) ? Cover.Partial : Cover.None;
    }

    // The private address of the unit as the destination. The VirtualNetwork tag holds the address space of the
    // virtual network, so it holds the address. Another tag or a group is not resolved.
    private static Cover DestinationCover(NsgRule rule, IPAddress address)
    {
        if (rule.Destination!.Any(p => p.Any || p.Tag == "virtualnetwork" || InRange(address, p)))
            return Cover.Full;
        return rule.DestinationGroups > 0 ? Cover.Group : rule.Destination!.Any(p => p.Tag is not null) ? Cover.Tag : Cover.None;
    }

    /// <summary>
    /// Allows: the rule that is named is an allow rule. Also: the other allow rules that were read before the walk
    /// ended and do not decide it, counted by what they allow.
    /// </summary>
    private sealed record LayerResult(LayerVerdict Verdict, SafeText? Rule = null, NotDecidedWhy? Why = null, bool Allows = false)
    {
        public IReadOnlyList<(NotDecidedWhy Why, int Count)> Also { get; init; } = [];
        /// <summary>A rule that denies part of the flow before a rule that allows all of it: the two names. Kept whatever rule is named first.</summary>
        public (SafeText Deny, SafeText Allow)? DeniedPart { get; init; }
    }

    private static readonly PortRange AllPorts = new(0, 65535);

    /// <summary>
    /// What one NSG says about TCP from any Internet address of the unit's IP version, any source port, to the unit's
    /// private address and the ports asked about. The inbound rules are walked in the order of their priority:
    /// - a rule that covers all of the flow ends the walk: Allowed or NotSeenAllowed, unless a rule before it covered
    ///   part of the flow the other way;
    /// - a rule that covers none of it is passed;
    /// - a rule that covers part of it (some source addresses, or some of the ports) is noted and passed;
    /// - a rule azops can't resolve or read (another service tag, an application security group, a limit on source
    ///   ports, a field with an unknown value, a priority that two rules share) ends the walk without an answer.
    /// When no rule of the NSG ends the walk the default rules are next. Their first rule that fits is AllowVnetInBound,
    /// whose source is the VirtualNetwork tag. That tag holds the prefixes of user-defined routes too, and azops does
    /// not read routes, so the layer has no answer.
    /// A layer without an answer is Evidence when a rule of the NSG allows something (part of the flow, or a source
    /// azops can't size), and NotDecided when nothing that was read allows anything. Every allow rule that was noted is
    /// kept: the one that is named is the first that allows any Internet source to part of the ports, or else the
    /// first of them, and the others are counted by kind. Ranges of ports are not added up.
    /// </summary>
    private static LayerResult Layer(Nsg nsg, int version, IPAddress address, PortRange ports)
    {
        // A rule that is known to be outbound has no part in this, whatever else it holds.
        var inbound = nsg.Rules.Where(r => r.Inbound != false).ToArray();
        if (inbound.FirstOrDefault(r => r.Priority is null) is { } unplaced)
            return new(LayerVerdict.NotDecided, unplaced.Name, NotDecidedWhy.RuleNotReadable);
        var allows = new List<(SafeText Name, NotDecidedWhy Why)>();
        SafeText? partDenied = null;
        // The layer has no answer and something that was read allows. full: the rule that allows all of the flow after a deny of part.
        // The rule that is named first is the first that allows any Internet source to part of the ports; without one,
        // the deny of part; without that, the first allow. Nothing that was read is dropped: the deny of part keeps its
        // two names, and the other allows are counted by kind.
        LayerResult Evidence(SafeText? full = null)
        {
            (SafeText, SafeText)? denied = full is not null && partDenied is not null ? (partDenied, full) : null;
            var any = allows.FindIndex(a => a.Why == NotDecidedWhy.PartialPorts);
            var pick = any >= 0 ? any : denied is null ? 0 : -1;
            var others = allows.Where((_, i) => i != pick).GroupBy(a => a.Why).OrderBy(g => g.Key).Select(g => (g.Key, g.Count())).ToArray();
            return pick < 0 ? new(LayerVerdict.Evidence, partDenied, NotDecidedWhy.PartialDeny) { Also = others, DeniedPart = denied }
                : new(LayerVerdict.Evidence, allows[pick].Name, allows[pick].Why, true) { Also = others, DeniedPart = denied };
        }
        // The walk ends without an answer at this rule.
        LayerResult Stop(NsgRule rule, NotDecidedWhy why, bool allowsIt = false)
        {
            if (allowsIt)
                allows.Add((rule.Name, why));
            return allows.Count > 0 ? Evidence() : new(LayerVerdict.NotDecided, rule.Name, why);
        }
        foreach (var rule in inbound.OrderBy(r => r.Priority))
        {
            if (inbound.Count(r => r.Priority == rule.Priority) > 1)
                return Stop(rule, NotDecidedWhy.DuplicatePriority);
            if (!rule.Readable)
                return Stop(rule, NotDecidedWhy.RuleNotReadable);
            if (rule.Tcp == false)
                continue;
            var port = PortCover(rule.DestinationPorts!, ports);
            var source = SourceCover(rule, version);
            var destination = DestinationCover(rule, address);
            if (port == Cover.None || source == Cover.None || destination == Cover.None)
                continue;
            if (source is Cover.Tag or Cover.Group || destination is Cover.Tag or Cover.Group)
                return Stop(rule, source == Cover.Group || destination == Cover.Group ? NotDecidedWhy.ApplicationSecurityGroup : NotDecidedWhy.ServiceTag, rule.Allow == true);
            if (PortCover(rule.SourcePorts!, AllPorts) != Cover.Full)
                return Stop(rule, NotDecidedWhy.SourcePort, rule.Allow == true);
            if (port == Cover.Partial || source == Cover.Partial)
            {
                if (rule.Allow == true)
                    allows.Add((rule.Name, source == Cover.Partial ? NotDecidedWhy.PartialSources : NotDecidedWhy.PartialPorts));
                else
                    partDenied ??= rule.Name;
                continue;
            }
            if (rule.Allow == true)
                return partDenied is null ? new(LayerVerdict.Allowed, rule.Name) : Evidence(rule.Name);
            return allows.Count > 0 ? Evidence() : new(LayerVerdict.NotSeenAllowed, rule.Name);
        }
        return allows.Count > 0 ? Evidence() : new(LayerVerdict.NotDecided, null, NotDecidedWhy.DefaultRules);
    }

    // ---- everything that was read, put together ----

    private enum LayerState { NoNsg, Read, NotRead }

    /// <summary>One layer of one unit: no NSG there, the NSG that was read, or what is missing.</summary>
    private sealed record LayerOf(LayerState State, Nsg? Nsg = null, Fixed Missing = default);

    /// <summary>
    /// Whether the IP configuration and its public IP name each other. OneWay: the public IP did not return what it is
    /// attached to. Differs: it names something else. Shared: more than one IP configuration names the public IP.
    /// </summary>
    private enum Attach { Confirmed, OneWay, Differs, Shared }

    private sealed record Unit(Nic Nic, IpConfiguration Configuration, LayerOf Subnet, LayerOf Interface, Value Sku, bool PublicIpRead, Attach Attach);

    /// <summary>
    /// What the reads hold, checked against what was expected at each step. The order is fixed: a row is used only
    /// when its ID and type are those that the step before named; then copies are put together; then anything is
    /// counted or asked for.
    /// </summary>
    private sealed class Network
    {
        public SettingsPlan Plan = null!;
        public JsonElement[] OwnRows = [];
        /// <summary>The list of network interfaces is known: the start gave it whole.</summary>
        public bool NicListKnown;
        public NotCheckedWhy NicListWhy = NotCheckedWhy.Failed;
        public string[] NicIds = [];
        public Nic[] Nics = [];
        public string[] RelatedIds = [];
        public string[] SubnetNsgIds = [];
        public Unit[] Units = [];
        /// <summary>A step had more IDs than azops places in one query, so it was not sent.</summary>
        public bool TooMany;
        /// <summary>How many IDs each step that was not sent for that reason had: the network interfaces of the list, what they name, the NSGs of the subnets.</summary>
        public int NicsNotAsked, RelatedNotAsked, SubnetNsgsNotAsked;
        /// <summary>The public IP that was asked about is not on an IP configuration of a network interface.</summary>
        public bool NotOnInterface;
        /// <summary>The public IP that was asked about returned what it is attached to. Without it, it is not known whether it is attached at all.</summary>
        public bool AttachedReturned;
        /// <summary>For a public IP that is not on a network interface: the kind of resource it is on. Null when it names nothing.</summary>
        public PublicIpHolder? Holder;
        /// <summary>The IP configuration the public IP that was asked about names, in lowercase. Compared, never printed.</summary>
        public string OwnAttached = "";
        public Dictionary<SourceKind, int> NotUsed = [];
        public Dictionary<SourceKind, int> Missing = [];
        /// <summary>Set when a read that was used is not whole: a page is missing, a row was not an object, or a row of something else came with it.</summary>
        public NotCheckedWhy? Gap;

        private void Account(SourceKind source, SecurityRead? read, IEnumerable<(string Id, string Type)> expected)
        {
            if (read is null)
                return;
            var wanted = expected.ToArray();
            var strangers = read.Rows.Count(r => !wanted.Any(w => Same(r, "id", w.Id) && Same(r, "type", w.Type)));
            NotUsed[source] = NotUsed.GetValueOrDefault(source) + strangers;
            Gap ??= read.Problem != ReadProblem.None ? WhyNot(read).Why : strangers > 0 || read.BadRows > 0 ? NotCheckedWhy.NotThisResource : null;
        }

        private void Lost(SourceKind source, int count)
        {
            if (count > 0)
                Missing[source] = Missing.GetValueOrDefault(source) + count;
        }

        public static Network Of(SettingsPlan plan, IReadOnlyDictionary<SourceKind, SecurityRead> reads)
        {
            var net = new Network { Plan = plan };
            var ownRead = reads.GetValueOrDefault(SourceKind.ResourceSettings);
            var target = plan.TargetId;
            var targetType = plan.TargetType;
            net.OwnRows = RowsOf(ownRead, target, targetType);
            net.Account(SourceKind.ResourceSettings, ownRead, [(target, targetType)]);
            net.Lost(SourceKind.ResourceSettings, ownRead is { Problem: ReadProblem.None } && net.OwnRows.Length == 0 && ownRead.Rows.Count > 0 ? 1 : 0);

            // 1. The list of network interfaces, from the start.
            SecurityRead? nicRead;
            switch (plan.Network)
            {
                case NetworkStart.VirtualMachine:
                {
                    var (state, items, count) = ItemsOf(net.OwnRows, "nicCount", "nicId", "osType", "disablePasswordAuthentication");
                    var ids = items.Select(i => i.Field("nicId").GetString()!).ToArray();
                    // A machine whose list is missing or empty, or holds something that is not the ID of a network
                    // interface, has no list azops can use. That is never "no network interface".
                    net.NicListKnown = state == Got.Whole && count > 0 && ids.All(id => NicPath().IsMatch(id));
                    net.NicListWhy = state switch
                    {
                        Got.Missing => ownRead is null ? NotCheckedWhy.Failed : net.NotUsed.GetValueOrDefault(SourceKind.ResourceSettings) > 0 ? NotCheckedWhy.NotThisResource : WhyNot(ownRead).Why,
                        Got.Conflict => NotCheckedWhy.ConflictingRows, Got.NotWhole => NotCheckedWhy.PagingIncomplete, _ => NotCheckedWhy.FieldUnknown
                    };
                    net.NicIds = net.NicListKnown ? ids.Select(id => id.ToLowerInvariant()).ToArray() : [];
                    nicRead = reads.GetValueOrDefault(SourceKind.NetworkInterfaces);
                    net.Account(SourceKind.NetworkInterfaces, nicRead, net.NicIds.Select(id => (id, NicType)));
                    break;
                }
                case NetworkStart.NetworkInterface:
                    net.NicListKnown = true;
                    net.NicIds = [target.ToLowerInvariant()];
                    nicRead = ownRead;
                    break;
                default:
                {
                    var (state, _, _) = ItemsOf(net.OwnRows, "itemCount", "itemId", "skuName", "ipConfigurationId", "natGatewayId");
                    var attached = state == Got.Whole ? net.OwnRows[0].Field("ipConfigurationId") : default;
                    var match = attached.ValueKind == JsonValueKind.String ? IpConfigurationPath().Match(attached.GetString()!) : Match.Empty;
                    net.NicListKnown = match.Success;
                    net.NotOnInterface = state == Got.Whole && !match.Success;
                    net.AttachedReturned = attached.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null);
                    net.Holder = net.NotOnInterface ? HolderOf(attached, net.OwnRows[0].Field("natGatewayId")) : null;
                    net.OwnAttached = match.Success ? match.Value.ToLowerInvariant() : "";
                    net.NicListWhy = state switch
                    {
                        Got.Missing => ownRead is null ? NotCheckedWhy.Failed : net.NotUsed.GetValueOrDefault(SourceKind.ResourceSettings) > 0 ? NotCheckedWhy.NotThisResource : WhyNot(ownRead).Why,
                        Got.Conflict => NotCheckedWhy.ConflictingRows, Got.NotWhole => NotCheckedWhy.PagingIncomplete, _ => NotCheckedWhy.NotSupported
                    };
                    net.NicIds = match.Success ? [match.Groups[1].Value.ToLowerInvariant()] : [];
                    nicRead = reads.GetValueOrDefault(SourceKind.NetworkInterfaces);
                    net.Account(SourceKind.NetworkInterfaces, nicRead, net.NicIds.Select(id => (id, NicType)));
                    break;
                }
            }
            if (net.NicIds.Length > MaxNetworkIds)
            {
                // Every network interface of the list is known by its ID and was not read. They are counted as that.
                net.TooMany = true;
                net.NicsNotAsked = net.NicIds.Length;
                return net;
            }
            var nicSource = plan.Network == NetworkStart.NetworkInterface ? SourceKind.ResourceSettings : SourceKind.NetworkInterfaces;

            // 2. The network interfaces, each by its ID from the list.
            net.Nics = net.NicIds.Select(id => NicOf(nicRead, id)).ToArray();
            if (nicRead is not null && plan.Network != NetworkStart.NetworkInterface)
                net.Lost(nicSource, net.Nics.Count(n => n.State == Got.Missing));
            var whole = net.Nics.Where(n => n.State == Got.Whole).ToArray();

            // 3. What the network interfaces name: the virtual network of each subnet, each public IP, each NSG.
            var configurations = whole.SelectMany(n => n.Configurations).ToArray();
            var vnets = configurations.Where(c => c.Subnet.State == RefState.Id).Select(c => SubnetPath().Match(c.Subnet.Id).Groups[1].Value.ToLowerInvariant());
            var publicIps = configurations.Where(c => c.PublicIp.State == RefState.Id).Select(c => c.PublicIp.Id);
            var nicNsgs = whole.Where(n => n.Nsg.State == RefState.Id).Select(n => n.Nsg.Id).Distinct(StringComparer.Ordinal).ToArray();
            (string Id, string Type)[] related = [.. vnets.Distinct(StringComparer.Ordinal).Select(id => (id, VnetType)),
                .. publicIps.Distinct(StringComparer.Ordinal).Select(id => (id, PublicIpType)), .. nicNsgs.Select(id => (id, NsgType))];
            net.RelatedIds = related.Select(r => r.Id).ToArray();
            if (net.RelatedIds.Length > MaxNetworkIds)
            {
                net.TooMany = true;
                net.RelatedNotAsked = net.RelatedIds.Length;
                net.RelatedIds = [];
            }
            var relatedRead = reads.GetValueOrDefault(SourceKind.NetworkRelated);
            net.Account(SourceKind.NetworkRelated, relatedRead, related);
            if (relatedRead is not null)
                net.Lost(SourceKind.NetworkRelated, related.Count(r => RowsOf(relatedRead, r.Id, r.Type).Length == 0));

            // 4. The subnets, from the rows of the virtual networks, and the NSG of each subnet.
            var subnets = new Dictionary<string, (Got State, Ref Nsg)>(StringComparer.Ordinal);
            foreach (var subnet in configurations.Where(c => c.Subnet.State == RefState.Id).Select(c => c.Subnet.Id).Distinct(StringComparer.Ordinal))
            {
                var vnet = SubnetPath().Match(subnet).Groups[1].Value;
                var (state, items, count) = ItemsOf(RowsOf(relatedRead, vnet, VnetType), "itemCount", "itemId");
                // No list is not an empty list, and a row that is not a subnet of this virtual network gives no NSG and no absence of one.
                if (state == Got.Whole && (count is null || items.Any(i => !Belongs(i, vnet, "subnets", SubnetType, "itemId", "itemName"))))
                    state = Got.NotOwn;
                var entries = items.Where(i => Same(i, "itemId", subnet)).ToArray();
                // The virtual network came whole and does not hold the subnet: the subnet is not known, which is not "no NSG".
                subnets[subnet] = state != Got.Whole ? (state, new(RefState.Unknown)) : entries.Length == 1 ? (Got.Whole, Ref.Of(entries[0].Field("subnetNsgId"), NsgPath())) : (Got.NotWhole, new(RefState.Unknown));
            }
            var subnetNsgs = subnets.Values.Where(s => s.State == Got.Whole && s.Nsg.State == RefState.Id).Select(s => s.Nsg.Id).Distinct(StringComparer.Ordinal).ToArray();
            // An NSG that the network interfaces named is already asked for.
            net.SubnetNsgIds = subnetNsgs.Except(nicNsgs, StringComparer.Ordinal).ToArray();
            if (net.SubnetNsgIds.Length > MaxNetworkIds)
            {
                net.TooMany = true;
                net.SubnetNsgsNotAsked = net.SubnetNsgIds.Length;
                net.SubnetNsgIds = [];
            }
            var subnetRead = reads.GetValueOrDefault(SourceKind.SubnetNsgs);
            net.Account(SourceKind.SubnetNsgs, subnetRead, net.SubnetNsgIds.Select(id => (id, NsgType)));
            if (subnetRead is not null)
                net.Lost(SourceKind.SubnetNsgs, net.SubnetNsgIds.Count(id => RowsOf(subnetRead, id, NsgType).Length == 0));

            // 5. The units: every IP configuration of every network interface that was read whole.
            var nsgs = nicNsgs.Union(subnetNsgs, StringComparer.Ordinal).ToDictionary(id => id, id => NsgOf([relatedRead, subnetRead], id), StringComparer.Ordinal);
            LayerOf Of(Ref nsg, Fixed what) => nsg.State switch
            {
                RefState.None => new(LayerState.NoNsg),
                RefState.Id when nsgs[nsg.Id].State == Got.Whole => new(LayerState.Read, nsgs[nsg.Id]),
                RefState.Id => new(LayerState.NotRead, null, nsgs[nsg.Id].State switch
                {
                    Got.Missing => what, Got.Conflict => Fixed.Of("two copies of an NSG that differ"), _ => nsgs[nsg.Id].Missing ?? Fixed.Of("an NSG whose rules did not all come back")
                }),
                _ => new(LayerState.NotRead, null, Fixed.Of("an NSG reference azops can't read"))
            };
            // How many IP configurations name each public IP. A public IP is on one IP configuration.
            var claims = configurations.Where(c => c.PublicIp.State == RefState.Id).GroupBy(c => c.PublicIp.Id, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
            net.Units = whole.SelectMany(nic => nic.Configurations.Select(configuration =>
            {
                var subnet = configuration.Subnet.State != RefState.Id ? new LayerOf(LayerState.NotRead, null, Fixed.Of("the subnet reference of the IP configuration"))
                    : subnets[configuration.Subnet.Id] switch
                    {
                        { State: Got.Whole } found => Of(found.Nsg, Fixed.Of("the NSG of the subnet")),
                        { State: Got.Missing } => new(LayerState.NotRead, null, Fixed.Of("the virtual network")),
                        { State: Got.Conflict } => new(LayerState.NotRead, null, Fixed.Of("two copies of the virtual network that differ")),
                        _ => new(LayerState.NotRead, null, Fixed.Of("the subnet in the virtual network's own list"))
                    };
                var rows = configuration.PublicIp.State == RefState.Id ? RowsOf(relatedRead, configuration.PublicIp.Id, PublicIpType) : [];
                var read = configuration.PublicIp.State == RefState.Id && ItemsOf(rows, "itemCount", "itemId", "skuName", "ipConfigurationId").State == Got.Whole && rows.Length == 1;
                // The two ends have to name each other. The IDs are compared here and are not kept.
                var attach = Attach.Confirmed;
                if (read)
                {
                    var back = Ref.Of(rows[0].Field("ipConfigurationId"), IpConfigurationPath());
                    attach = claims[configuration.PublicIp.Id] > 1 ? Attach.Shared : back.State switch
                    {
                        RefState.None => Attach.OneWay, RefState.Id when back.Id == configuration.Id => Attach.Confirmed, _ => Attach.Differs
                    };
                    // The copy of the public IP that was asked about named the network interface. It has to name this IP configuration too.
                    if (plan.Network == NetworkStart.PublicIp && attach != Attach.Shared && configuration.PublicIp.Id == target.ToLowerInvariant() && net.OwnAttached != configuration.Id)
                        attach = Attach.Differs;
                }
                return new Unit(nic, configuration, subnet, Of(nic.Nsg, Fixed.Of("the NSG of the network interface")),
                    read ? Word(rows[0], "skuName", Skus) : new(Known.NotReturned), read, attach);
            })).ToArray();
            return net;
        }
    }

    // ---- the judgement ----

    // In the order the lines are listed: what allows, what was read and needs confirmation, what is not known, what shows no allow.
    private enum UnitVerdict { Allowed, Evidence, NoNsg, NotDecided, NotChecked, NotSeenAllowed }

    // What one layer says, in words. The default rules have no rule to name.
    private static Piece Words(LayerResult layer)
    {
        Piece Rule(Fixed tail) => Piece.Of($"rule {Quoted(layer.Rule)}{tail}");
        Piece DeniedPart() => Piece.Of($"rule {Quoted(layer.DeniedPart?.Deny)} denies part of it before rule {Quoted(layer.DeniedPart?.Allow)}, which allows all of it");
        var said = layer.Verdict switch
        {
            LayerVerdict.Allowed => Rule(Fixed.Of(" allows any Internet source")),
            LayerVerdict.NotSeenAllowed => Rule(Fixed.Of(" denies it")),
            _ => layer.Why switch
            {
                NotDecidedWhy.PartialPorts => Rule(Fixed.Of(" allows any Internet source and covers only part of the TCP ports")),
                NotDecidedWhy.PartialSources => Rule(Fixed.Of(" allows some source addresses")),
                NotDecidedWhy.PartialDeny => DeniedPart(),
                NotDecidedWhy.ServiceTag => Rule(layer.Allows ? Fixed.Of(" allows a service tag azops does not resolve")
                    : Fixed.Of(" denies a service tag azops does not resolve, so what it leaves is not known")),
                NotDecidedWhy.ApplicationSecurityGroup => Rule(layer.Allows ? Fixed.Of(" allows an application security group, which azops does not resolve")
                    : Fixed.Of(" denies an application security group, which azops does not resolve, so what it leaves is not known")),
                NotDecidedWhy.SourcePort => Rule(layer.Allows ? Fixed.Of(" allows it from some source ports only")
                    : Fixed.Of(" denies it from some source ports only, so what it leaves is not known")),
                NotDecidedWhy.RuleNotReadable => Rule(Fixed.Of(" has a field azops can't read, and it is not skipped")),
                NotDecidedWhy.DuplicatePriority => Rule(Fixed.Of(" has the priority of another inbound rule, so their order is not known")),
                _ => Piece.Of($"{Fixed.Of("no rule of the NSG itself allows this flow and none denies all of it, so its default rules decide; the default rule AllowVnetInBound " +
                    "uses the VirtualNetwork tag, whose range depends on routes, and azops does not read routes")}")
            }
        };
        // A deny of part before an allow of all, when another rule is named first.
        if (layer.DeniedPart is not null && layer.Why != NotDecidedWhy.PartialDeny)
            said = Piece.Of($"{said}; {DeniedPart()}");
        // The other allow rules that were read, by what they allow.
        foreach (var (why, count) in layer.Also)
        {
            var one = count == 1;
            var what = why switch
            {
                NotDecidedWhy.PartialPorts => one ? Fixed.Of("rule allows any Internet source to part of the TCP ports") : Fixed.Of("rules allow any Internet source to part of the TCP ports"),
                NotDecidedWhy.PartialSources => one ? Fixed.Of("rule allows some source addresses") : Fixed.Of("rules allow some source addresses"),
                NotDecidedWhy.ServiceTag => one ? Fixed.Of("rule allows a service tag azops does not resolve") : Fixed.Of("rules allow a service tag azops does not resolve"),
                NotDecidedWhy.ApplicationSecurityGroup => one ? Fixed.Of("rule allows an application security group, which azops does not resolve")
                    : Fixed.Of("rules allow an application security group, which azops does not resolve"),
                _ => one ? Fixed.Of("rule allows it from some source ports only") : Fixed.Of("rules allow it from some source ports only")
            };
            said = Piece.Of($"{said}; {count} more {what}");
        }
        return said;
    }

    private static SafeText Quoted(SafeText? name) => name is null ? SafeText.From("") : SafeText.From("\"" + name.Value + "\"");

    /// <summary>One IP configuration and one set of ports: the verdict, its line, and whether a rule allows the Internet to part of the ports.</summary>
    private sealed record Judged(UnitVerdict Verdict, SettingField Field, bool PartOfPorts = false);

    // The one result an entry has, in the words the text uses when it counts what it leaves out. There are five: an
    // allow (a hit), needs confirmation (a rule that allows something, or no NSG at all), not decided, not checked,
    // and no allow. Every entry has exactly one, and the numbers of a check are the numbers of its entries.
    private static Fixed KindOf(UnitVerdict verdict) => verdict switch
    {
        UnitVerdict.Allowed => Fixed.Of("NSG settings allow"), UnitVerdict.Evidence or UnitVerdict.NoNsg => Fixed.Of("NSG settings need confirmation"),
        UnitVerdict.NotDecided => Fixed.Of("NSG settings not decided"), UnitVerdict.NotChecked => Fixed.Of("not checked"), _ => Fixed.Of("NSG settings show no allow")
    };

    /// <summary>
    /// The two layers are judged on their own and then put together:
    /// - a layer that shows no allow decides: no allow, whatever the other layer says;
    /// - every layer that has an NSG allows: allowed;
    /// - otherwise, a layer that allows, or one where a rule allows something: it needs confirmation;
    /// - otherwise (no layer has an answer, and nothing that was read allows anything): not decided, which is not checked.
    /// No NSG at either layer is a fact that is stated, and needs confirmation.
    /// Before that the attachment is checked. A public IP that names another IP configuration, or one that more than
    /// one IP configuration names, is not judged. A public IP that did not return what it is attached to is judged on
    /// what the network interface says: an allow and what needs confirmation stay and say so, and "no allow" is not said.
    /// </summary>
    /// <param name="whole">Everything the check rests on was read whole. When it was not, "no allow" is not concluded for any entry: the rule that denies is still said.</param>
    private static Judged Judge(Unit unit, Fixed ports, PortRange asked, bool whole)
    {
        var version = unit.Configuration.Version switch { 4 => Fixed.Of("IPv4"), 6 => Fixed.Of("IPv6"), _ => Fixed.Of("IP version not known") };
        Piece Name() => Piece.Of($"network interface \"{unit.Nic.Name}\", IP configuration \"{unit.Configuration.Name}\" ({version}), {ports}");
        // An entry that is not a hit can be put together, in the text, with the entries of other IP configurations that say the same about the same ports.
        Judged Made(UnitVerdict verdict, Piece said, bool partOfPorts = false)
        {
            var field = SettingField.Built($"{Name()}", $"{said}");
            return new(verdict, verdict == UnitVerdict.Allowed ? field.AsUnit(KindOf(verdict)) : field.AsUnit(ports, unit.Nic.Id, KindOf(verdict)), partOfPorts);
        }
        Judged NotChecked(Fixed said, Fixed more = default) => Made(UnitVerdict.NotChecked, Piece.Of($"{said}{more}"));
        var missing = Fixed.Of("NotChecked: not returned or not usable: ");
        if (!unit.PublicIpRead)
            return NotChecked(missing, Fixed.Of("the public IP address"));
        if (unit.Attach == Attach.Shared)
            return NotChecked(Fixed.Of("NotChecked: the attachment of the public IP does not agree: more than one IP configuration names this public IP"));
        if (unit.Attach == Attach.Differs)
            return NotChecked(Fixed.Of("NotChecked: the attachment of the public IP does not agree: the network interface and the public IP name different IP configurations"));
        // A layer that was not read leaves the unit not checked. What the other layer says was read, and is said beside it.
        var placed = unit.Configuration.Version != 0 && unit.Configuration.Address is not null;
        Piece Beside(LayerOf other, Fixed where) => other.State == LayerState.Read && placed
            ? Piece.Of($"; {where}{Words(Layer(other.Nsg!, unit.Configuration.Version, unit.Configuration.Address!, asked))}") : Piece.Of($"{Fixed.Of("")}");
        if (unit.Subnet.State == LayerState.NotRead && unit.Interface.State == LayerState.NotRead)
            return Made(UnitVerdict.NotChecked, Piece.Of($"{missing}{unit.Subnet.Missing}; {unit.Interface.Missing}"));
        if (unit.Subnet.State == LayerState.NotRead)
            return Made(UnitVerdict.NotChecked, Piece.Of($"{missing}{unit.Subnet.Missing}{Beside(unit.Interface, Fixed.Of("network interface NSG: "))}"));
        if (unit.Interface.State == LayerState.NotRead)
            return Made(UnitVerdict.NotChecked, Piece.Of($"{missing}{unit.Interface.Missing}{Beside(unit.Subnet, Fixed.Of("subnet NSG: "))}"));
        // Said after an allow and after what needs confirmation when the public IP did not name the IP configuration.
        var oneWay = unit.Attach == Attach.OneWay;
        var note = oneWay ? Fixed.Of(". The public IP did not return the IP configuration it is attached to, so the attachment is known from the network interface only.") : Fixed.Of("");
        if (unit.Subnet.State == LayerState.NoNsg && unit.Interface.State == LayerState.NoNsg)
            return Made(UnitVerdict.NoNsg, Piece.Of($"no NSG at the subnet and none at the network interface, so no NSG filters it; public IP SKU {(
                unit.Sku.State == Known.Yes ? Skus[unit.Sku.Index] : unit.Sku.State == Known.NotReturned ? Fixed.Of(SettingField.NotReturned) : Fixed.Of(SettingField.Unrecognized))}{note}"));
        if (unit.Configuration.Version == 0 || unit.Configuration.Address is null)
            return Made(UnitVerdict.NotDecided, Piece.Of($"NSG settings not decided (azops can't read the IP version or the private address of the IP configuration)"));
        (Fixed Where, LayerResult Result)[] layers = [.. new[] { (Fixed.Of("subnet NSG: "), unit.Subnet), (Fixed.Of("network interface NSG: "), unit.Interface) }
            .Where(l => l.Item2.State == LayerState.Read).Select(l => (l.Item1, Layer(l.Item2.Nsg!, unit.Configuration.Version, unit.Configuration.Address, asked)))];
        var without = unit.Subnet.State == LayerState.NoNsg ? Fixed.Of("subnet") : Fixed.Of("network interface");
        // One layer that shows no allow is enough: the flow has to pass both.
        if (layers.FirstOrDefault(l => l.Result.Verdict == LayerVerdict.NotSeenAllowed) is { Result: not null } closed)
        {
            // With two layers both are said: what the other layer allows was read too.
            var read = layers.Length == 2 ? Piece.Of($"{layers[0].Where}{Words(layers[0].Result)}; {layers[1].Where}{Words(layers[1].Result)}")
                : Piece.Of($"{closed.Where}rule {Quoted(closed.Result.Rule)} denies it");
            // "No allow" is said only when nothing that the check depends on is missing. Otherwise the entry is not
            // checked. What was read of it is kept: the rule that denies, with why nothing is concluded.
            return oneWay ? Made(UnitVerdict.NotChecked, Piece.Of($"NotChecked: the public IP did not return the IP configuration it is attached to, so the attachment is known from the network interface only and nothing is said about the NSG settings ({read})"))
                : !whole ? Made(UnitVerdict.NotChecked, Piece.Of($"NotChecked: the read was not whole, so nothing is concluded for this entry ({read})"))
                : Made(UnitVerdict.NotSeenAllowed, Piece.Of($"NSG settings show no allow for any Internet source ({read})"));
        }
        var first = layers[0];
        // Every layer that has an NSG allows it. A layer without an NSG does not filter. A hit is never put together with another line.
        if (layers.All(l => l.Result.Verdict == LayerVerdict.Allowed))
            return Made(UnitVerdict.Allowed, layers.Length == 2
                ? Piece.Of($"NSG settings allow any Internet source ({first.Where}rule {Quoted(first.Result.Rule)}; {layers[1].Where}rule {Quoted(layers[1].Result.Rule)}){note}")
                : Piece.Of($"NSG settings allow any Internet source ({first.Where}rule {Quoted(first.Result.Rule)}; {without}: no NSG){note}"));
        // No layer denies and not every layer allows. With a layer that allows, or a rule that allows something, there is
        // something that was read: it needs confirmation. Without one, nothing is known: it is not decided.
        var evidence = layers.Any(l => l.Result.Verdict is LayerVerdict.Allowed or LayerVerdict.Evidence);
        var head = evidence ? Fixed.Of("NSG settings need confirmation") : Fixed.Of("NSG settings not decided");
        var said = layers.Length == 2
            ? Piece.Of($"{head} ({first.Where}{Words(first.Result)}; {layers[1].Where}{Words(layers[1].Result)}){(evidence ? note : Fixed.Of(""))}")
            : Piece.Of($"{head} ({first.Where}{Words(first.Result)}; {without}: no NSG){(evidence ? note : Fixed.Of(""))}");
        return Made(evidence ? UnitVerdict.Evidence : UnitVerdict.NotDecided, said, layers.Any(l => l.Result is { Verdict: LayerVerdict.Evidence, Why: NotDecidedWhy.PartialPorts }));
    }

    /// <summary>The most lines about IP configurations or network interfaces that one rule prints in the text, after entries with one reason are put together. What is left out is counted for each kind.</summary>
    internal const int MaxUnitLines = 12;

    /// <summary>
    /// One check on the NSG settings. First every entry (one IP configuration and one set of ports) gets exactly one of
    /// five results. Everything else comes from that list: the items, the numbers, and what the first line counts.
    /// - An allow makes the check a hit; without one, anything that needs confirmation makes it an item that needs confirmation.
    /// - Whatever is not decided or not checked beside that, and anything that was not read, is a second result under
    ///   "not checked", so the first line counts the check. A hit does not take it away.
    /// - An entry is listed in one of the two only, and both give the numbers of every kind, which add up to the
    ///   number of entries. When something that holds entries did not come back, their number is said to be not known.
    /// - "None found" is given only when the reading was whole and every entry shows no allow.
    /// </summary>
    private static SettingResult[] Exposure(SettingRule rule, Network net, NotCheckedWhy? incomplete, SettingField[] head, SettingRule? partOfPorts, params (Fixed Said, PortRange Asked)[] asks)
    {
        var target = net.Plan.TargetId.ToLowerInvariant();
        // For a public IP the units are the IP configurations that hold it. For a machine or a network interface, those with any public IP.
        var units = net.Units.Where(u => u.Configuration.PublicIp.State != RefState.None &&
            (net.Plan.Network != NetworkStart.PublicIp || u.Configuration.PublicIp.Id == target)).ToArray();
        // The list of entries. An entry is about an IP configuration that was read: what was read of it is said also
        // when something else was not read. What a reading that is not whole can't give is "no allow", for an entry or for the check.
        // All that is missing is collected before any entry is judged: a reading that is not whole, and for the
        // entries of this check a public IP row, an attachment that both ends give, a subnet or a virtual network, an
        // NSG, or the IP version or the address. With any of it, a rule that denies gives "not checked" and not "no allow".
        // An allow, what needs confirmation, and "no NSG" are facts about one entry and stay. What is only not decided is not something missing.
        static bool Lacks(Unit u) => !u.PublicIpRead || u.Attach != Attach.Confirmed || u.Subnet.State == LayerState.NotRead || u.Interface.State == LayerState.NotRead ||
            u.Configuration.Version == 0 || u.Configuration.Address is null;
        var unreadable = net.Units.Count(u => u.Configuration.PublicIp.State == RefState.Unknown);
        var nothingMissing = incomplete is null && unreadable == 0 && !units.Any(Lacks);
        var judged = units.SelectMany(u => asks.Select(a => Judge(u, a.Said, a.Asked, nothingMissing))).ToArray();
        int Of(params UnitVerdict[] verdicts) => judged.Count(j => verdicts.Contains(j.Verdict));
        var (allowed, needs, undecided, unread, closed) = (Of(UnitVerdict.Allowed), Of(UnitVerdict.Evidence, UnitVerdict.NoNsg), Of(UnitVerdict.NotDecided), Of(UnitVerdict.NotChecked), Of(UnitVerdict.NotSeenAllowed));
        static bool Open(UnitVerdict v) => v is UnitVerdict.NotChecked or UnitVerdict.NotDecided;
        // Hits first, then what could not be said, then the rest; the order of the rows changes nothing. Every entry is
        // kept, and the JSON has each one: a step takes 50 IDs at most. The text puts entries together and prints MaxUnitLines for one item at most.
        SettingField[] Lines(Func<UnitVerdict, bool> which) => judged.Where(j => which(j.Verdict))
            .OrderBy(j => j.Verdict).ThenBy(j => j.Field.Field, StringComparer.Ordinal).Select(j => j.Field).ToArray();
        var all = Lines(_ => true);
        // The numbers of every kind. They add up to the number of entries. When the reading was not whole there can be
        // entries nobody read: that is said, and no number is made up for them.
        static SettingField[] Some(Fixed name, int n) => n > 0 ? [SettingField.Count(name, n)] : [];
        SettingField[] counts = judged.Length == 0 && incomplete is null ? [] :
        [
            SettingField.Count(Fixed.Of("IP configuration and port entries (count)"), judged.Length),
            .. Some(Fixed.Of("IP configuration and port entries where NSG settings allow (count)"), allowed),
            .. Some(Fixed.Of("IP configuration and port entries that need confirmation (count)"), needs),
            .. Some(Fixed.Of("IP configuration and port entries not decided (count)"), undecided),
            .. Some(Fixed.Of("IP configuration and port entries not checked (count)"), unread),
            .. Some(Fixed.Of("IP configuration and port entries where NSG settings show no allow (count)"), closed),
            .. incomplete is null ? Array.Empty<SettingField>() : [SettingField.Known(Fixed.Of("IP configuration and port entries of what was not read"), Fixed.Of("not known"))],
            // A step that was not sent because it had too many IDs: how many, so that what is known of them is counted.
            .. Some(Fixed.Of("virtual networks, public IPs, and NSGs not read because there are more than 50 (count)"), net.RelatedNotAsked),
            .. Some(Fixed.Of("NSGs of subnets not read because there are more than 50 (count)"), net.SubnetNsgsNotAsked)
        ];
        // A reference to a public IP that azops can't read is a unit that was not checked; its entries are among the ones above.
        SettingField[] unreadableCount = unreadable > 0 ? [SettingField.Count(Fixed.Of("IP configurations whose public IP reference azops can't read (count)"), unreadable)] : [];
        // For a public IP, only the IP configurations that hold it say anything about it. One whose public IP
        // reference azops can't read may hold it, so it is counted too.
        var frontOf = net.Plan.Network == NetworkStart.PublicIp
            ? net.Units.Where(u => u.Configuration.PublicIp.State == RefState.Unknown || units.Contains(u)).ToArray() : net.Units;
        var fronted = frontOf.Count(u => u.Configuration.Fronted);
        var frontUnknown = frontOf.Any(u => !u.Configuration.FrontKnown);
        SettingField[] front = fronted > 0 ? [SettingField.Count(Fixed.Of("IP configurations in a back-end pool of a load balancer or application gateway, or with an inbound NAT rule (count)"), fronted)] : [];
        var frontField = SettingField.Unknown(Fixed.Of("load balancer and application gateway references of an IP configuration"));
        var direct = SettingField.Count(Fixed.Of("IP configurations with a public IP attached directly (count)"), units.Length);
        // What keeps the check from being whole: a read that is not whole, or an entry that was not checked.
        var gap = incomplete ?? (unread > 0 ? NotCheckedWhy.ScopePartial : (NotCheckedWhy?)null);
        // Why the check is also under "not checked": the gap, references that can't be read, or entries the settings do not decide.
        var open = gap ?? (frontUnknown ? NotCheckedWhy.FieldUnknown : undecided > 0 ? NotCheckedWhy.NotDecided : (NotCheckedWhy?)null);
        // The count of IP configurations with a public IP is given only when the reading was whole.
        SettingField[] whole = gap is null ? [direct] : [];
        if (allowed > 0 || needs > 0)
        {
            // An allow that was read is a hit. Without one, something that was read needs confirmation: a rule that allows
            // part of it or a source azops can't size, a layer that allows while the other has no answer, or no NSG at all.
            // A rule that allows any Internet source to part of the ports is not "all ports": the check then goes under the name that says so.
            var named = allowed == 0 && partOfPorts is not null && judged.Any(j => j.PartOfPorts) ? partOfPorts : rule;
            var first = Result(named, allowed > 0 ? SettingOutcome.Hit : SettingOutcome.Unconfirmed, [.. head, .. whole, .. counts, .. Lines(v => !Open(v)), .. front])
                with { Note = allowed > 0 ? null : SettingNote.NsgSettingsNotDecisive, Gap = gap ?? (frontUnknown ? NotCheckedWhy.FieldUnknown : null) };
            if (open is not { } why)
                return [first];
            // The rest is not checked, and is said apart, with the same numbers.
            SettingField[] rest = [.. head, .. whole, .. counts, .. Lines(Open), .. unreadableCount];
            return [first, gap is null && frontUnknown ? Result(rule, SettingOutcome.FieldUnknown, [.. rest, frontField]) : NotRead(rule, new(why), rest)];
        }
        if (incomplete is { } notWhole)
            return [NotRead(rule, new(notWhole), [.. head, .. counts, .. all])];
        if (net.Plan.Network == NetworkStart.PublicIp && units.Length == 0)
            return [NotRead(rule, new(NotCheckedWhy.NotThisResource), [.. head, SettingField.Known(Fixed.Of("IP configuration that holds this public IP"), Fixed.Of("not found on the network interface it names"))])];
        if (gap is not null)
            return [NotRead(rule, new(NotCheckedWhy.ScopePartial), [.. head, .. counts, .. all, .. unreadableCount])];
        if (frontUnknown)
            return [Result(rule, SettingOutcome.FieldUnknown, [.. head, direct, .. counts, .. all, frontField])];
        // Nothing that was read allows anything, and the settings do not decide: not checked, with no severity.
        if (undecided > 0)
            return [NotRead(rule, new(NotCheckedWhy.NotDecided), [.. head, direct, .. counts, .. all, .. front])];
        // No unit, or every unit has a layer that shows no allow. Behind a load balancer or a gateway it still needs confirmation.
        return [fronted > 0 ? Result(rule, SettingOutcome.Unconfirmed, [.. head, direct, .. counts, .. all, .. front]) with { Note = SettingNote.FrontEndNotRead }
            : Result(rule, SettingOutcome.NoHit, [.. head, direct, .. counts, .. all])];
    }

    /// <summary>
    /// Judges what the network checks read and puts the results into the evidence. Nothing here throws on a reply of
    /// an unexpected form: such a reply is "not read" or "not decided".
    /// </summary>
    internal static SecurityEvidence ApplyNetwork(SecurityEvidence e, SettingsPlan plan, IReadOnlyDictionary<SourceKind, SecurityRead> reads)
    {
        var rules = NetworkRulesFor(plan.Network);
        var standing = new NotCheckedItem(NotCheckedWhat.NetworkPathsNotRead, NotCheckedWhy.NotRead);
        if (plan.Unusable)
            return e with { SettingsSupported = true, SettingNotes = [new(NotCheckedWhat.TypeSettings, NotCheckedWhy.TargetNotRecognized), standing] };
        var net = Network.Of(plan, reads);
        var failed = SecurityRead.Failure(ReadProblem.Failed);
        var results = new List<SettingResult>();

        // What keeps the network checks from saying "none" or "no allow": a list that is not known, a network
        // interface of the list that did not come back whole, a step that was not sent or failed, a read that is not whole.
        var nicsWhole = net.Nics.Count(n => n.State == Got.Whole);
        bool Sent(SourceKind source) => reads.ContainsKey(source);
        NotCheckedWhy? incomplete = !net.NicListKnown ? net.NicListWhy
            : net.TooMany ? NotCheckedWhy.NotRead
            : plan.Network != NetworkStart.NetworkInterface && !Sent(SourceKind.NetworkInterfaces) ? NotCheckedWhy.Failed
            : net.Nics.FirstOrDefault(n => n.State != Got.Whole) is { } broken ? broken.State switch
            {
                Got.Missing when (plan.Network == NetworkStart.NetworkInterface ? reads.GetValueOrDefault(SourceKind.ResourceSettings) : reads.GetValueOrDefault(SourceKind.NetworkInterfaces)) is { Problem: not ReadProblem.None } read => WhyNot(read).Why,
                Got.Missing when plan.Network == NetworkStart.NetworkInterface => net.NotUsed.GetValueOrDefault(SourceKind.ResourceSettings) > 0 ? NotCheckedWhy.NotThisResource : NotCheckedWhy.ZeroRows,
                Got.Missing => NotCheckedWhy.ScopePartial, Got.Conflict => NotCheckedWhy.ConflictingRows, Got.NotOwn => NotCheckedWhy.NotThisResource, _ => NotCheckedWhy.PagingIncomplete
            }
            : net.RelatedIds.Length > 0 && !Sent(SourceKind.NetworkRelated) ? NotCheckedWhy.Failed
            : net.SubnetNsgIds.Length > 0 && !Sent(SourceKind.SubnetNsgs) ? NotCheckedWhy.Failed
            : net.Gap;
        SettingField[] head = !net.NicListKnown ? [SettingField.Unread(Fixed.Of("network interfaces"))]
            : plan.Network == NetworkStart.VirtualMachine ? [SettingField.Count(Fixed.Of("network interfaces in the machine's list (count)"), net.NicIds.Length),
                SettingField.Count(Fixed.Of("network interfaces that came back whole (count)"), nicsWhole),
                // The ones that are missing, by what is wrong with them. The numbers add up to the list.
                .. net.NicsNotAsked > 0 ? new[] { SettingField.Count(Fixed.Of("network interfaces not read because the list has more than 50 (count)"), net.NicsNotAsked) } : [],
                .. net.Nics.Count(n => n.State == Got.Missing) is > 0 and var gone ? new[] { SettingField.Count(Fixed.Of("network interfaces that did not come back (count)"), gone) } : [],
                .. net.Nics.Count(n => n.State is not (Got.Whole or Got.Missing)) is > 0 and var partly ? new[] { SettingField.Count(Fixed.Of("network interfaces that came back and are not whole (count)"), partly) } : []]
            : nicsWhole == net.Nics.Length ? [] : [SettingField.Unread(Fixed.Of("the network interface"))];

        // V1 and V2. A public IP that is not on a network interface is not judged at all.
        if (net.NotOnInterface)
        {
            // A public IP that did not return what it is attached to is not said to be unattached. What it names when that is something else is not printed.
            // The kind of resource is named so that the way to check it is the one of that kind, never the steps of a network interface.
            var where = net.Holder is { } holder ? SettingField.Known(Fixed.Of("the public IP is attached to"), SecurityOutput.HolderName(holder))
                : SettingField.Missing(Fixed.Of("what the public IP is attached to"));
            results.AddRange(rules[..2].Select(r => NotRead(r, new(NotCheckedWhy.NotSupported), where) with { AttachedTo = net.Holder ?? PublicIpHolder.NotReturned }));
        }
        else
        {
            results.AddRange(Exposure(rules[0], net, incomplete, head, null, (Fixed.Of("TCP 22"), new(22, 22)), (Fixed.Of("TCP 3389"), new(3389, 3389))));
            results.AddRange(Exposure(rules[1], net, incomplete, head, PartOfPorts, (Fixed.Of("every TCP port"), AllPorts)));
        }

        // V4: IP forwarding, on every network interface of the list.
        if (plan.Network != NetworkStart.PublicIp)
        {
            var whole = net.Nics.Where(n => n.State == Got.Whole).ToArray();
            var on = whole.Where(n => n.Forwarding is { State: Known.Yes, Flag: true }).ToArray();
            // Every network interface with a hit is kept, and the JSON has each one. The text prints MaxUnitLines at most and counts the rest.
            var listed = on.OrderBy(n => n.Name.Value, StringComparer.Ordinal)
                .Select(n => SettingField.Built($"network interface \"{n.Name}\": enableIPForwarding", $"{Fixed.Of("true")}").AsUnit(Fixed.Of("IP forwarding on"))).ToArray();
            // A network interface that came back whole without a value that can be judged: how many, and why.
            var (notReturned, notKnown) = (whole.Count(n => n.Forwarding.State == Known.NotReturned), whole.Count(n => n.Forwarding.State == Known.No));
            SettingField[] unjudged =
            [
                .. notReturned > 0 ? new[] { SettingField.Count(Fixed.Of("network interfaces whose enableIPForwarding was not returned (count)"), notReturned) } : [],
                .. notKnown > 0 ? new[] { SettingField.Count(Fixed.Of("network interfaces whose enableIPForwarding has a value azops does not recognize (count)"), notKnown) } : []
            ];
            var forwarding = SettingField.Count(Fixed.Of("network interfaces with enableIPForwarding = true (count)"), on.Length);
            var off = whole.Count(n => n.Forwarding is { State: Known.Yes, Flag: false });
            // Only the list and the network interfaces matter here; the virtual networks and the NSGs do not.
            NotCheckedWhy? nicsIncomplete = !net.NicListKnown || net.Nics.Any(n => n.State != Got.Whole) || (plan.Network != NetworkStart.NetworkInterface && !Sent(SourceKind.NetworkInterfaces))
                ? incomplete ?? NotCheckedWhy.Failed : NicGap(net, reads);
            // The same way as V1 and V2: every network interface has one result (on, off, no value that can be judged,
            // not read), and the numbers of each are given with whatever is said. With the ones in the head they add up to the list.
            SettingField[] numbers = whole.Length == 0 ? [] :
                [forwarding, SettingField.Count(Fixed.Of("network interfaces with enableIPForwarding = false (count)"), off), .. unjudged];
            // Why the check is also under "not checked": a network interface that was not read, or one without a value that can be judged.
            SettingResult? open = nicsIncomplete is { } why ? NotRead(rules[2], new(why), [.. head, .. numbers])
                : unjudged.Length > 0 ? Result(rules[2], SettingOutcome.FieldUnknown, [.. head, .. numbers]) : null;
            // A hit that was read stays, and what could not be judged beside it is a second result, so the first line counts it.
            if (on.Length > 0)
                results.Add(Result(rules[2], SettingOutcome.Hit, [.. head, .. numbers, .. listed]) with { Gap = nicsIncomplete ?? (unjudged.Length > 0 ? NotCheckedWhy.FieldUnknown : null) });
            results.Add(open ?? (on.Length > 0 ? null : Result(rules[2], SettingOutcome.NoHit, [.. head, .. numbers]))!);
            results.RemoveAll(r => r is null);
        }

        // V5: password sign-in over SSH, for a Linux machine. A Windows machine has no such setting and no result.
        if (plan.Network == NetworkStart.VirtualMachine)
        {
            var conflict = net.OwnRows.Select(r => SecurityCheck.Canon(r.Field("osType")) + SecurityCheck.Canon(r.Field("disablePasswordAuthentication"))).Distinct(StringComparer.Ordinal).Count() > 1;
            NotCheckedWhy? ownGap = reads.GetValueOrDefault(SourceKind.ResourceSettings) is { } source && net.OwnRows.Length > 0
                ? source.Problem != ReadProblem.None ? WhyNot(source).Why : net.NotUsed.GetValueOrDefault(SourceKind.ResourceSettings) > 0 || source.BadRows > 0 ? NotCheckedWhy.NotThisResource : null
                : null;
            if (conflict)
                results.Add(NotRead(rules[3], new(NotCheckedWhy.ConflictingRows)));
            else if (net.OwnRows.Length == 0)
                results.Add(NotRead(rules[3], new(net.NicListWhy)));
            else
            {
                var row = net.OwnRows[0];
                var os = Word(row, "osType", OsTypes);
                if (os.State != Known.Yes)
                    results.Add(Result(rules[3], SettingOutcome.FieldUnknown, Shown(Fixed.Of("storageProfile.osDisk.osType"), os)));
                else if (os.Is("Linux"))
                    results.Add(Limited(OnFlag(rules[3], Fixed.Of("osProfile.linuxConfiguration.disablePasswordAuthentication"), Computed(row, "disablePasswordAuthentication"), hit: false) is var v5 &&
                        v5.Outcome == SettingOutcome.OppositeRead ? v5 with { Outcome = SettingOutcome.NoHit } : v5, ownGap));
            }
        }

        // The reads, as the report lists them. A read that lacks a row that was expected covers only part of the scope.
        SourceKind[] sources = plan.Network switch
        {
            NetworkStart.NetworkInterface => [SourceKind.ResourceSettings, SourceKind.NetworkRelated, SourceKind.SubnetNsgs],
            _ => [SourceKind.ResourceSettings, SourceKind.NetworkInterfaces, SourceKind.NetworkRelated, SourceKind.SubnetNsgs]
        };
        bool Needed(SourceKind source) => source switch
        {
            SourceKind.ResourceSettings => true,
            SourceKind.NetworkInterfaces => net.NicIds.Length > 0,
            SourceKind.NetworkRelated => net.RelatedIds.Length > 0,
            _ => net.SubnetNsgIds.Length > 0
        };
        return e with
        {
            Settings = results, SettingsSupported = true, SettingNotes = [standing],
            SettingReads = [.. sources.Where(s => Sent(s) || Needed(s)).Select(s =>
            {
                var read = reads.GetValueOrDefault(s) ?? failed;
                if (read.Problem == ReadProblem.None && net.Missing.GetValueOrDefault(s) > 0)
                    read = read with { Problem = ReadProblem.ScopePartial };
                return new SettingRead(s, read) { NotUsed = net.NotUsed.GetValueOrDefault(s) };
            })]
        };
    }

    // The reads that hold the network interfaces: not whole when a page is missing, a row was not an object or a stranger came with them.
    private static NotCheckedWhy? NicGap(Network net, IReadOnlyDictionary<SourceKind, SecurityRead> reads)
    {
        foreach (var source in new[] { SourceKind.ResourceSettings, SourceKind.NetworkInterfaces })
            if (reads.GetValueOrDefault(source) is { } read)
            {
                if (read.Problem != ReadProblem.None)
                    return WhyNot(read).Why;
                if (read.BadRows > 0 || net.NotUsed.GetValueOrDefault(source) > 0)
                    return NotCheckedWhy.NotThisResource;
            }
        return null;
    }
}
