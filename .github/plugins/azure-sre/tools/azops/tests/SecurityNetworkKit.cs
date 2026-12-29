using System.Text.Json;

namespace AzOps.Tests;

/// <summary>Synthetic rows for the network checks, in the form the three queries return them. No real name, ID or address.</summary>
internal static class Net
{
    public const string Rg = $"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers";
    public const string OtherSub = "00000000-0000-0000-0000-0000000000ee";
    public const string Vnet = $"{Rg}/Microsoft.Network/virtualNetworks/vnet-example";
    public const string Subnet = $"{Vnet}/subnets/default";
    public const string SubnetNsg = $"{Rg}/Microsoft.Network/networkSecurityGroups/nsg-subnet";
    public const string NicNsg = $"{Rg}/Microsoft.Network/networkSecurityGroups/nsg-nic";
    public const string NicType = "microsoft.network/networkinterfaces";
    public const string PublicIpType = "microsoft.network/publicipaddresses";
    public const string VnetType = "microsoft.network/virtualnetworks";
    public const string NsgType = "microsoft.network/networksecuritygroups";

    public static string Nic(int n) => $"{Rg}/Microsoft.Network/networkInterfaces/nic-{n}";
    public static string Pip(int n) => $"{Rg}/Microsoft.Network/publicIPAddresses/pip-{n}";

    private static string J(Dictionary<string, object?> row) => JsonSerializer.Serialize(row);

    /// <summary>The rows of a machine: one for each network interface of its list. A null list gives the one row without a list.</summary>
    public static string[] VmRows(string[]? nics, string? os = "Windows", object? password = null, string? id = null)
    {
        Dictionary<string, object?> Row(string? nic) => new()
        {
            ["id"] = id ?? Sec.Vm, ["type"] = Sec.VmType, ["nicCount"] = nics?.Length, ["nicId"] = nic, ["osType"] = os, ["disablePasswordAuthentication"] = password
        };
        return nics is { Length: > 0 } ? nics.Select(n => J(Row(n))).ToArray() : [J(Row(null))];
    }

    public sealed record Ip(string Name = "ipconfig1", string? Version = "IPv4", string? Address = "10.0.0.4", string? Subnet = Net.Subnet, string? PublicIp = null,
        object? Pools = null, object? NatRules = null, object? GatewayPools = null)
    {
        /// <summary>The ID of the IP configuration as the row gives it. Null: the one that belongs to the network interface.</summary>
        public string? ConfigurationId { get; init; }
        public string? ItemType { get; init; } = IpConfigurationType;
    }

    public const string IpConfigurationType = "Microsoft.Network/networkInterfaces/ipConfigurations";
    public const string SubnetType = "Microsoft.Network/virtualNetworks/subnets";
    public const string RuleType = "Microsoft.Network/networkSecurityGroups/securityRules";

    /// <summary>A row with some fields changed, or removed with Cfg.Absent.</summary>
    public static string With(string row, params (string Field, object? Value)[] set)
    {
        var fields = JsonSerializer.Deserialize<Dictionary<string, object?>>(row)!;
        foreach (var (field, value) in set)
            if (ReferenceEquals(value, Cfg.Absent))
                fields.Remove(field);
            else
                fields[field] = value;
        return J(fields);
    }

    public static string[] NicRows(string id, object? forwarding, string? nsg, params Ip[] ips) => ips.Select(ip => J(new()
    {
        ["id"] = id, ["type"] = NicType, ["ipConfigurationCount"] = ips.Length, ["enableIPForwarding"] = forwarding, ["nsgId"] = nsg,
        ["ipConfigurationName"] = ip.Name, ["ipConfigurationId"] = ip.ConfigurationId ?? $"{id}/ipConfigurations/{ip.Name}", ["itemType"] = ip.ItemType, ["addressVersion"] = ip.Version, ["privateAddress"] = ip.Address, ["subnetId"] = ip.Subnet, ["publicIpId"] = ip.PublicIp,
        ["loadBalancerPoolCount"] = Count(ip.Pools), ["inboundNatRuleCount"] = Count(ip.NatRules), ["gatewayPoolCount"] = Count(ip.GatewayPools)
    })).ToArray();

    /// <summary>For a count of front-end references: the query gave null, which it does when the field is there and is not a list.</summary>
    public static readonly object NullCount = new();

    // The query gives 0 when the IP configuration has no such field, so that is what a row holds unless the test says otherwise.
    private static object? Count(object? given) => given is null ? 0 : ReferenceEquals(given, NullCount) ? null : given;

    private static readonly string[] ItemFields = ["itemId", "itemName", "itemType", "subnetNsgId", "ruleName", "rulePriority", "ruleDirection", "ruleAccess", "ruleProtocol", "sourcePrefix", "sourcePrefixes",
        "sourcePort", "sourcePorts", "destinationPrefix", "destinationPrefixes", "destinationPort", "destinationPorts", "sourceGroupCount", "destinationGroupCount"];

    private static Dictionary<string, object?> Related(string id, string type, int? count)
    {
        var row = new Dictionary<string, object?> { ["id"] = id, ["type"] = type, ["itemCount"] = count, ["skuName"] = null, ["ipConfigurationId"] = null };
        foreach (var field in ItemFields)
            row[field] = null;
        return row;
    }

    public static string[] VnetRows(string id, params (string Subnet, string? Nsg)[] subnets) => subnets.Length == 0 ? [J(Related(id, VnetType, 0))]
        : subnets.Select(s => J(new(Related(id, VnetType, subnets.Length)) { ["itemId"] = s.Subnet, ["itemName"] = s.Subnet.Split('/')[^1], ["itemType"] = SubnetType, ["subnetNsgId"] = s.Nsg })).ToArray();

    public static string PipRow(string id, string? sku = "Standard", string? ipConfiguration = null, string? natGateway = null) =>
        J(new(Related(id, PublicIpType, null)) { ["skuName"] = sku, ["ipConfigurationId"] = ipConfiguration, ["natGatewayId"] = natGateway });

    /// <summary>One security rule. Inbound, TCP, from anywhere, to anywhere, unless said otherwise. set changes or removes (Cfg.Absent) any field.</summary>
    public static Dictionary<string, object?> Rule(string name, int priority, string access, string port = "3389", string source = "*", string destination = "*",
        string protocol = "Tcp", string direction = "Inbound", string sourcePort = "*", params (string Field, object? Value)[] set)
    {
        var rule = new Dictionary<string, object?>
        {
            ["ruleName"] = name, ["rulePriority"] = priority, ["ruleDirection"] = direction, ["ruleAccess"] = access, ["ruleProtocol"] = protocol,
            ["sourcePrefix"] = source, ["sourcePrefixes"] = Array.Empty<string>(), ["sourcePort"] = sourcePort, ["sourcePorts"] = Array.Empty<string>(),
            ["destinationPrefix"] = destination, ["destinationPrefixes"] = Array.Empty<string>(), ["destinationPort"] = port, ["destinationPorts"] = Array.Empty<string>(),
            ["sourceGroupCount"] = null, ["destinationGroupCount"] = null
        };
        foreach (var (field, value) in set)
            if (ReferenceEquals(value, Cfg.Absent))
                rule.Remove(field);
            else
                rule[field] = value;
        return rule;
    }

    public static Dictionary<string, object?> Allow(string port = "3389", string source = "*", int priority = 100, string name = "allow-example") => Rule(name, priority, "Allow", port, source);
    public static Dictionary<string, object?> DenyAll(int priority = 4000, string name = "deny-everything") => Rule(name, priority, "Deny", "*", protocol: "*");

    public static string[] NsgRows(string id, params Dictionary<string, object?>[] rules) => NsgRows(id, rules.Length, rules);

    public static string[] NsgRows(string id, int count, params Dictionary<string, object?>[] rules) => rules.Length == 0 ? [J(Related(id, NsgType, count))]
        : rules.Select(rule =>
        {
            var row = Related(id, NsgType, count);
            row["itemId"] = $"{id}/securityRules/{rule.GetValueOrDefault("ruleName")}";
            row["itemName"] = rule.GetValueOrDefault("ruleName");
            row["itemType"] = RuleType;
            foreach (var (field, value) in rule)
                row[field] = value;
            // A field the rule removed is not in the row at all.
            foreach (var field in ItemFields.Where(f => f is not ("itemId" or "itemName" or "itemType" or "subnetNsgId") && !rule.ContainsKey(f)))
                row.Remove(field);
            return J(row);
        }).ToArray();

    /// <summary>The row of an NSG whose own list of rules did not come back: not an empty list, no list.</summary>
    public static string NsgWithoutList(string id) => J(Related(id, NsgType, null));

    /// <summary>What was read for one resource, step by step. A list that is empty is a step that was not sent.</summary>
    public sealed class Scene
    {
        public string Id = Sec.Vm;
        public string Type = Sec.VmType;
        public List<string> Own = [], Nics = [], Related = [], SubnetNsgs = [];
        /// <summary>Changes a read after it is built: a problem, rows that were not objects.</summary>
        public Dictionary<SourceKind, Func<SecurityRead, SecurityRead>> Change = [];

        public Dictionary<SourceKind, SecurityRead> Reads()
        {
            var reads = new Dictionary<SourceKind, SecurityRead> { [SourceKind.ResourceSettings] = Sec.Rows([.. Own]) };
            void Add(SourceKind source, List<string> rows)
            {
                if (rows.Count > 0 || Change.ContainsKey(source))
                    reads[source] = Sec.Rows([.. rows]);
            }
            Add(SourceKind.NetworkInterfaces, Nics);
            Add(SourceKind.NetworkRelated, Related);
            Add(SourceKind.SubnetNsgs, SubnetNsgs);
            foreach (var (source, change) in Change)
                reads[source] = change(reads[source]);
            return reads;
        }

        public SecurityReport Report() => Net.Report(Id, Type, Reads());
    }

    /// <summary>
    /// A machine with one network interface (nic-1) and one IP configuration in the subnet "default". subnet and nic
    /// are the rules of the NSG at each layer; null means no NSG there. A public IP (pip-1) is attached unless said otherwise.
    /// </summary>
    public static Scene Vm(Dictionary<string, object?>[]? subnet = null, Dictionary<string, object?>[]? nic = null, bool publicIp = true, string version = "IPv4",
        string address = "10.0.0.4", string? os = "Windows", object? password = null, object? forwarding = null, string sku = "Standard")
    {
        var scene = new Scene();
        scene.Own.AddRange(VmRows([Nic(1)], os, password));
        scene.Nics.AddRange(NicRows(Nic(1), forwarding ?? false, nic is null ? null : NicNsg, new Ip(Version: version, Address: address, PublicIp: publicIp ? Pip(1) : null)));
        scene.Related.AddRange(VnetRows(Vnet, (Subnet, subnet is null ? null : SubnetNsg)));
        if (publicIp)
            scene.Related.Add(PipRow(Pip(1), sku, Nic(1) + "/ipConfigurations/ipconfig1"));
        if (nic is not null)
            scene.Related.AddRange(NsgRows(NicNsg, nic));
        if (subnet is not null)
            scene.SubnetNsgs.AddRange(NsgRows(SubnetNsg, subnet));
        return scene;
    }

    public static SecurityReport Report(string id, string type, IReadOnlyDictionary<SourceKind, SecurityRead> reads) =>
        SecurityCheck.Evaluate(SecurityRules.ApplyNetwork(Sec.Ev(type: type) with { Id = id }, SecurityRules.Plan(id, type)!, reads));

    /// <summary>Where a rule ended in the report: Hit, Unconfirmed, NoHit, NotChecked:why, or None when it is nowhere.</summary>
    public static string Where(SecurityReport report, string rule)
    {
        if (report.Findings.FirstOrDefault(f => f.Rule?.Id == rule) is { } finding)
            return finding.Evidence[0].Kind == EvidenceKind.SettingHit ? "Hit" : "Unconfirmed";
        if (report.CheckedNoneFound.Any(n => n.Rule?.Id == rule))
            return "NoHit";
        return report.NotChecked.FirstOrDefault(n => n.Rule?.Id == rule) is { } not ? $"NotChecked:{not.Why}" : "None";
    }

    /// <summary>The fields of a rule, from every place it is in: an item, "none found" and "not checked". A field that two of them give is here once.</summary>
    public static IReadOnlyList<SettingField> Fields(SecurityReport report, string rule) =>
    [
        .. report.Findings.Where(f => f.Rule?.Id == rule).SelectMany(f => f.Evidence[0].Fields ?? [])
            .Concat(report.CheckedNoneFound.Where(n => n.Rule?.Id == rule).SelectMany(n => n.Fields ?? []))
            .Concat(report.NotChecked.Where(n => n.Rule?.Id == rule).SelectMany(n => n.Fields ?? []))
            .DistinctBy(f => (f.Field, f.Value))
    ];

    /// <summary>The value of the one line of a rule whose name holds the text.</summary>
    public static string Line(SecurityReport report, string rule, string name) => Fields(report, rule).Single(f => f.Field.Contains(name, StringComparison.Ordinal)).Value;

    public static SourceReport Source(SecurityReport report, SourceKind kind) => report.Sources.Single(s => s.Source == kind);
}
