using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzOps.Tests;

// The cases of the third review of the network checks. What is expected is worked out here from what the scene was
// built from (Spec), with a small model of its own, and never from what azops printed. Every entry that the model
// expects has to be in the report, in the right place and with the right result, and nothing else may be there.
// All data is synthetic.
public partial class SecurityNetworkReview3Tests
{
    private const string Entries = "IP configuration and port entries";
    private const string NotAsked = "network interfaces not read because the list has more than 50 (count)";

    private enum PipIs { None, Ok, RowMissing, OneWay, Differs }
    private enum NsgIs { Ok, RowMissing, NoList }
    private enum SubnetIs { Ok, NsgRowMissing, SubnetMissing, VnetMissing }

    private sealed record IpSpec(string Name, bool V6, PipIs Pip);
    /// <summary>Rules: an index of Sets, or null for no NSG at the network interface.</summary>
    private sealed record NicSpec(int N, int? Rules, NsgIs Nsg, object? Forwarding, bool Returned, params IpSpec[] Ips);
    /// <summary>ListOnly: the machine lists this many network interfaces (more than the limit) and none was asked for.</summary>
    private sealed record Spec(NicSpec[] Nics, int? SubnetRules = null, SubnetIs Subnet = SubnetIs.Ok, bool Stranger = false, int ListOnly = 0);

    /// <summary>
    /// The rule sets, and what one NSG layer with that set says for TCP 22, TCP 3389 and every TCP port, written by hand:
    /// A allows, E needs confirmation (a rule that was read allows something), N not decided, D shows no allow.
    /// The sets do not depend on the IP version.
    /// </summary>
    private static readonly (Func<Dictionary<string, object?>[]> Rules, string Says)[] Sets =
    [
        (() => [], "NNN"),
        (() => [Net.Allow("*", name: "open")], "AAA"),
        (() => [Net.Allow("3389", name: "rdp")], "NAE"),
        (() => [Net.Allow("80,443", name: "web"), Net.DenyAll()], "DDE"),
        (() => [Net.DenyAll(100)], "DDD"),
        (() => [Net.Rule("no-ssh", 100, "Deny", "22"), Net.Allow("443", "*", 110, "any-443"), Net.Allow("*", "*", 120, "open")], "DAE"),
        (() => [Net.Allow("3389", "AzureCloud", name: "tagged")], "NEE"),
        (() => [Net.Rule("broken", 100, "Allow", set: ("ruleAccess", "Maybe")), Net.DenyAll(200)], "NNN")
    ];

    private static readonly (string Rule, string[] Ports)[] Checks = [("V1", ["TCP 22", "TCP 3389"]), ("V2", ["every TCP port"])];
    private static int PortIndex(string ports) => ports switch { "TCP 22" => 0, "TCP 3389" => 1, _ => 2 };

    private static string Config(int nic, string name) => $"{Net.Nic(nic)}/ipConfigurations/{name}";
    private static string NsgOf(int nic) => $"{Net.Rg}/Microsoft.Network/networkSecurityGroups/nsg-nic-{nic}";

    private static Net.Scene Build(Spec spec)
    {
        var scene = new Net.Scene();
        if (spec.ListOnly > 0)
        {
            // More network interfaces than one step takes: the step is not sent, and nothing else is read.
            scene.Own.AddRange(Net.VmRows([.. Enumerable.Range(1, spec.ListOnly).Select(Net.Nic)]));
            return scene;
        }
        scene.Own.AddRange(Net.VmRows([.. spec.Nics.Select(n => Net.Nic(n.N))]));
        // The steps were sent, whatever came back.
        scene.Change[SourceKind.NetworkInterfaces] = r => r;
        scene.Change[SourceKind.NetworkRelated] = r => r;
        if (spec.Nics.Any(n => n.Returned))
        {
            if (spec.Subnet is SubnetIs.Ok or SubnetIs.NsgRowMissing)
            {
                scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, spec.SubnetRules is null ? null : Net.SubnetNsg)));
                if (spec.SubnetRules is { } set)
                {
                    scene.Change[SourceKind.SubnetNsgs] = r => r;
                    if (spec.Subnet == SubnetIs.Ok)
                        scene.SubnetNsgs.AddRange(Net.NsgRows(Net.SubnetNsg, Sets[set].Rules()));
                }
            }
            else if (spec.Subnet == SubnetIs.SubnetMissing)
                scene.Related.AddRange(Net.VnetRows(Net.Vnet, ($"{Net.Vnet}/subnets/other", null)));
        }
        foreach (var nic in spec.Nics.Where(n => n.Returned))
        {
            var ips = nic.Ips.Select((ip, i) => new Net.Ip(ip.Name, ip.V6 ? "IPv6" : "IPv4", ip.V6 ? $"fd00::{nic.N}:{i + 1}" : $"10.0.{nic.N}.{i + 4}",
                PublicIp: ip.Pip == PipIs.None ? null : Net.Pip(nic.N * 10 + i))).ToArray();
            scene.Nics.AddRange(Net.NicRows(Net.Nic(nic.N), nic.Forwarding, nic.Rules is null ? null : NsgOf(nic.N), ips));
            foreach (var (ip, i) in nic.Ips.Select((ip, i) => (ip, i)))
                switch (ip.Pip)
                {
                    case PipIs.Ok: scene.Related.Add(Net.PipRow(Net.Pip(nic.N * 10 + i), "Standard", Config(nic.N, ip.Name))); break;
                    case PipIs.OneWay: scene.Related.Add(Net.PipRow(Net.Pip(nic.N * 10 + i), "Standard", null)); break;
                    case PipIs.Differs: scene.Related.Add(Net.PipRow(Net.Pip(nic.N * 10 + i), "Standard", Config(nic.N, "another"))); break;
                }
            if (nic.Rules is { } rules)
                switch (nic.Nsg)
                {
                    case NsgIs.Ok: scene.Related.AddRange(Net.NsgRows(NsgOf(nic.N), Sets[rules].Rules())); break;
                    case NsgIs.NoList: scene.Related.Add(Net.NsgWithoutList(NsgOf(nic.N))); break;
                }
        }
        if (spec.Stranger)
            scene.Related.Add(Net.PipRow(Net.Pip(999), "Standard", null));
        return scene;
    }

    // ---- the model: from the spec, and from nothing that azops gave ----

    /// <summary>The result of one entry: A allow, C needs confirmation, N not decided, U not checked, D shows no allow.</summary>
    private static Dictionary<string, char> Expected(Spec spec, string[] portSets, out bool queryGap)
    {
        var read = spec.Nics.Where(n => n.Returned).ToArray();
        var subnetLost = spec.Subnet is SubnetIs.SubnetMissing or SubnetIs.VnetMissing || (spec.Subnet == SubnetIs.NsgRowMissing && spec.SubnetRules is not null);
        bool NicLost(NicSpec nic) => nic.Rules is not null && nic.Nsg != NsgIs.Ok;
        // What was not read as a whole: a network interface that did not come back or was not asked for, a row that was not asked for.
        queryGap = spec.ListOnly > 0 || spec.Nics.Any(n => !n.Returned) || spec.Stranger;
        // What an entry of this check lacks: its public IP row, an attachment that both ends give, its subnet, or an NSG.
        var unitGap = read.Any(n => n.Ips.Any(ip => ip.Pip != PipIs.None && (ip.Pip != PipIs.Ok || subnetLost || NicLost(n))));
        var gap = queryGap || unitGap;
        var expected = new Dictionary<string, char>(StringComparer.Ordinal);
        foreach (var nic in read)
            foreach (var ip in nic.Ips.Where(ip => ip.Pip != PipIs.None))
                foreach (var ports in portSets)
                {
                    char Result()
                    {
                        if (ip.Pip is PipIs.RowMissing or PipIs.Differs || subnetLost || NicLost(nic))
                            return 'U';
                        if (spec.SubnetRules is null && nic.Rules is null)
                            return 'C';
                        var layers = new[] { spec.SubnetRules, nic.Rules }.Where(s => s is not null).Select(s => Sets[s!.Value].Says[PortIndex(ports)]).ToArray();
                        // A layer that denies decides. With anything missing anywhere, that is not said: the entry is not checked.
                        if (layers.Contains('D'))
                            return gap ? 'U' : 'D';
                        return layers.All(l => l == 'A') ? 'A' : layers.Any(l => l is 'A' or 'E') ? 'C' : 'N';
                    }
                    expected[$"network interface \"nic-{nic.N}\", IP configuration \"{ip.Name}\" ({(ip.V6 ? "IPv6" : "IPv4")}), {ports}"] = Result();
                }
        return expected;
    }

    private static char KindOf(string value) =>
        value.StartsWith("NSG settings allow any Internet source", StringComparison.Ordinal) ? 'A'
        : value.StartsWith("NSG settings need confirmation", StringComparison.Ordinal) || value.StartsWith("no NSG at the subnet and none at the network interface", StringComparison.Ordinal) ? 'C'
        : value.StartsWith("NSG settings not decided", StringComparison.Ordinal) ? 'N'
        : value.StartsWith("NotChecked", StringComparison.Ordinal) ? 'U'
        : value.StartsWith("NSG settings show no allow for any Internet source", StringComparison.Ordinal) ? 'D' : '?';

    private static JsonElement Json(SecurityReport report) => JsonDocument.Parse(SecurityOutput.Json(report)).RootElement;

    private static (string Field, string Value)[] JsonFields(JsonElement item) => item.TryGetProperty("fields", out var fields)
        ? [.. fields.EnumerateArray().Select(f => (f.GetProperty("field").GetString()!, f.GetProperty("value").GetString()!))] : [];

    private static JsonElement[] Of(JsonElement root, string list, string rule) =>
        [.. root.GetProperty(list).EnumerateArray().Where(f => f.TryGetProperty("rule", out var r) && r.GetProperty("id").GetString() == rule)
            .Select(f => list == "findings" ? f.GetProperty("evidence")[0] : f)];

    [GeneratedRegex(@"^network interface ""nic-\d+"", IP configuration ""[a-z0-9]+"" \(IPv[46]\), (TCP 22|TCP 3389|every TCP port)$")]
    private static partial Regex AnEntry();

    [GeneratedRegex(@"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|\bfd00:")]
    private static partial Regex AnAddress();

    private static int? Number((string Field, string Value)[] fields, string label) =>
        fields.Where(f => f.Field == label).Select(f => (int?)int.Parse(f.Value, CultureInfo.InvariantCulture)).SingleOrDefault();

    /// <summary>Sets what the report gives against what the model expects, entry by entry. Returns the report.</summary>
    private static SecurityReport Check(Spec spec, string label)
    {
        var report = Build(spec).Report();
        var root = Json(report);
        var text = Sec.Text(report);
        var open = 0;
        foreach (var (rule, portSets) in Checks)
        {
            var expected = Expected(spec, portSets, out var queryGap);
            var (findings, notChecked, none) = (Of(root, "findings", rule), Of(root, "notChecked", rule), Of(root, "checkedNoneFound", rule));
            int Count(params char[] kinds) => expected.Values.Count(kinds.Contains);
            var (allowed, needs, undecided, unread, closed) = (Count('A'), Count('C'), Count('N'), Count('U'), Count('D'));
            var found = allowed > 0 || needs > 0;
            var hasOpen = queryGap || undecided > 0 || unread > 0;
            // Where the check is.
            Assert.True(findings.Length == (found ? 1 : 0), $"{label}: {rule} has {findings.Length} findings, expected {(found ? 1 : 0)}");
            Assert.True(notChecked.Length == (hasOpen ? 1 : 0), $"{label}: {rule} has {notChecked.Length} lines under not checked, expected {(hasOpen ? 1 : 0)}");
            Assert.True(none.Length == (found || hasOpen ? 0 : 1), $"{label}: {rule} has {none.Length} lines under none found, expected {(found || hasOpen ? 0 : 1)}");
            if (found)
                Assert.True((findings[0].GetProperty("kind").GetString() == "SettingHit") == (allowed > 0), $"{label}: {rule} is a hit or not, against {allowed} allows");
            open += hasOpen ? 1 : 0;
            // Every entry, where it has to be, with the result it has to have. Nothing is missing and nothing is twice.
            var place = found
                ? new[] { (Item: findings[0], Kinds: "ACD"), (Item: hasOpen ? notChecked[0] : default, Kinds: "NU") }
                : [(Item: hasOpen ? notChecked[0] : none[0], Kinds: "ACNUD")];
            var seen = new Dictionary<string, char>(StringComparer.Ordinal);
            foreach (var (item, kinds) in place.Where(p => p.Item.ValueKind == JsonValueKind.Object))
            {
                var fields = JsonFields(item);
                foreach (var (field, value) in fields.Where(f => AnEntry().IsMatch(f.Field)))
                {
                    Assert.True(seen.TryAdd(field, KindOf(value)), $"{label}: {rule} has the entry twice: {field}");
                    Assert.True(kinds.Contains(KindOf(value)), $"{label}: {rule} has an entry in the wrong place: {field} = {value}");
                }
                // The numbers, from the model. They are checked whether or not any line is there.
                if (expected.Count > 0 || queryGap)
                {
                    Assert.True(Number(fields, Entries + " (count)") == expected.Count, $"{label}: {rule} total is {Number(fields, Entries + " (count)")}, expected {expected.Count}");
                    foreach (var (name, count) in new[] { (" where NSG settings allow (count)", allowed), (" that need confirmation (count)", needs), (" not decided (count)", undecided),
                        (" not checked (count)", unread), (" where NSG settings show no allow (count)", closed) })
                        Assert.True(Number(fields, Entries + name) == (count > 0 ? count : null), $"{label}: {rule}{name} is {Number(fields, Entries + name)}, expected {count}");
                }
                Assert.True(fields.Contains((Entries + " of what was not read", "not known")) == queryGap, $"{label}: {rule} says or does not say that the rest is not known");
                // The head: every network interface of the list is in one number.
                var list = spec.ListOnly > 0 ? spec.ListOnly : spec.Nics.Length;
                Assert.True(Number(fields, "network interfaces in the machine's list (count)") == list, $"{label}: {rule} list");
                Assert.True(Number(fields, "network interfaces that came back whole (count)") == spec.Nics.Count(n => n.Returned), $"{label}: {rule} whole");
                Assert.True((Number(fields, "network interfaces that did not come back (count)") ?? 0) == spec.Nics.Count(n => !n.Returned), $"{label}: {rule} did not come back");
                Assert.True((Number(fields, NotAsked) ?? 0) == spec.ListOnly, $"{label}: {rule} does not count the network interfaces that were not asked for");
            }
            foreach (var (field, kind) in expected)
                Assert.True(seen.TryGetValue(field, out var given) && given == kind, $"{label}: {rule} {field} is '{(seen.TryGetValue(field, out var g) ? g : '-')}', expected '{kind}'");
            Assert.True(seen.Count == expected.Count, $"{label}: {rule} has {seen.Count} entries, expected {expected.Count}");
        }

        // V4: one result for each network interface of the list.
        {
            var read = spec.Nics.Where(n => n.Returned).ToArray();
            var (on, off) = (read.Count(n => n.Forwarding is true), read.Count(n => n.Forwarding is false));
            var (notReturned, notKnown) = (read.Count(n => n.Forwarding is null), read.Count(n => n.Forwarding is string));
            var gone = spec.Nics.Length - read.Length;
            var hasOpen = spec.ListOnly > 0 || gone > 0 || notReturned + notKnown > 0;
            var (findings, notChecked, none) = (Of(root, "findings", "V4"), Of(root, "notChecked", "V4"), Of(root, "checkedNoneFound", "V4"));
            Assert.True(findings.Length == (on > 0 ? 1 : 0), $"{label}: V4 findings");
            Assert.True(notChecked.Length == (hasOpen ? 1 : 0), $"{label}: V4 not checked");
            Assert.True(none.Length == (on > 0 || hasOpen ? 0 : 1), $"{label}: V4 none found");
            open += hasOpen ? 1 : 0;
            foreach (var item in findings.Concat(notChecked).Concat(none))
            {
                var fields = JsonFields(item);
                var list = spec.ListOnly > 0 ? spec.ListOnly : spec.Nics.Length;
                Assert.True(Number(fields, "network interfaces in the machine's list (count)") == list, $"{label}: V4 list");
                Assert.True(Number(fields, "network interfaces that came back whole (count)") == read.Length, $"{label}: V4 whole");
                Assert.True((Number(fields, "network interfaces that did not come back (count)") ?? 0) == gone, $"{label}: V4 did not come back");
                Assert.True((Number(fields, NotAsked) ?? 0) == spec.ListOnly, $"{label}: V4 does not count the network interfaces that were not asked for");
                if (read.Length > 0)
                {
                    Assert.True(Number(fields, "network interfaces with enableIPForwarding = true (count)") == on, $"{label}: V4 true");
                    Assert.True(Number(fields, "network interfaces with enableIPForwarding = false (count)") == off, $"{label}: V4 false");
                    Assert.True((Number(fields, "network interfaces whose enableIPForwarding was not returned (count)") ?? 0) == notReturned, $"{label}: V4 not returned");
                    Assert.True((Number(fields, "network interfaces whose enableIPForwarding has a value azops does not recognize (count)") ?? 0) == notKnown, $"{label}: V4 not recognized");
                }
            }
            if (on > 0)
                Assert.True(JsonFields(findings[0]).Where(f => f.Field.EndsWith(": enableIPForwarding", StringComparison.Ordinal)).Select(f => f.Field).Order(StringComparer.Ordinal)
                    .SequenceEqual(read.Where(n => n.Forwarding is true).Select(n => $"network interface \"nic-{n.N}\": enableIPForwarding").Order(StringComparer.Ordinal)), $"{label}: V4 does not list each hit");
        }

        // The first line counts each check that has anything open, once. A Windows machine has no V5.
        Assert.True(report.SettingsNotChecked == open, $"{label}: first line {report.SettingsNotChecked}, expected {open}");
        if (open > 0)
            Assert.Contains($"{open} setting check{(open == 1 ? "" : "s")} not checked", text.Split('\n')[0]);
        // No address and no ID of an IP configuration in anything that is printed.
        var json = SecurityOutput.Json(report);
        Assert.False(AnAddress().IsMatch(text) || AnAddress().IsMatch(json), $"{label}: an address is printed");
        Assert.DoesNotContain("/ipConfigurations/", text + json, StringComparison.OrdinalIgnoreCase);
        return report;
    }

    // ---- 1. anything missing anywhere keeps a deny from being "no allow" ----

    /// <summary>The eight states of one network interface with one IP configuration and a public IP.</summary>
    private static NicSpec State(int state, int n, bool v6) => state switch
    {
        0 => new(n, 1, NsgIs.Ok, false, true, new IpSpec("ipconfig1", v6, PipIs.Ok)),              // allows
        1 => new(n, 4, NsgIs.Ok, false, true, new IpSpec("ipconfig1", v6, PipIs.Ok)),              // denies
        2 => new(n, 3, NsgIs.Ok, false, true, new IpSpec("ipconfig1", v6, PipIs.Ok)),              // allows part of the ports, denies the rest
        3 => new(n, 0, NsgIs.Ok, false, true, new IpSpec("ipconfig1", v6, PipIs.Ok)),              // the default rules
        4 => new(n, null, NsgIs.Ok, false, true, new IpSpec("ipconfig1", v6, PipIs.Ok)),           // no NSG
        5 => new(n, 4, NsgIs.Ok, false, true, new IpSpec("ipconfig1", v6, PipIs.RowMissing)),      // the row of the public IP is missing
        6 => new(n, 4, NsgIs.RowMissing, false, true, new IpSpec("ipconfig1", v6, PipIs.Ok)),      // the row of the NSG is missing
        _ => new(n, 4, NsgIs.Ok, false, true, new IpSpec("ipconfig1", v6, PipIs.OneWay))           // denies, and the public IP does not name the IP configuration
    };

    [Fact]
    public void EveryPairOfTwoNetworkInterfacesGivesWhatTheModelExpects()
    {
        // Eight states for each of two network interfaces, in both orders: 64 scenes, IPv4 on one and IPv6 on the other.
        for (var first = 0; first < 8; first++)
            for (var second = 0; second < 8; second++)
                Check(new([State(first, 1, false), State(second, 2, true)]), $"states {first} and {second}");
    }

    [Fact]
    public void ADenyIsNotNoAllowWhileThePublicIpRowOrTheNsgRowOfAnotherNetworkInterfaceIsMissing()
    {
        foreach (var missing in new[] { 5, 6 })
            foreach (var swapped in new[] { false, true })
            {
                var nics = swapped ? new[] { State(missing, 1, true), State(1, 2, false) } : [State(1, 1, false), State(missing, 2, true)];
                var report = Build(new(nics)).Report();
                var printed = Sec.Text(report) + SecurityOutput.Json(report);
                Assert.DoesNotContain("show no allow", printed);
                foreach (var rule in new[] { "V1", "V2" })
                {
                    // The rule that denies was read, and it is still named, with why nothing is concluded.
                    var lines = Net.Fields(report, rule).Where(f => f.Field.Contains($"\"nic-{(swapped ? 2 : 1)}\"", StringComparison.Ordinal) && AnEntry().IsMatch(f.Field)).ToArray();
                    Assert.NotEmpty(lines);
                    Assert.All(lines, l => Assert.Equal("NotChecked: the read was not whole, so nothing is concluded for this entry (network interface NSG: rule \"deny-everything\" denies it)", l.Value));
                    Assert.StartsWith("NotChecked:", Net.Where(report, rule));
                }
            }
    }

    [Fact]
    public void AnAttachmentThatOnlyOneEndGivesKeepsTheNameOfTheRuleThatDenies()
    {
        var report = Check(new([State(7, 1, false)]), "one way");
        foreach (var (rule, ports) in new[] { ("V1", "TCP 22"), ("V1", "TCP 3389"), ("V2", "every TCP port") })
            Assert.Equal("NotChecked: the public IP did not return the IP configuration it is attached to, so the attachment is known from the network interface only and nothing is said about the NSG settings " +
                "(network interface NSG: rule \"deny-everything\" denies it)", Net.Line(report, rule, ports));
        // It also keeps a deny on another network interface from being "no allow".
        var two = Check(new([State(1, 1, false), State(7, 2, false)]), "a deny and one way");
        Assert.DoesNotContain("show no allow", Sec.Text(two) + SecurityOutput.Json(two));
    }

    [Fact]
    public void AllowsAndWhatNeedsConfirmationAndNoNsgStayWhileSomethingElseIsMissing()
    {
        // nic-1 allows, nic-2 has no NSG at all, nic-3 allows part of the ports, nic-4 denies, and the public IP row of nic-5 is missing.
        var report = Check(new([State(0, 1, false), State(4, 2, false), State(2, 3, true), State(1, 4, false), State(5, 5, false)]), "mixed");
        Assert.StartsWith("NSG settings allow any Internet source", Net.Line(report, "V2", "\"nic-1\""));
        Assert.StartsWith("no NSG at the subnet and none at the network interface", Net.Line(report, "V2", "\"nic-2\""));
        Assert.StartsWith("NSG settings need confirmation", Net.Line(report, "V2", "\"nic-3\""));
        Assert.StartsWith("NotChecked: the read was not whole", Net.Line(report, "V2", "\"nic-4\""));
        // What is only not decided is not something missing: a deny beside it is still "no allow".
        var undecided = Check(new([State(1, 1, false), State(3, 2, false)]), "a deny and the default rules");
        Assert.StartsWith("NSG settings show no allow", Net.Line(undecided, "V2", "\"nic-1\""));
    }

    [Fact]
    public void ADenyIsNotNoAllowWhileTheSubnetOrTheAddressOfAnotherIpConfigurationIsMissing()
    {
        const string NotConcluded = "NotChecked: the read was not whole, so nothing is concluded for this entry (network interface NSG: rule \"deny-everything\" denies it)";
        // nic-1 denies and was read whole. nic-2 is in a subnet that the virtual network did not return.
        var subnet = new Net.Scene();
        // nic-1 denies and was read whole. The IP configuration of nic-2 came back without its IP version, or without its address.
        var version = new Net.Scene();
        var address = new Net.Scene();
        foreach (var (scene, second) in new[]
        {
            (subnet, new Net.Ip(Address: "10.0.0.5", Subnet: $"{Net.Vnet}/subnets/other", PublicIp: Net.Pip(2))),
            (version, new Net.Ip(Version: null, Address: "10.0.0.5", PublicIp: Net.Pip(2))),
            (address, new Net.Ip(Address: null, PublicIp: Net.Pip(2)))
        })
        {
            scene.Own.AddRange(Net.VmRows([Net.Nic(1), Net.Nic(2)]));
            scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
            foreach (var (n, ip) in new[] { (1, new Net.Ip(PublicIp: Net.Pip(1))), (2, second) })
            {
                scene.Nics.AddRange(Net.NicRows(Net.Nic(n), false, NsgOf(n), ip));
                scene.Related.Add(Net.PipRow(Net.Pip(n), "Standard", Config(n, "ipconfig1")));
                scene.Related.AddRange(Net.NsgRows(NsgOf(n), Net.DenyAll(100)));
            }
            var report = scene.Report();
            Assert.DoesNotContain("show no allow", Sec.Text(report) + SecurityOutput.Json(report));
            foreach (var rule in new[] { "V1", "V2" })
            {
                Assert.All(Net.Fields(report, rule).Where(f => f.Field.Contains("\"nic-1\"", StringComparison.Ordinal) && AnEntry().IsMatch(f.Field)), f => Assert.Equal(NotConcluded, f.Value));
                Assert.StartsWith("NotChecked:", Net.Where(report, rule));
                Assert.Empty(Of(Json(report), "checkedNoneFound", rule));
            }
        }
        Assert.StartsWith("NotChecked: not returned or not usable: the subnet in the virtual network's own list", Net.Line(subnet.Report(), "V2", "\"nic-2\""));
        Assert.StartsWith("NSG settings not decided (azops can't read the IP version or the private address of the IP configuration)", Net.Line(version.Report(), "V2", "\"nic-2\""));
    }

    // ---- 2. more network interfaces than one step takes ----

    [Fact]
    public void MoreNetworkInterfacesThanOneStepTakesAreEachCountedAsNotRead()
    {
        var report = Check(new([], ListOnly: 51), "51 network interfaces");
        foreach (var rule in new[] { "V1", "V2", "V4" })
        {
            Assert.Equal("NotChecked:NotRead", Net.Where(report, rule));
            Assert.Equal("51", Net.Line(report, rule, NotAsked));
            Assert.Equal("0", Net.Line(report, rule, "network interfaces that came back whole (count)"));
        }
        // The number of IP configurations and ports of what was not asked for is not known, and no number is made up for it.
        foreach (var rule in new[] { "V1", "V2" })
            Assert.Equal("not known", Net.Line(report, rule, Entries + " of what was not read"));
        // At the limit the step is sent.
        var fifty = new Spec([.. Enumerable.Range(1, 50).Select(n => new NicSpec(n, null, NsgIs.Ok, false, true, new IpSpec("ipconfig1", false, PipIs.None)))]);
        Assert.Equal("NoHit", Net.Where(Check(fifty, "50 network interfaces"), "V4"));
    }

    [Fact]
    public void TheOtherLimitsLeaveEveryEntryCounted()
    {
        // 26 network interfaces, each with its own public IP and its own NSG: 53 IDs with the virtual network, so the step is not sent.
        var scene = Build(new([.. Enumerable.Range(1, 26).Select(n => State(1, n, false))]));
        scene.Related.Clear();
        scene.Change.Remove(SourceKind.NetworkRelated);
        var report = scene.Report();
        foreach (var (rule, entries) in new[] { ("V1", "52"), ("V2", "26") })
        {
            Assert.Equal("NotChecked:NotRead", Net.Where(report, rule));
            Assert.Equal(entries, Net.Line(report, rule, Entries + " (count)"));
            Assert.Equal(entries, Net.Line(report, rule, Entries + " not checked (count)"));
            Assert.Equal("53", Net.Line(report, rule, "virtual networks, public IPs, and NSGs not read because there are more than 50 (count)"));
        }
        Assert.Equal("NoHit", Net.Where(report, "V4"));
        // An NSG that came back with fewer rules than it has (a list over the limit of rows) leaves its entries not checked, and they are counted.
        var cut = Build(new([State(1, 1, false)]));
        cut.Related.RemoveAll(r => r.Contains("nsg-nic-1", StringComparison.Ordinal));
        cut.Related.AddRange(Net.NsgRows(NsgOf(1), 401, Net.DenyAll(100)));
        var short1 = cut.Report();
        Assert.Equal("1", Net.Line(short1, "V2", Entries + " not checked (count)"));
        Assert.Equal("1", Net.Line(short1, "V2", Entries + " (count)"));
        Assert.DoesNotContain("show no allow", Sec.Text(short1));
        // One network interface with 51 IP configurations in 51 subnets, each subnet with its own NSG: the step for those NSGs is not sent.
        var many = new Net.Scene();
        many.Own.AddRange(Net.VmRows([Net.Nic(1)]));
        string Sub(int i) => $"{Net.Vnet}/subnets/subnet-{i}";
        string SubNsg(int i) => $"{Net.Rg}/Microsoft.Network/networkSecurityGroups/nsg-subnet-{i}";
        many.Nics.AddRange(Net.NicRows(Net.Nic(1), false, null, [.. Enumerable.Range(1, 51).Select(i => new Net.Ip($"ipconfig{i}", Address: $"10.0.{i}.4", Subnet: Sub(i), PublicIp: i == 1 ? Net.Pip(1) : null))]));
        many.Related.AddRange(Net.VnetRows(Net.Vnet, [.. Enumerable.Range(1, 51).Select(i => (Sub(i), (string?)SubNsg(i)))]));
        many.Related.Add(Net.PipRow(Net.Pip(1), "Standard", Config(1, "ipconfig1")));
        var subnets = many.Report();
        Assert.Equal("NotChecked:NotRead", Net.Where(subnets, "V2"));
        Assert.Equal("1", Net.Line(subnets, "V2", Entries + " (count)"));
        Assert.Equal("1", Net.Line(subnets, "V2", Entries + " not checked (count)"));
        Assert.Equal("51", Net.Line(subnets, "V2", "NSGs of subnets not read because there are more than 50 (count)"));
    }

    // ---- 3. the generator: what is expected comes from the spec ----

    private static Spec Random(int seed)
    {
        var random = new Random(seed);
        // Now and then: more network interfaces than one step takes.
        if (random.Next(40) == 0)
            return new([], ListOnly: random.Next(51, 56));
        int? Set() => random.Next(Sets.Length + 2) is var s && s >= Sets.Length ? null : s;
        var subnetRules = random.Next(3) == 0 ? Set() : null;
        var subnet = random.Next(10) switch { 0 => SubnetIs.NsgRowMissing, 1 => SubnetIs.SubnetMissing, 2 => SubnetIs.VnetMissing, _ => SubnetIs.Ok };
        var nics = Enumerable.Range(1, random.Next(1, 4)).Select(n => new NicSpec(n, Set(), random.Next(10) switch { 0 => NsgIs.RowMissing, 1 => NsgIs.NoList, _ => NsgIs.Ok },
            random.Next(6) switch { 0 => true, 1 => null, 2 => "yes", _ => false }, random.Next(8) != 0,
            [.. Enumerable.Range(1, random.Next(1, 3)).Select(i => new IpSpec($"ipconfig{i}", random.Next(4) == 0,
                random.Next(12) switch { 0 or 1 => PipIs.None, 2 => PipIs.RowMissing, 3 => PipIs.OneWay, 4 => PipIs.Differs, _ => PipIs.Ok }))])).ToArray();
        return new(nics, subnetRules, subnet, random.Next(12) == 0);
    }

    [Fact]
    public void EveryCombinationGivesTheEntriesAndTheResultsThatTheModelExpects()
    {
        var kinds = new HashSet<char>();
        var gaps = new HashSet<string>(StringComparer.Ordinal);
        for (var seed = 1; seed <= 600; seed++)
        {
            var spec = Random(seed);
            var report = Check(spec, $"seed {seed}");
            foreach (var (_, ports) in Checks)
                kinds.UnionWith(Expected(spec, ports, out _).Values);
            var pips = spec.Nics.Where(n => n.Returned).SelectMany(n => n.Ips.Select(ip => (Nic: n, Ip: ip))).Where(u => u.Ip.Pip != PipIs.None).ToArray();
            foreach (var gap in new[]
            {
                (Name: "public IP row", Is: pips.Any(u => u.Ip.Pip == PipIs.RowMissing)), (Name: "one way", Is: pips.Any(u => u.Ip.Pip == PipIs.OneWay)),
                (Name: "differs", Is: pips.Any(u => u.Ip.Pip == PipIs.Differs)), (Name: "NSG row", Is: pips.Any(u => u.Nic.Rules is not null && u.Nic.Nsg == NsgIs.RowMissing)),
                (Name: "NSG list", Is: pips.Any(u => u.Nic.Rules is not null && u.Nic.Nsg == NsgIs.NoList)),
                (Name: "subnet NSG row", Is: pips.Length > 0 && spec.Subnet == SubnetIs.NsgRowMissing && spec.SubnetRules is not null),
                (Name: "subnet", Is: pips.Length > 0 && spec.Subnet == SubnetIs.SubnetMissing), (Name: "virtual network", Is: pips.Length > 0 && spec.Subnet == SubnetIs.VnetMissing),
                (Name: "network interface", Is: spec.Nics.Any(n => !n.Returned)), (Name: "over the limit", Is: spec.ListOnly > 0), (Name: "stranger", Is: spec.Stranger)
            })
                if (gap.Is)
                    gaps.Add(gap.Name);
            // The order of the rows changes nothing.
            if (seed % 5 == 0)
            {
                var scene = Build(spec);
                foreach (var rows in new[] { scene.Own, scene.Nics, scene.Related, scene.SubnetNsgs })
                    rows.Reverse();
                Assert.True(Sec.Text(report) == Sec.Text(scene.Report()), $"seed {seed}: the order of the rows changed the report");
            }
        }
        // The seeds reach every result and every kind of gap.
        Assert.Equal("ACDNU", string.Concat(kinds.Order()));
        Assert.Equal(11, gaps.Count);
    }
}
