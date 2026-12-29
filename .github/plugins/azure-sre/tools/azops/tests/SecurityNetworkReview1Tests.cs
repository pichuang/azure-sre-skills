using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzOps.Tests;

// The cases of the first review of the network checks: nothing that was read is left out without a count; a row that
// does not belong to the resource it came with supports no statement; every kind of allow that was read is kept; and
// a public IP and an IP configuration have to name each other. All data is synthetic.
public class SecurityNetworkReview1Tests
{
    private const string Allowed = "NSG settings allow any Internet source";
    private const string NoAllow = "NSG settings show no allow for any Internet source";
    private const string Confirm = "NSG settings need confirmation";
    private const string PartOfPortsName = "An NSG rule allows any Internet source to part of the TCP ports";
    private const string OneWay = " The public IP did not return the IP configuration it is attached to, so the attachment is known from the network interface only.";
    private const string Differs = "NotChecked: the attachment of the public IP does not agree: the network interface and the public IP name different IP configurations";
    private const string Shared = "NotChecked: the attachment of the public IP does not agree: more than one IP configuration names this public IP";
    private const string NotBoth = "NotChecked: the public IP did not return the IP configuration it is attached to, so the attachment is known from the network interface only and nothing is said about the NSG settings";
    private const string NeedCount = "IP configuration and port entries that need confirmation (count)";
    private const string UnreadCount = "IP configuration and port entries not checked (count)";
    private const string UndecidedCount = "IP configuration and port entries not decided (count)";
    private const string AllowCount = "IP configuration and port entries where NSG settings allow (count)";

    private static Dictionary<string, object?>[] Rules(params Dictionary<string, object?>[] rules) => rules;
    private static JsonElement Json(SecurityReport report) => JsonDocument.Parse(SecurityOutput.Json(report)).RootElement;
    private static string Config(int nic, string name = "ipconfig1") => $"{Net.Nic(nic)}/ipConfigurations/{name}";

    private static (string Field, string Value)[] JsonFields(JsonElement item) =>
        [.. item.GetProperty("fields").EnumerateArray().Select(f => (f.GetProperty("field").GetString()!, f.GetProperty("value").GetString()!))];

    private static JsonElement Finding(SecurityReport report, string rule) =>
        Json(report).GetProperty("findings").EnumerateArray().Single(f => f.GetProperty("rule").GetProperty("id").GetString() == rule).GetProperty("evidence")[0];

    private static JsonElement NotChecked(SecurityReport report, string rule) =>
        Json(report).GetProperty("notChecked").EnumerateArray().Single(n => n.TryGetProperty("rule", out var r) && r.GetProperty("id").GetString() == rule);

    /// <summary>A machine with several network interfaces, one IP configuration with a public IP each, all with one NSG at the network interface.</summary>
    private static Net.Scene Machine(int nics, object? forwarding, params Dictionary<string, object?>[] rules)
    {
        var scene = new Net.Scene();
        scene.Own.AddRange(Net.VmRows([.. Enumerable.Range(1, nics).Select(Net.Nic)]));
        foreach (var n in Enumerable.Range(1, nics))
        {
            scene.Nics.AddRange(Net.NicRows(Net.Nic(n), forwarding, Net.NicNsg, new Net.Ip(Address: $"10.0.0.{n + 3}", PublicIp: Net.Pip(n))));
            scene.Related.Add(Net.PipRow(Net.Pip(n), "Standard", Config(n)));
        }
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
        scene.Related.AddRange(Net.NsgRows(Net.NicNsg, rules));
        return scene;
    }

    // ---- 1. nothing is left out without a count ----

    [Fact]
    public void IpForwardingKeepsEveryNetworkInterfaceInTheJsonAndTheTextSaysHowManyItLeavesOut()
    {
        var report = Machine(13, true, Net.DenyAll(100)).Report();
        Assert.Equal("Hit", Net.Where(report, "V4"));
        var fields = JsonFields(Finding(report, "V4"));
        Assert.Equal(13, fields.Count(f => f.Field.EndsWith(": enableIPForwarding", StringComparison.Ordinal) && f.Value == "true"));
        Assert.Contains(("network interfaces with enableIPForwarding = true (count)", "13"), fields);
        var line = Sec.Text(report).Split('\n').Single(l => l.Contains(": enableIPForwarding = true", StringComparison.Ordinal));
        Assert.Equal(12, Regex.Count(line, ": enableIPForwarding = true"));
        Assert.Contains("network interfaces with enableIPForwarding = true (count) = 13", line);
        Assert.Contains("not listed in the text: IP forwarding on (entries not listed of all) = 1 of 13", line);
        // Twelve are all listed, and nothing is said to be left out.
        Assert.DoesNotContain("not listed in the text", Sec.Text(Machine(12, true, Net.DenyAll(100)).Report()));
    }

    [Theory]
    [InlineData(null, "network interfaces whose enableIPForwarding was not returned (count)")]
    [InlineData("yes", "network interfaces whose enableIPForwarding has a value azops does not recognize (count)")]
    public void AHitOnIpForwardingAlsoSaysHowManyNetworkInterfacesCouldNotBeJudgedAndWhy(object? other, string counted)
    {
        var scene = new Net.Scene();
        scene.Own.AddRange(Net.VmRows([Net.Nic(1), Net.Nic(2)]));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), true, null, new Net.Ip()));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(2), other, null, new Net.Ip(Address: "10.0.0.5")));
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
        var report = scene.Report();
        // The hit stays.
        Assert.Equal("Hit", Net.Where(report, "V4"));
        Assert.Equal("1", Net.Line(report, "V4", counted));
        Assert.Equal("1", Net.Line(report, "V4", "network interfaces with enableIPForwarding = true (count)"));
        Assert.Equal(NotCheckedWhy.FieldUnknown, report.Findings.Single(f => f.Rule?.Id == "V4").Evidence[0].Gap);
        Assert.Contains(counted + " = 1", Sec.Text(report));
        // Without a hit the same count is given under Not checked.
        scene.Nics.RemoveRange(0, 1);
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), false, null, new Net.Ip()));
        Assert.Equal("NotChecked:FieldUnknown", Net.Where(scene.Report(), "V4"));
        Assert.Equal("1", Net.Line(scene.Report(), "V4", counted));
    }

    [Fact]
    public void TheTextSaysForEachKindOfLineHowManyEntriesItLeavesOutOfHowMany()
    {
        // Thirteen network interfaces that allow 22 and 3389: 26 hits, 12 printed.
        var hits = Machine(13, false, Net.Allow("22,3389", name: "manage")).Report();
        var v1 = Sec.Text(hits).Split('\n').Single(l => l.Contains("TCP 3389 = " + Allowed, StringComparison.Ordinal));
        Assert.Equal(12, Regex.Count(v1, "= " + Allowed));
        Assert.Contains("not listed in the text: NSG settings allow (entries not listed of all) = 14 of 26", v1);
        Assert.Equal(26, JsonFields(Finding(hits, "V1")).Count(f => f.Value.StartsWith(Allowed, StringComparison.Ordinal)));
        // Hits are printed first. What is left out after them is counted under its own kind, in entries and not in lines.
        var scene = Machine(13, false, Net.Allow("3389", name: "rdp"));
        var mixed = Sec.Text(scene.Report()).Split('\n').Single(l => l.Contains("TCP 3389 = " + Allowed, StringComparison.Ordinal));
        Assert.Equal(12, Regex.Count(mixed, "= " + Allowed));
        Assert.Contains("not listed in the text: NSG settings allow (entries not listed of all) = 1 of 13", mixed);
        // Port 22 is not decided: it is under Not checked, as one line for the thirteen, and not in the hit.
        Assert.DoesNotContain("TCP 22", mixed);
        Assert.Contains("13 IP configurations on 13 network interfaces, TCP 22 = NSG settings not decided", Sec.Text(scene.Report()));
        Assert.DoesNotContain("more lines like these", mixed);
    }

    [Fact]
    public void AHitOnAnNsgAlsoSaysWhatWasNotChecked()
    {
        // nic-1 allows; the public IP of nic-2 did not come back, and nic-3 has a public IP reference azops can't read.
        var scene = Machine(2, false, Net.Allow("3389", name: "rdp"));
        scene.Related.RemoveAll(r => r.Contains("pip-2", StringComparison.Ordinal));
        scene.Own.Clear();
        scene.Own.AddRange(Net.VmRows([Net.Nic(1), Net.Nic(2), Net.Nic(3)]));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(3), false, null, new Net.Ip(Address: "10.0.0.9", PublicIp: "not-an-id")));
        var report = scene.Report();
        Assert.Equal("Hit", Net.Where(report, "V1"));
        Assert.Equal(NotCheckedWhy.ScopePartial, report.Findings.Single(f => f.Rule?.Id == "V1").Evidence[0].Gap);
        Assert.Equal("1", Net.Line(report, "V1", AllowCount));
        // Port 22 of nic-1 is left to the default rules, and the two ports of nic-2 and of nic-3 were not checked.
        Assert.Equal("1", Net.Line(report, "V1", UndecidedCount));
        Assert.Equal("4", Net.Line(report, "V1", UnreadCount));
        Assert.Equal("6", Net.Line(report, "V1", "IP configuration and port entries (count)"));
        Assert.Equal("1", Net.Line(report, "V1", "IP configurations whose public IP reference azops can't read (count)"));
        Assert.Contains("NotChecked: not returned or not usable: the public IP address", Sec.Text(report));
    }

    [Fact]
    public void ThePartThatNeedsConfirmationAndThePartThatWasNotReadAreTwoItemsAndEachHasBothCounts()
    {
        // nic-1 was read whole and a rule allows some sources; the public IP of nic-2 did not come back.
        var scene = Machine(2, false, Net.Allow(source: "203.0.113.0/24", name: "office"), Net.DenyAll());
        scene.Related.RemoveAll(r => r.Contains("pip-2", StringComparison.Ordinal));
        var report = scene.Report();
        var finding = report.Findings.Single(f => f.Rule?.Id == "V1");
        Assert.Equal(EvidenceKind.SettingUnconfirmed, finding.Evidence[0].Kind);
        Assert.Equal(NotCheckedWhy.ScopePartial, finding.Evidence[0].Gap);
        var needs = JsonFields(Finding(report, "V1"));
        // One entry is one IP configuration and one set of ports: port 3389 of nic-1 needs confirmation, the two ports of nic-2 were not read.
        // Port 22 of nic-1 has a rule that denies it. With the public IP of nic-2 missing that is not "no allow": it is not checked, and the rule is named.
        Assert.Contains((NeedCount, "1"), needs);
        Assert.Contains((UnreadCount, "3"), needs);
        Assert.Contains(needs, f => f.Field.Contains("\"nic-1\"", StringComparison.Ordinal) && f.Value.StartsWith(Confirm, StringComparison.Ordinal));
        Assert.DoesNotContain(needs, f => f.Field.Contains("\"nic-2\"", StringComparison.Ordinal));
        var open = NotChecked(report, "V1");
        Assert.Equal("ScopePartial", open.GetProperty("why").GetString());
        var rest = JsonFields(open);
        Assert.Contains((NeedCount, "1"), rest);
        Assert.Contains((UnreadCount, "3"), rest);
        Assert.Contains(rest, f => f.Field.Contains("\"nic-2\"", StringComparison.Ordinal) && f.Value.StartsWith("NotChecked", StringComparison.Ordinal));
        var denied = Assert.Single(rest, f => f.Field.Contains("\"nic-1\"", StringComparison.Ordinal));
        Assert.EndsWith(", TCP 22", denied.Field);
        Assert.Equal("NotChecked: the read was not whole, so nothing is concluded for this entry (network interface NSG: rule \"deny-everything\" denies it)", denied.Value);
        Assert.DoesNotContain("show no allow", Sec.Text(report) + SecurityOutput.Json(report));
        // The first line counts the part that was not read.
        Assert.True(report.SettingsNotChecked >= 1);
        Assert.Contains("- Setting V1 ", Sec.Text(report));
        Assert.Contains("Setting check V1", Sec.Text(report));
        // One IP configuration that lacks a layer is still not checked, and nothing else.
        var one = Net.Vm(nic: Rules(Net.Allow(source: "203.0.113.0/24", name: "office")));
        one.Related.RemoveAll(r => r.Contains("pip-1", StringComparison.Ordinal));
        Assert.Equal("NotChecked:ScopePartial", Net.Where(one.Report(), "V1"));
        Assert.DoesNotContain(one.Report().Findings, f => f.Rule?.Id == "V1");
    }

    [Fact]
    public void ThePartThatNeedsConfirmationAndThePartThatIsNotDecidedAreTwoItems()
    {
        // nic-1 has an NSG where a rule allows some sources; nic-2 has an NSG that leaves it to the default rules.
        var scene = new Net.Scene();
        scene.Own.AddRange(Net.VmRows([Net.Nic(1), Net.Nic(2)]));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), false, Net.NicNsg, new Net.Ip(PublicIp: Net.Pip(1))));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(2), false, Net.SubnetNsg, new Net.Ip(Address: "10.0.0.5", PublicIp: Net.Pip(2))));
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
        scene.Related.AddRange([Net.PipRow(Net.Pip(1), "Standard", Config(1)), Net.PipRow(Net.Pip(2), "Standard", Config(2))]);
        scene.Related.AddRange(Net.NsgRows(Net.NicNsg, Net.Allow(source: "203.0.113.0/24", name: "office"), Net.DenyAll()));
        scene.Related.AddRange(Net.NsgRows(Net.SubnetNsg));
        var report = scene.Report();
        Assert.Equal(EvidenceKind.SettingUnconfirmed, report.Findings.Single(f => f.Rule?.Id == "V1").Evidence[0].Kind);
        Assert.Null(report.Findings.Single(f => f.Rule?.Id == "V1").Evidence[0].Gap);
        Assert.Equal("NotDecided", NotChecked(report, "V1").GetProperty("why").GetString());
        Assert.Contains((NeedCount, "1"), JsonFields(NotChecked(report, "V1")));
        Assert.Contains((UndecidedCount, "2"), JsonFields(Finding(report, "V1")));
    }

    // ---- 2. a row that does not belong supports nothing ----

    [Theory]
    [InlineData(99)]
    [InlineData(4097)]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(65000)]
    public void ARuleWithAPriorityOutsideTheRangeOfCustomRulesSupportsNeitherADenyNorAnAllow(int priority)
    {
        const string why = "NotChecked: not returned or not usable: an NSG with a row that is not one of its own rules, or a rule whose priority is outside 100 to 4096";
        // The deny would hide the allow that follows it.
        var deny = Net.Vm(nic: Rules(Net.Rule("first", priority, "Deny", "*", protocol: "*"), Net.Allow("*", priority: 200))).Report();
        Assert.Equal(("NotChecked:ScopePartial", "NotChecked:ScopePartial"), (Net.Where(deny, "V1"), Net.Where(deny, "V2")));
        Assert.Equal(why, Net.Line(deny, "V1", "TCP 3389"));
        Assert.DoesNotContain(NoAllow, Sec.Text(deny));
        // The allow is no hit either.
        var allow = Net.Vm(nic: Rules(Net.Rule("first", priority, "Allow", "*"), Net.DenyAll(200))).Report();
        Assert.Equal(("NotChecked:ScopePartial", "NotChecked:ScopePartial"), (Net.Where(allow, "V1"), Net.Where(allow, "V2")));
        Assert.DoesNotContain("= " + Allowed, Sec.Text(allow));
        // An outbound rule is a custom rule too.
        var outbound = Net.Vm(nic: Rules(Net.Rule("out", priority, "Allow", "*", direction: "Outbound"), Net.DenyAll(200))).Report();
        Assert.Equal("NotChecked:ScopePartial", Net.Where(outbound, "V1"));
        // A number that is not a whole number is not a priority either.
        var fraction = Net.Vm(nic: Rules(Net.Rule("first", 100, "Deny", "*", protocol: "*", set: ("rulePriority", 100.5)), Net.Allow("*", priority: 200))).Report();
        Assert.Equal("NotChecked:ScopePartial", Net.Where(fraction, "V1"));
    }

    [Theory]
    [InlineData(100, "NoHit")]
    [InlineData(4096, "NoHit")]
    public void TheEndsOfTheRangeOfPrioritiesAreRead(int priority, string where) =>
        Assert.Equal(where, Net.Where(Net.Vm(nic: Rules(Net.DenyAll(priority))).Report(), "V1"));

    public static TheoryData<string, object?> RuleIdentity => new()
    {
        // The ID is that of a rule of another NSG.
        { "itemId", $"{Net.SubnetNsg}/securityRules/only" },
        // The ID is that of the NSG itself, or of something that is not a rule.
        { "itemId", Net.NicNsg },
        { "itemId", $"{Net.NicNsg}/defaultSecurityRules/only" },
        { "itemId", $"{Net.NicNsg}/securityRules/another" },
        { "itemId", $"{Net.NicNsg}/securityRules/only/more" },
        { "itemId", null },
        { "itemId", 7 },
        { "itemType", "Microsoft.Network/networkSecurityGroups/defaultSecurityRules" },
        { "itemType", null },
        { "itemName", "another" },
        { "itemName", null },
        // The name that is printed is not the name the ID holds.
        { "ruleName", "another" }
    };

    [Theory]
    [MemberData(nameof(RuleIdentity))]
    public void ARowThatIsNotARuleOfTheNsgItCameWithSupportsNeitherADenyNorAnAllow(string field, object? value)
    {
        foreach (var access in new[] { "Deny", "Allow" })
        {
            var scene = Net.Vm(nic: Rules(Net.Rule("only", 100, access, "*", protocol: "*")));
            scene.Related.RemoveAll(r => r.Contains("nsg-nic", StringComparison.Ordinal));
            scene.Related.AddRange(Net.NsgRows(Net.NicNsg, Net.Rule("only", 100, access, "*", protocol: "*")).Select(r => Net.With(r, (field, value))));
            var report = scene.Report();
            Assert.Equal(("NotChecked:ScopePartial", "NotChecked:ScopePartial"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
            Assert.StartsWith("NotChecked: not returned or not usable: an NSG with a row that is not one of its own rules", Net.Line(report, "V1", "TCP 3389"));
            Assert.DoesNotContain(NoAllow, Sec.Text(report));
            Assert.DoesNotContain("= " + Allowed, Sec.Text(report));
        }
        // The ID and the type are compared without regard to case.
        var same = Net.Vm(nic: Rules(Net.DenyAll(100)));
        for (var i = 0; i < same.Related.Count; i++)
            if (same.Related[i].Contains("nsg-nic", StringComparison.Ordinal))
                same.Related[i] = Net.With(same.Related[i], ("itemId", $"{Net.NicNsg}/securityRules/deny-everything".ToUpperInvariant()), ("itemType", Net.RuleType.ToLowerInvariant()));
        Assert.Equal("NoHit", Net.Where(same.Report(), "V1"));
    }

    [Fact]
    public void AnNsgWithoutItsListOfRulesIsNotAnNsgWithAnEmptyList()
    {
        // The subnet layer allows. With an empty list at the network interface the default rules are next there, and the allow is something that was read.
        var empty = Net.Vm(subnet: Rules(Net.Allow("*", name: "open")), nic: Rules()).Report();
        Assert.Equal("Unconfirmed", Net.Where(empty, "V1"));
        // Without the list nothing is known about that layer: not checked, whatever the other layer says.
        foreach (var subnet in new[] { Rules(Net.Allow("*", name: "open")), Rules(Net.DenyAll(100)) })
        {
            var scene = Net.Vm(subnet: subnet, nic: Rules());
            scene.Related.RemoveAll(r => r.Contains("nsg-nic", StringComparison.Ordinal));
            scene.Related.Add(Net.NsgWithoutList(Net.NicNsg));
            var report = scene.Report();
            Assert.Equal(("NotChecked:ScopePartial", "NotChecked:ScopePartial"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
            Assert.StartsWith("NotChecked: not returned or not usable: an NSG whose own list of rules was not returned; subnet NSG: rule \"", Net.Line(report, "V1", "TCP 3389"));
            Assert.DoesNotContain(report.Findings, f => f.Rule?.Id is "V1" or "V2");
        }
        // The same at the subnet layer, and alone.
        var alone = Net.Vm(subnet: Rules());
        alone.SubnetNsgs.Clear();
        alone.SubnetNsgs.Add(Net.NsgWithoutList(Net.SubnetNsg));
        Assert.Equal("NotChecked:ScopePartial", Net.Where(alone.Report(), "V1"));
        Assert.Equal("NotChecked:NotDecided", Net.Where(Net.Vm(subnet: Rules()).Report(), "V1"));
    }

    public static TheoryData<string, object?> SubnetIdentity => new()
    {
        { "itemType", "Microsoft.Network/virtualNetworks/virtualNetworkPeerings" },
        { "itemType", null },
        { "itemName", "another" },
        { "itemName", null }
    };

    [Theory]
    [MemberData(nameof(SubnetIdentity))]
    public void ARowThatIsNotASubnetOfTheVirtualNetworkItCameWithGivesNoNsgAndNoAbsenceOfOne(string field, object? value)
    {
        // The subnet's row says "no NSG", and the network interface has none: read as it is, that would be "no NSG filters it".
        var scene = Net.Vm();
        Assert.Equal("Unconfirmed", Net.Where(scene.Report(), "V1"));
        for (var i = 0; i < scene.Related.Count; i++)
            if (scene.Related[i].Contains(Net.VnetType, StringComparison.Ordinal))
                scene.Related[i] = Net.With(scene.Related[i], (field, value));
        var report = scene.Report();
        Assert.Equal(("NotChecked:ScopePartial", "NotChecked:ScopePartial"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
        Assert.DoesNotContain("no NSG at the subnet", Sec.Text(report));
    }

    [Fact]
    public void AVirtualNetworkWithoutItsListOfSubnetsOrWithASubnetOfAnotherVirtualNetworkIsNotRead()
    {
        var none = Net.Vm();
        none.Related.RemoveAll(r => r.Contains(Net.VnetType, StringComparison.Ordinal));
        none.Related.Add(Net.With(Net.VnetRows(Net.Vnet)[0], ("itemCount", null)));
        Assert.Equal("NotChecked:ScopePartial", Net.Where(none.Report(), "V1"));
        // A second row whose ID is a subnet of another virtual network: the list is not this virtual network's.
        var stranger = Net.Vm();
        stranger.Related.RemoveAll(r => r.Contains(Net.VnetType, StringComparison.Ordinal));
        stranger.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null), ($"{Net.Rg}/Microsoft.Network/virtualNetworks/vnet-other/subnets/default", null)));
        Assert.Equal("NotChecked:ScopePartial", Net.Where(stranger.Report(), "V1"));
        Assert.DoesNotContain("no NSG at the subnet", Sec.Text(stranger.Report()));
    }

    public static TheoryData<string, object?> ConfigurationIdentity => new()
    {
        { "ipConfigurationId", $"{Net.Nic(2)}/ipConfigurations/ipconfig1" },
        { "ipConfigurationId", $"{Net.Nic(1)}/ipConfigurations/another" },
        { "ipConfigurationId", Net.Nic(1) },
        { "ipConfigurationId", null },
        { "itemType", "Microsoft.Network/networkInterfaces/tapConfigurations" },
        { "itemType", null }
    };

    [Theory]
    [MemberData(nameof(ConfigurationIdentity))]
    public void ARowThatIsNotAnIpConfigurationOfTheNetworkInterfaceItCameWithIsNotUsed(string field, object? value)
    {
        foreach (var rule in new[] { Net.Allow("*"), Net.DenyAll(100) })
        {
            var scene = Net.Vm(nic: Rules(rule), forwarding: true);
            for (var i = 0; i < scene.Nics.Count; i++)
                scene.Nics[i] = Net.With(scene.Nics[i], (field, value));
            var report = scene.Report();
            // The reason is that a row is not this resource's, not that a page is missing.
            Assert.Equal(("NotChecked:NotThisResource", "NotChecked:NotThisResource"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
            // The network interface is not whole, so its IP forwarding is not a hit and not "none".
            Assert.StartsWith("NotChecked:", Net.Where(report, "V4"));
            Assert.DoesNotContain(NoAllow, Sec.Text(report));
            Assert.DoesNotContain("= " + Allowed, Sec.Text(report));
        }
    }

    // ---- 3. every kind of allow that was read is kept ----

    [Fact]
    public void AnAllowForSomeSourcesDoesNotHideALaterAllowForAnyInternetSource()
    {
        var limited = Net.Allow("80", "203.0.113.0/24", 100, "office-web");
        var any = Net.Allow("443", "*", 110, "any-443");
        var report = Net.Vm(nic: Rules(limited, any, Net.DenyAll())).Report();
        Assert.Equal("Unconfirmed", Net.Where(report, "V2"));
        Assert.Equal(PartOfPortsName, report.Findings.Single(f => f.Rule?.Id == "V2").Rule!.Name);
        Assert.Equal(Confirm + " (network interface NSG: rule \"any-443\" allows any Internet source and covers only part of the TCP ports; " +
            "1 more rule allows some source addresses; subnet: no NSG)", Net.Line(report, "V2", "every TCP port"));
        // The order of the two rules changes nothing.
        var swapped = Net.Vm(nic: Rules(Net.Allow("443", "*", 100, "any-443"), Net.Allow("80", "203.0.113.0/24", 110, "office-web"), Net.DenyAll())).Report();
        Assert.Equal(Net.Line(report, "V2", "every TCP port"), Net.Line(swapped, "V2", "every TCP port"));
        // Without a rule that ends the walk it is the same.
        Assert.Equal(Net.Line(report, "V2", "every TCP port"), Net.Line(Net.Vm(nic: Rules(limited, any)).Report(), "V2", "every TCP port"));
    }

    [Fact]
    public void EveryKindOfAllowThatWasReadIsCounted()
    {
        var report = Net.Vm(nic: Rules(Net.Allow("80", "203.0.113.0/24", 100, "office-web"), Net.Allow("22", "198.51.100.0/24", 110, "office-ssh"),
            Net.Allow("443", "*", 120, "any-443"), Net.Allow("8443", "*", 130, "any-8443"), Net.Allow("9000", "Storage", 140, "tagged"), Net.DenyAll())).Report();
        Assert.Equal(PartOfPortsName, report.Findings.Single(f => f.Rule?.Id == "V2").Rule!.Name);
        Assert.Equal(Confirm + " (network interface NSG: rule \"any-443\" allows any Internet source and covers only part of the TCP ports; " +
            "1 more rule allows any Internet source to part of the TCP ports; 2 more rules allow some source addresses; " +
            "1 more rule allows a service tag azops does not resolve; subnet: no NSG)", Net.Line(report, "V2", "every TCP port"));
        // Only allows for some sources: the name of the check stays, the first rule is named and the rest are counted.
        var sources = Net.Vm(nic: Rules(Net.Allow("80", "203.0.113.0/24", 100, "office-web"), Net.Allow("22", "198.51.100.0/24", 110, "office-ssh"), Net.DenyAll())).Report();
        Assert.NotEqual(PartOfPortsName, sources.Findings.Single(f => f.Rule?.Id == "V2").Rule!.Name);
        Assert.Equal(Confirm + " (network interface NSG: rule \"office-web\" allows some source addresses; 1 more rule allows some source addresses; subnet: no NSG)",
            Net.Line(sources, "V2", "every TCP port"));
        // V1 asks about one port at a time: the rule for 22 is the one that is named there.
        Assert.Equal(Confirm + " (network interface NSG: rule \"office-ssh\" allows some source addresses; subnet: no NSG)", Net.Line(sources, "V1", "TCP 22"));
    }

    [Fact]
    public void ADenyOfPartBeforeAFullAllowKeepsTheAllowsForPartThatWereRead()
    {
        var report = Net.Vm(nic: Rules(Net.Allow("80", "203.0.113.0/24", 100, "office-web"), Net.Rule("no-ssh", 110, "Deny", "22"), Net.Allow("*", "*", 120, "open"))).Report();
        Assert.Equal(Confirm + " (network interface NSG: rule \"no-ssh\" denies part of it before rule \"open\", which allows all of it; 1 more rule allows some source addresses; subnet: no NSG)",
            Net.Line(report, "V2", "every TCP port"));
    }

    // ---- 4. a public IP and an IP configuration name each other ----

    private static Net.Scene OnPublicIp(string? attached, params Dictionary<string, object?>[] nic)
    {
        var scene = new Net.Scene { Id = Net.Pip(1), Type = Net.PublicIpType };
        scene.Own.Add(Net.PipRow(Net.Pip(1), "Standard", attached));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), false, Net.NicNsg, new Net.Ip(PublicIp: Net.Pip(1)), new Net.Ip("different-config", Address: "10.0.0.5")));
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
        scene.Related.Add(Net.PipRow(Net.Pip(1), "Standard", attached));
        scene.Related.AddRange(Net.NsgRows(Net.NicNsg, nic));
        return scene;
    }

    [Fact]
    public void APublicIpThatNamesAnotherIpConfigurationOfTheNetworkInterfaceIsNotJudgedOnTheOneThatNamesIt()
    {
        foreach (var rule in new[] { Net.Allow("*"), Net.DenyAll(100), Net.Allow("80", "203.0.113.0/24") })
        {
            var report = OnPublicIp(Config(1, "different-config"), rule).Report();
            Assert.Equal(("NotChecked:ScopePartial", "NotChecked:ScopePartial"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
            Assert.Equal(Differs, Net.Line(report, "V1", "TCP 3389"));
            Assert.DoesNotContain(report.Findings, f => f.Rule?.Id is "V1" or "V2");
            // No ID of an IP configuration is printed.
            Assert.DoesNotContain("/ipConfigurations/", Sec.Text(report) + SecurityOutput.Json(report), StringComparison.OrdinalIgnoreCase);
        }
        // When both name each other it is judged, whatever the case of the ID.
        Assert.Equal("Hit", Net.Where(OnPublicIp(Config(1).ToUpperInvariant(), Net.Allow("*")).Report(), "V1"));
        Assert.Equal("NoHit", Net.Where(OnPublicIp(Config(1), Net.DenyAll(100)).Report(), "V1"));
    }

    [Fact]
    public void TheTwoCopiesOfAPublicIpHaveToNameTheSameIpConfiguration()
    {
        // The copy that was asked about names ipconfig1; the copy that came with the related resources names another.
        var scene = OnPublicIp(Config(1), Net.Allow("*"));
        scene.Related.RemoveAll(r => r.Contains("pip-1", StringComparison.Ordinal));
        scene.Related.Add(Net.PipRow(Net.Pip(1), "Standard", Config(1, "different-config")));
        var report = scene.Report();
        Assert.StartsWith("NotChecked:", Net.Where(report, "V1"));
        Assert.DoesNotContain("= " + Allowed, Sec.Text(report));
        // The other way round: the copy that was asked about names another IP configuration of the same network interface.
        var other = OnPublicIp(Config(1, "different-config"), Net.Allow("*"));
        other.Related.RemoveAll(r => r.Contains("pip-1", StringComparison.Ordinal));
        other.Related.Add(Net.PipRow(Net.Pip(1), "Standard", Config(1)));
        Assert.Equal("NotChecked:ScopePartial", Net.Where(other.Report(), "V1"));
        Assert.Equal(Differs, Net.Line(other.Report(), "V1", "TCP 3389"));
    }

    [Theory]
    [InlineData("other-config")]
    [InlineData("other-nic")]
    [InlineData("front-end")]
    [InlineData("not-an-id")]
    public void AMachineIsNotJudgedOnAnIpConfigurationThatThePublicIpDoesNotName(string kind)
    {
        var reverse = kind switch
        {
            "other-config" => Config(1, "another"), "other-nic" => Config(2),
            "front-end" => $"{Net.Rg}/Microsoft.Network/loadBalancers/lb-example/frontendIPConfigurations/front", _ => "somewhere"
        };
        foreach (var rule in new[] { Net.Allow("*"), Net.DenyAll(100), Net.Allow("80", "203.0.113.0/24") })
        {
            var scene = Net.Vm(nic: Rules(rule));
            scene.Related.RemoveAll(r => r.Contains("pip-1", StringComparison.Ordinal));
            scene.Related.Add(Net.PipRow(Net.Pip(1), "Standard", reverse));
            var report = scene.Report();
            Assert.Equal(("NotChecked:ScopePartial", "NotChecked:ScopePartial"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
            Assert.Equal(Differs, Net.Line(report, "V2", "every TCP port"));
            Assert.DoesNotContain(NoAllow, Sec.Text(report));
            Assert.DoesNotContain("= " + Allowed, Sec.Text(report));
            Assert.DoesNotContain("/ipConfigurations/", Sec.Text(report) + SecurityOutput.Json(report), StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("loadBalancers", Sec.Text(report) + SecurityOutput.Json(report), StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void TwoIpConfigurationsThatNameOnePublicIpAreBothNotChecked()
    {
        foreach (var rule in new[] { Net.Allow("*"), Net.DenyAll(100) })
        {
            var scene = new Net.Scene();
            scene.Own.AddRange(Net.VmRows([Net.Nic(1), Net.Nic(2)]));
            scene.Nics.AddRange(Net.NicRows(Net.Nic(1), false, Net.NicNsg, new Net.Ip(PublicIp: Net.Pip(1))));
            scene.Nics.AddRange(Net.NicRows(Net.Nic(2), false, Net.NicNsg, new Net.Ip(Address: "10.0.0.5", PublicIp: Net.Pip(1))));
            scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
            // The public IP names the first of them. That does not make the first one right.
            scene.Related.Add(Net.PipRow(Net.Pip(1), "Standard", Config(1)));
            scene.Related.AddRange(Net.NsgRows(Net.NicNsg, rule));
            var report = scene.Report();
            Assert.Equal(("NotChecked:ScopePartial", "NotChecked:ScopePartial"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
            Assert.Equal([Shared, Shared], Net.Fields(report, "V2").Where(f => f.Field.EndsWith(", every TCP port", StringComparison.Ordinal)).Select(f => f.Value));
        }
        // Two IP configurations of one network interface are the same case.
        var one = new Net.Scene();
        one.Own.AddRange(Net.VmRows([Net.Nic(1)]));
        one.Nics.AddRange(Net.NicRows(Net.Nic(1), false, null, new Net.Ip("a", PublicIp: Net.Pip(1)), new Net.Ip("b", Address: "10.0.0.5", PublicIp: Net.Pip(1))));
        one.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
        one.Related.Add(Net.PipRow(Net.Pip(1), "Standard", Config(1, "a")));
        Assert.Equal("NotChecked:ScopePartial", Net.Where(one.Report(), "V1"));
        Assert.DoesNotContain("no NSG at the subnet", Sec.Text(one.Report()));
    }

    [Fact]
    public void APublicIpThatDoesNotReturnWhatItIsAttachedToKeepsAHitAndWhatNeedsConfirmationAndIsNeverNoAllow()
    {
        Net.Scene Scene(params Dictionary<string, object?>[]? nic)
        {
            var scene = Net.Vm(nic: nic);
            scene.Related.RemoveAll(r => r.Contains("pip-1", StringComparison.Ordinal));
            scene.Related.Add(Net.PipRow(Net.Pip(1), "Standard", null));
            return scene;
        }
        // A hit stays and says that the attachment was not confirmed both ways.
        var hit = Scene(Net.Allow("*", name: "open")).Report();
        Assert.Equal(("Hit", "Hit"), (Net.Where(hit, "V1"), Net.Where(hit, "V2")));
        Assert.Equal(Allowed + " (network interface NSG: rule \"open\"; subnet: no NSG)." + OneWay, Net.Line(hit, "V2", "every TCP port"));
        // What needs confirmation stays, with the same words.
        var part = Scene(Net.Allow("80", name: "web"), Net.DenyAll()).Report();
        Assert.Equal("Unconfirmed", Net.Where(part, "V2"));
        Assert.EndsWith("subnet: no NSG)." + OneWay, Net.Line(part, "V2", "every TCP port"));
        var noNsg = Scene(null).Report();
        Assert.Equal("Unconfirmed", Net.Where(noNsg, "V1"));
        Assert.EndsWith(OneWay, Net.Line(noNsg, "V1", "TCP 22"));
        // A deny is not "no allow": the IP configuration may not be the one the public IP is on.
        var deny = Scene(Net.DenyAll(100)).Report();
        Assert.Equal(("NotChecked:ScopePartial", "NotChecked:ScopePartial"), (Net.Where(deny, "V1"), Net.Where(deny, "V2")));
        // The rule that denies was read and is still named.
        Assert.Equal(NotBoth + " (network interface NSG: rule \"deny-everything\" denies it)", Net.Line(deny, "V1", "TCP 3389"));
        Assert.DoesNotContain(NoAllow, Sec.Text(deny));
        // Not decided stays not decided.
        Assert.Equal("NotChecked:NotDecided", Net.Where(Scene().Report(), "V1"));
        // The field missing from the row is the same as a null.
        var absent = Net.Vm(nic: Rules(Net.DenyAll(100)));
        for (var i = 0; i < absent.Related.Count; i++)
            if (absent.Related[i].Contains("pip-1", StringComparison.Ordinal))
                absent.Related[i] = Net.With(absent.Related[i], ("ipConfigurationId", Cfg.Absent));
        Assert.Equal("NotChecked:ScopePartial", Net.Where(absent.Report(), "V1"));
    }

    [Fact]
    public void APublicIpThatIsAskedAboutAndDoesNotReturnWhatItIsAttachedToIsNotSaidToBeUnattached()
    {
        var scene = new Net.Scene { Id = Net.Pip(1), Type = Net.PublicIpType };
        scene.Own.Add(Net.PipRow(Net.Pip(1), "Standard", null));
        var report = scene.Report();
        Assert.Equal(("NotChecked:NotSupported", "NotChecked:NotSupported"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
        Assert.Contains("the IP configuration the public IP is attached to = NotReturned", Sec.Text(report));
        Assert.DoesNotContain("no IP configuration of a network interface", Sec.Text(report));
        // Attached to something else: that is said, without its ID.
        scene.Own.Clear();
        scene.Own.Add(Net.PipRow(Net.Pip(1), "Standard", $"{Net.Rg}/Microsoft.Network/loadBalancers/lb-example/frontendIPConfigurations/front"));
        Assert.Contains("the public IP is attached to = something that is not an IP configuration of a network interface", Sec.Text(scene.Report()));
        Assert.DoesNotContain("lb-example", Sec.Text(scene.Report()) + SecurityOutput.Json(scene.Report()));
    }

    // ---- the queries ----

    [Theory]
    [InlineData("check-sec-config-vm", "id", @"\| order by id asc, tostring\(nicId\) asc$")]
    [InlineData("check-sec-network-nics", "ids", @"\| order by id asc, tostring\(ipConfigurationId\) asc$")]
    [InlineData("check-sec-network-related", "ids", @"\| order by id asc, tostring\(itemId\) asc$")]
    public void ARowForEachItemOfAListIsOrderedByAKeyThatNoTwoRowsShare(string query, string slot, string order)
    {
        var text = Kql.Load(query, (slot, "'x'")).Text.TrimEnd();
        Assert.Matches(order, text.Split('\n')[^1]);
        if (query != "check-sec-config-vm")
            Assert.Contains("itemType = item.type", text);
    }
}
