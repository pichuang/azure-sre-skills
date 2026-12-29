using System.Text.Json;

namespace AzOps.Tests;

// The setting checks of a virtual machine, a network interface and a public IP: V1, V2, V4, V5 and the two layers of
// NSG. The statement is always about the NSG settings that were read. All data is synthetic.
public class SecurityNetworkTests
{
    private const string Allowed = "NSG settings allow any Internet source";
    private const string NoAllow = "NSG settings show no allow for any Internet source";
    private const string NotDecided = "NSG settings not decided";
    private const string Confirm = "NSG settings need confirmation";
    private const string NotCheckedNotDecided = "NotChecked:NotDecided";

    private static Dictionary<string, object?>[] Rules(params Dictionary<string, object?>[] rules) => rules;

    private static string Json(SecurityReport report) => SecurityOutput.Json(report);

    // ---- one layer: what a rule covers ----

    [Fact]
    public void ARuleThatAllowsAnySourceToTheRemoteDesktopPortIsAHitAndTheOtherPortIsNotDecided()
    {
        var report = Net.Vm(nic: Rules(Net.Allow())).Report();
        Assert.Equal("Hit", Net.Where(report, "V1"));
        Assert.StartsWith(Allowed + " (network interface NSG: rule \"allow-example\"; subnet: no NSG)", Net.Line(report, "V1", "TCP 3389"));
        // Port 22 falls to the default rules, which azops does not resolve: neither allowed nor "no allow".
        Assert.StartsWith(NotDecided, Net.Line(report, "V1", "TCP 22"));
        Assert.Contains("AllowVnetInBound", Net.Line(report, "V1", "TCP 22"));
        // One open port is not every port.
        Assert.Equal("Unconfirmed", Net.Where(report, "V2"));
        Assert.Contains("rule \"allow-example\" allows any Internet source and covers only part of the TCP ports", Net.Line(report, "V2", "every TCP port"));
        Assert.Equal(FindingClass.NeedsConfirmation, report.Findings.Single(f => f.Rule?.Id == "V1").Class);
    }

    [Theory]
    [InlineData("3389", null, true)]
    [InlineData(null, new[] { "3389" }, true)]
    [InlineData(null, new[] { "22", "3389" }, true)]
    [InlineData("3380-3390", null, true)]
    [InlineData("22,3389", null, true)]
    [InlineData(null, new[] { "80", "3000-4000" }, true)]
    [InlineData("3389", new[] { "443" }, true)]
    [InlineData("3390", null, false)]
    [InlineData(null, new[] { "3388", "3390-3400" }, false)]
    public void TheDestinationPortsAreReadFromTheSingleFieldTheListOrBoth(string? one, string[]? many, bool hit)
    {
        var rule = Net.Rule("ports", 100, "Allow", set: [("destinationPort", one), ("destinationPorts", many ?? [])]);
        var report = Net.Vm(nic: Rules(rule)).Report();
        Assert.Equal(hit, Net.Line(report, "V1", "TCP 3389").StartsWith(Allowed, StringComparison.Ordinal));
        // A rule for another port has no part in this one: the default rules are left, and that is not checked.
        Assert.Equal(hit ? "Hit" : NotCheckedNotDecided, Net.Where(report, "V1"));
    }

    [Theory]
    [InlineData("*", null, "Hit")]
    [InlineData("Internet", null, "Hit")]
    [InlineData("INTERNET", null, "Hit")]
    [InlineData("0.0.0.0/0", null, "Hit")]
    [InlineData(null, new[] { "10.0.0.0/8", "0.0.0.0/0" }, "Hit")]
    [InlineData(null, new[] { "AzureCloud", "Internet" }, "Hit")]
    [InlineData("203.0.113.0/24", null, "allows some source addresses")]
    [InlineData(null, new[] { "203.0.113.7", "198.51.100.0/24" }, "allows some source addresses")]
    [InlineData("::/0", null, "AllowVnetInBound")]
    [InlineData("AzureCloud", null, "allows a service tag azops does not resolve")]
    [InlineData("VirtualNetwork", null, "allows a service tag azops does not resolve")]
    [InlineData("AzureLoadBalancer", null, "allows a service tag azops does not resolve")]
    public void TheSourceIsAnyInternetAddressOnlyForTheWholeFamilyTheInternetTagOrAStar(string? one, string[]? many, string expected)
    {
        var rule = Net.Rule("source", 100, "Allow", set: [("sourcePrefix", one), ("sourcePrefixes", many ?? [])]);
        var report = Net.Vm(nic: Rules(rule)).Report();
        if (expected == "Hit")
            Assert.StartsWith(Allowed, Net.Line(report, "V1", "TCP 3389"));
        else
        {
            // A rule that allows some sources, or a tag azops can't size, was read: it needs confirmation. An IPv6 rule has no part in an IPv4 flow: nothing was read, so it is not checked.
            var nothing = expected == "AllowVnetInBound";
            Assert.StartsWith(nothing ? NotDecided : Confirm, Net.Line(report, "V1", "TCP 3389"));
            Assert.Contains(expected, Net.Line(report, "V1", "TCP 3389"));
            Assert.Equal(nothing ? NotCheckedNotDecided : "Unconfirmed", Net.Where(report, "V1"));
        }
    }

    [Theory]
    [InlineData("allow", "INBOUND", "TCP", true)]
    [InlineData("ALLOW", "inbound", "tcp", true)]
    [InlineData("Allow", "Inbound", "*", true)]
    [InlineData("Allow", "Inbound", "Udp", false)]
    [InlineData("Allow", "Inbound", "Icmp", false)]
    [InlineData("Allow", "Outbound", "Tcp", false)]
    public void TheWordsOfARuleAreComparedWithoutRegardToCaseAndOnlyInboundTcpCounts(string access, string direction, string protocol, bool hit)
    {
        var report = Net.Vm(nic: Rules(Net.Rule("words", 100, access, protocol: protocol, direction: direction))).Report();
        Assert.Equal(hit, Net.Line(report, "V1", "TCP 3389").StartsWith(Allowed, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("*", true)]
    [InlineData("0-65535", true)]
    [InlineData("0-1024,1025-65535", true)]
    [InlineData("1-65535", false)]
    [InlineData("80,443", false)]
    [InlineData("3000-4000", false)]
    [InlineData("0-65534", false)]
    public void EveryPortIsAHitOnlyWhenTheRuleCoversThemAll(string ports, bool hit)
    {
        var report = Net.Vm(nic: Rules(Net.Allow(ports))).Report();
        Assert.Equal(hit ? "Hit" : "Unconfirmed", Net.Where(report, "V2"));
        if (hit)
        {
            Assert.Equal((FindingClass.ConfirmedRisk, Severity.High), (report.Findings.Single(f => f.Rule?.Id == "V2").Class, report.Findings.Single(f => f.Rule?.Id == "V2").Severity));
            Assert.Equal("Hit", Net.Where(report, "V1"));
        }
        else
            Assert.Contains("allows any Internet source and covers only part of the TCP ports", Net.Line(report, "V2", "every TCP port"));
    }

    [Fact]
    public void ARuleThatDeniesEverythingBeforeAnyAllowIsNoAllowAndTheWordsStayAboutTheNsg()
    {
        var report = Net.Vm(nic: Rules(Net.DenyAll(100))).Report();
        Assert.Equal(("NoHit", "NoHit"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
        Assert.Equal(NoAllow + " (network interface NSG: rule \"deny-everything\" denies it)", Net.Line(report, "V1", "TCP 22"));
        var text = Sec.Text(report);
        foreach (var word in new[] { "is safe", "is secure", "reachable", "can be reached", "can connect", "is closed", "not exposed" })
            Assert.DoesNotContain(word, text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("never whether a connection can be made", text);
    }

    [Fact]
    public void ThePriorityDecidesAndTheOrderOfTheRowsDoesNot()
    {
        var deny = Net.DenyAll(100);
        var allow = Net.Allow(priority: 200);
        var later = Net.DenyAll(300);
        var early = Net.Allow(priority: 100);
        foreach (var rules in new[] { Rules(deny, allow), Rules(allow, deny) })
            Assert.StartsWith(NoAllow, Net.Line(Net.Vm(nic: rules).Report(), "V1", "TCP 3389"));
        foreach (var rules in new[] { Rules(early, later), Rules(later, early) })
            Assert.StartsWith(Allowed, Net.Line(Net.Vm(nic: rules).Report(), "V1", "TCP 3389"));
    }

    [Fact]
    public void AnAllowOfPartOfTheSourcesBeforeADenyIsNotCalledNoAllowAndADenyOfPartBeforeAnAllowIsNotCalledAllowed()
    {
        var partAllowed = Net.Vm(nic: Rules(Net.Allow(source: "203.0.113.0/24", priority: 100, name: "office"), Net.DenyAll(200))).Report();
        Assert.Equal(Confirm + " (network interface NSG: rule \"office\" allows some source addresses; subnet: no NSG)", Net.Line(partAllowed, "V1", "TCP 3389"));
        var partDenied = Net.Vm(nic: Rules(Net.Rule("block-one", 100, "Deny", source: "203.0.113.0/24"), Net.Allow(priority: 200))).Report();
        Assert.Equal(Confirm + " (network interface NSG: rule \"block-one\" denies part of it before rule \"allow-example\", which allows all of it; subnet: no NSG)", Net.Line(partDenied, "V1", "TCP 3389"));
        Assert.Equal(("Unconfirmed", "Unconfirmed"), (Net.Where(partAllowed, "V1"), Net.Where(partDenied, "V1")));
    }

    [Fact]
    public void TwoInboundRulesWithOnePriorityAreNotDecidedInEitherOrder()
    {
        var allow = Net.Allow(priority: 100, name: "first");
        var deny = Net.Rule("second", 100, "Deny");
        foreach (var rules in new[] { Rules(allow, deny), Rules(deny, allow) })
        {
            var report = Net.Vm(nic: rules).Report();
            Assert.Contains("has the priority of another inbound rule, so their order is not known", Net.Line(report, "V1", "TCP 3389"));
            Assert.Equal(NotCheckedNotDecided, Net.Where(report, "V1"));
        }
        // An outbound rule shares a priority with an inbound one all the time: that is not a conflict.
        var outbound = Net.Vm(nic: Rules(allow, Net.Rule("out", 100, "Deny", direction: "Outbound"))).Report();
        Assert.StartsWith(Allowed, Net.Line(outbound, "V1", "TCP 3389"));
    }

    public static TheoryData<string, object?> MalformedFields => new()
    {
        { "rulePriority", null }, { "rulePriority", "100" }, { "rulePriority", Cfg.Absent },
        { "ruleAccess", "Maybe" }, { "ruleAccess", null }, { "ruleAccess", true },
        { "ruleDirection", "Sideways" }, { "ruleDirection", Cfg.Absent },
        { "ruleProtocol", "Gre" }, { "ruleProtocol", 6 }, { "ruleProtocol", null },
        { "destinationPort", "rdp" }, { "destinationPort", "70000" }, { "destinationPort", "30-20" }, { "destinationPort", "1-2-3" }, { "destinationPort", 3389 }, { "destinationPort", "" },
        { "destinationPorts", "3389" }, { "destinationPorts", new object[] { 3389 } },
        { "sourcePort", "" }, { "sourcePort", "x" },
        { "sourcePrefix", "10.0.0.300" }, { "sourcePrefix", "10.0.0.0/33" }, { "sourcePrefix", "10.0.0/8" }, { "sourcePrefix", "::/129" }, { "sourcePrefix", "fe80::1%eth0" },
        { "sourcePrefix", "bad value" }, { "sourcePrefix", "" }, { "sourcePrefix", 5 },
        { "sourcePrefixes", new object[] { "10.0.0.0/8", 7 } }, { "destinationPrefix", "" }, { "destinationPrefix", "10.0.0.0/x" },
        { "sourceGroupCount", "one" }, { "destinationGroupCount", -2 }
    };

    [Theory]
    [MemberData(nameof(MalformedFields))]
    public void ARuleWithAFieldThatCantBeReadIsNeverSkipped(string field, object? value)
    {
        // The rule that can't be read is before a rule that denies everything. Skipping it would give "no allow".
        var broken = Net.Rule("broken", 100, "Allow", set: [(field, value)]);
        foreach (var rules in new[] { Rules(broken, Net.DenyAll(200)), Rules(Net.DenyAll(200), broken) })
        {
            var report = Net.Vm(nic: rules).Report();
            Assert.Equal(NotDecided + " (network interface NSG: rule \"broken\" has a field azops can't read, and it is not skipped; subnet: no NSG)", Net.Line(report, "V1", "TCP 3389"));
            // Nothing that could be read allows anything, so this is not checked. It is never "no allow".
            Assert.Equal((NotCheckedNotDecided, NotCheckedNotDecided), (Net.Where(report, "V1"), Net.Where(report, "V2")));
            Assert.DoesNotContain(NoAllow, Sec.Text(report));
        }
        // After a rule that already decides, it is never reached, unless its place in the order is what can't be read.
        var after = Net.Vm(nic: Rules(Net.Allow(priority: 100), Net.Rule("broken", 200, "Deny", set: [(field, value)]))).Report();
        Assert.Equal(field == "rulePriority" ? NotCheckedNotDecided : "Hit", Net.Where(after, "V1"));
    }

    [Fact]
    public void ARuleThatIsKnownToBeOutboundIsPassedWhateverElseItHolds()
    {
        var report = Net.Vm(nic: Rules(Net.Rule("out", 100, "Maybe", port: "x", direction: "Outbound"), Net.DenyAll(200))).Report();
        Assert.StartsWith(NoAllow, Net.Line(report, "V1", "TCP 3389"));
    }

    [Theory]
    [InlineData("sourceGroupCount", "sourcePrefix")]
    [InlineData("destinationGroupCount", "destinationPrefix")]
    public void ARuleThatNamesAnApplicationSecurityGroupIsNotDecided(string count, string prefix)
    {
        foreach (var access in new[] { "Allow", "Deny" })
        {
            var report = Net.Vm(nic: Rules(Net.Rule("groups", 100, access, set: [(count, 1), (prefix, null)]), Net.DenyAll(200))).Report();
            Assert.Equal(access == "Allow"
                ? Confirm + " (network interface NSG: rule \"groups\" allows an application security group, which azops does not resolve; subnet: no NSG)"
                : NotDecided + " (network interface NSG: rule \"groups\" denies an application security group, which azops does not resolve, so what it leaves is not known; subnet: no NSG)",
                Net.Line(report, "V1", "TCP 3389"));
            Assert.Equal(access == "Allow" ? "Unconfirmed" : NotCheckedNotDecided, Net.Where(report, "V1"));
        }
    }

    [Theory]
    [InlineData("*", "VirtualNetwork", Allowed)]
    [InlineData("*", "virtualnetwork", Allowed)]
    [InlineData("*", "Storage", "service tag")]
    [InlineData("*", "10.0.0.0/24", Allowed)]
    [InlineData("*", "10.0.0.4", Allowed)]
    [InlineData("*", "10.0.1.0/24", "AllowVnetInBound")]
    [InlineData("*", "fd00::/64", "AllowVnetInBound")]
    public void TheDestinationIsThePrivateAddressOfTheUnit(string source, string destination, string expected)
    {
        var report = Net.Vm(nic: Rules(Net.Rule("to", 100, "Allow", source: source, destination: destination))).Report();
        Assert.Contains(expected, Net.Line(report, "V1", "TCP 3389"));
    }

    [Fact]
    public void ARuleLimitedToSomeSourcePortsIsNotDecided()
    {
        var report = Net.Vm(nic: Rules(Net.Rule("ports", 100, "Allow", sourcePort: "1024-65535"), Net.DenyAll(200))).Report();
        Assert.Contains("rule \"ports\" allows it from some source ports only", Net.Line(report, "V1", "TCP 3389"));
        var whole = Net.Vm(nic: Rules(Net.Rule("ports", 100, "Allow", sourcePort: "0-65535"))).Report();
        Assert.StartsWith(Allowed, Net.Line(whole, "V1", "TCP 3389"));
    }

    // ---- IP versions and several units ----

    [Theory]
    [InlineData("IPv6", "fd00::4", "0.0.0.0/0", false)]
    [InlineData("IPv6", "fd00::4", "::/0", true)]
    [InlineData("IPv6", "fd00::4", "*", true)]
    [InlineData("IPv6", "fd00::4", "Internet", true)]
    [InlineData("IPv4", "10.0.0.4", "::/0", false)]
    [InlineData("IPv4", "10.0.0.4", "0.0.0.0/0", true)]
    public void EachIpVersionIsJudgedOnItsOwnFamily(string version, string address, string source, bool hit)
    {
        var report = Net.Vm(nic: Rules(Net.Allow(source: source)), version: version, address: address).Report();
        Assert.Equal(hit, Net.Line(report, "V1", $"({version}), TCP 3389").StartsWith(Allowed, StringComparison.Ordinal));
    }

    [Fact]
    public void EveryNetworkInterfaceEveryIpConfigurationAndEveryIpVersionHasItsOwnLines()
    {
        var scene = new Net.Scene();
        scene.Own.AddRange(Net.VmRows([Net.Nic(1), Net.Nic(2)]));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), false, Net.NicNsg,
            new Net.Ip("v4", "IPv4", "10.0.0.4", PublicIp: Net.Pip(1)), new Net.Ip("v6", "IPv6", "fd00::4", PublicIp: Net.Pip(2)), new Net.Ip("inner", "IPv4", "10.0.0.5")));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(2), false, null, new Net.Ip("second", "IPv4", "10.0.0.6", PublicIp: Net.Pip(3))));
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
        scene.Related.AddRange([Net.PipRow(Net.Pip(1)), Net.PipRow(Net.Pip(2)), Net.PipRow(Net.Pip(3), "Basic")]);
        // IPv4 from anywhere is allowed to 3389; nothing is said about IPv6 sources.
        scene.Related.AddRange(Net.NsgRows(Net.NicNsg, Net.Allow(source: "0.0.0.0/0")));
        var report = scene.Report();
        Assert.Equal("Hit", Net.Where(report, "V1"));
        Assert.StartsWith(Allowed, Net.Line(report, "V1", "\"nic-1\", IP configuration \"v4\" (IPv4), TCP 3389"));
        Assert.StartsWith(NotDecided, Net.Line(report, "V1", "\"nic-1\", IP configuration \"v6\" (IPv6), TCP 3389"));
        Assert.StartsWith("no NSG at the subnet and none at the network interface, so no NSG filters it; public IP SKU Basic", Net.Line(report, "V1", "\"nic-2\", IP configuration \"second\" (IPv4), TCP 3389"));
        // The IP configuration without a public IP has no line, and three units have two ports each.
        Assert.DoesNotContain(Net.Fields(report, "V1"), f => f.Field.Contains("\"inner\"", StringComparison.Ordinal));
        Assert.Equal(6, Net.Fields(report, "V1").Count(f => f.Field.Contains(", TCP ", StringComparison.Ordinal)));
        // The order of the rows of every read changes nothing.
        scene.Own.Reverse();
        scene.Nics.Reverse();
        scene.Related.Reverse();
        Assert.Equal(Sec.Text(report), Sec.Text(scene.Report()));
    }

    [Theory]
    [InlineData(null, "10.0.0.4")]
    [InlineData("IPv5", "10.0.0.4")]
    [InlineData("IPv4", null)]
    [InlineData("IPv4", "10.0.0")]
    [InlineData("IPv4", "fd00::4")]
    [InlineData("IPv6", "10.0.0.4")]
    public void AnIpConfigurationWhoseVersionOrAddressCantBeReadIsNotDecided(string? version, string? address)
    {
        var scene = Net.Vm(nic: Rules(Net.Allow("*")));
        scene.Nics.Clear();
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), false, Net.NicNsg, new Net.Ip(Version: version, Address: address, PublicIp: Net.Pip(1))));
        var report = scene.Report();
        Assert.Equal((NotCheckedNotDecided, NotCheckedNotDecided), (Net.Where(report, "V1"), Net.Where(report, "V2")));
        Assert.Contains("azops can't read the IP version or the private address", Net.Line(report, "V2", "every TCP port"));
    }

    // ---- two layers ----

    [Fact]
    public void BothLayersMustAllowAndOneLayerThatShowsNoAllowIsEnough()
    {
        var both = Net.Vm(subnet: Rules(Net.Allow(name: "subnet-rdp")), nic: Rules(Net.Allow(name: "nic-rdp"))).Report();
        Assert.Equal(Allowed + " (subnet NSG: rule \"subnet-rdp\"; network interface NSG: rule \"nic-rdp\")", Net.Line(both, "V1", "TCP 3389"));
        Assert.Equal("Hit", Net.Where(both, "V1"));
        // Both layers are said: the allow of the other layer was read too.
        foreach (var (subnet, nic, said) in new[]
        {
            (Rules(Net.Allow()), Rules(Net.DenyAll(100)), "subnet NSG: rule \"allow-example\" allows any Internet source; network interface NSG: rule \"deny-everything\" denies it"),
            (Rules(Net.DenyAll(100)), Rules(Net.Allow()), "subnet NSG: rule \"deny-everything\" denies it; network interface NSG: rule \"allow-example\" allows any Internet source")
        })
        {
            var report = Net.Vm(subnet: subnet, nic: nic).Report();
            Assert.Equal(NoAllow + $" ({said})", Net.Line(report, "V1", "TCP 3389"));
            Assert.Equal(("NoHit", "NoHit"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
        }
        // One layer allows and the other does not decide: not a hit.
        var undecided = Net.Vm(subnet: Rules(Net.Allow()), nic: Rules(Net.Allow(source: "AzureCloud"))).Report();
        Assert.Equal(Confirm + " (subnet NSG: rule \"allow-example\" allows any Internet source; network interface NSG: rule \"allow-example\" allows a service tag azops does not resolve)", Net.Line(undecided, "V1", "TCP 3389"));
        // A layer without an NSG does not filter, and the line says so.
        var subnetOnly = Net.Vm(subnet: Rules(Net.Allow(name: "subnet-rdp"))).Report();
        Assert.Equal(Allowed + " (subnet NSG: rule \"subnet-rdp\"; network interface: no NSG)", Net.Line(subnetOnly, "V1", "TCP 3389"));
    }

    [Theory]
    [InlineData("Standard", "Standard")]
    [InlineData("Basic", "Basic")]
    [InlineData("standard", "Standard")]
    [InlineData("Premium", "Unrecognized")]
    public void WithoutAnNsgAtEitherLayerOnlyTheFactIsStatedWithTheSkuOfThePublicIp(string sku, string shown)
    {
        var report = Net.Vm(sku: sku).Report();
        Assert.Equal(("Unconfirmed", "Unconfirmed"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
        Assert.Equal($"no NSG at the subnet and none at the network interface, so no NSG filters it; public IP SKU {shown}", Net.Line(report, "V1", "TCP 22"));
        Assert.DoesNotContain(Allowed, Sec.Text(report));
        Assert.DoesNotContain(NoAllow, Sec.Text(report));
    }

    [Fact]
    public void OneNsgAtBothLayersIsReadOnceAndJudgedAtBoth()
    {
        var scene = Net.Vm(nic: Rules(Net.Allow(name: "shared")));
        scene.Related.RemoveAll(r => r.Contains(Net.VnetType, StringComparison.Ordinal));
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, Net.NicNsg.ToUpperInvariant())));
        var report = scene.Report();
        Assert.Equal(Allowed + " (subnet NSG: rule \"shared\"; network interface NSG: rule \"shared\")", Net.Line(report, "V1", "TCP 3389"));
        Assert.DoesNotContain(report.Sources, s => s.Source == SourceKind.SubnetNsgs);
    }

    // ---- what is missing is never "none" ----

    private static void NotSaid(SecurityReport report, params string[] rules)
    {
        var text = Sec.Text(report) + Json(report);
        Assert.DoesNotContain("attached directly (count)", text);
        Assert.DoesNotContain(NoAllow, text);
        foreach (var rule in rules)
            Assert.StartsWith("NotChecked:", Net.Where(report, rule));
        Assert.Equal(SecurityStatus.Partial, report.Status);
    }

    [Fact]
    public void AMachineWithTwoNetworkInterfacesOfWhichOneCameBackIsNotChecked()
    {
        var scene = Net.Vm(publicIp: false);
        scene.Own.Clear();
        scene.Own.AddRange(Net.VmRows([Net.Nic(1), Net.Nic(2)]));
        var report = scene.Report();
        NotSaid(report, "V1", "V2", "V4");
        Assert.Equal("NotChecked:ScopePartial", Net.Where(report, "V1"));
        Assert.Equal(SourceState.ScopePartial, Net.Source(report, SourceKind.NetworkInterfaces).State);
        Assert.Contains("network interfaces in the machine's list (count) = 2; network interfaces that came back whole (count) = 1", Sec.Text(report));
        Assert.True(report.SettingsNotChecked >= 3);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(0)]
    public void AMachineWithoutAListOfNetworkInterfacesIsNotChecked(int? count)
    {
        var scene = new Net.Scene();
        scene.Own.AddRange(count is null ? Net.VmRows(null) : Net.VmRows([]).Select(r => r.Replace("\"nicCount\":null", "\"nicCount\":0")));
        var report = scene.Report();
        Assert.Equal(("NotChecked:FieldUnknown", "NotChecked:FieldUnknown", "NotChecked:FieldUnknown"), (Net.Where(report, "V1"), Net.Where(report, "V2"), Net.Where(report, "V4")));
        Assert.Contains("network interfaces = NotChecked", Sec.Text(report));
        Assert.DoesNotContain("attached directly (count)", Sec.Text(report));
    }

    [Theory]
    [InlineData("/subscriptions/x/not-a-network-interface")]
    [InlineData("")]
    public void AListThatHoldsSomethingThatIsNotANetworkInterfaceIsNotUsed(string entry)
    {
        var scene = Net.Vm(publicIp: false);
        scene.Own.Clear();
        scene.Own.AddRange(Net.VmRows([Net.Nic(1), entry]));
        Assert.StartsWith("NotChecked:", Net.Where(scene.Report(), "V1"));
        Assert.Single(SecurityRulesProbe.Run(scene).Sent);
    }

    [Fact]
    public void ANetworkInterfaceThatWasNotAskedForIsNotUsedAndTheListIsThenNotWhole()
    {
        var scene = Net.Vm(publicIp: false);
        scene.Nics.AddRange(Net.NicRows(Net.Nic(9), true, null, new Net.Ip(PublicIp: Net.Pip(9))));
        var report = scene.Report();
        Assert.Equal(("NotChecked:NotThisResource", "NotChecked:NotThisResource"), (Net.Where(report, "V1"), Net.Where(report, "V4")));
        Assert.Equal((SourceState.RowsNotUsed, 1), (Net.Source(report, SourceKind.NetworkInterfaces).State, Net.Source(report, SourceKind.NetworkInterfaces).NotUsed));
        Assert.DoesNotContain("nic-9", Sec.Text(report));
        // A hit that was read stays, and says that the read was not whole.
        var hit = Net.Vm(nic: Rules(Net.Allow()));
        hit.Nics.AddRange(Net.NicRows(Net.Nic(9), false, null, new Net.Ip()));
        var finding = hit.Report().Findings.Single(f => f.Rule?.Id == "V1");
        Assert.Equal(NotCheckedWhy.NotThisResource, finding.Evidence[0].Gap);
    }

    [Theory]
    [InlineData("nic")]
    [InlineData("nsg")]
    [InlineData("vnet")]
    [InlineData("pip")]
    public void ARowWithTheRightIdAndAnotherTypeIsNotThatResource(string what)
    {
        // Each scene has a rule that allows, so a row that is used would give a hit. The row has the ID that was asked for and the type of something else.
        var scene = Net.Vm(nic: Rules(Net.Allow()));
        string Retype(string row, string id, string from, string to) => row.Contains($"\"id\":\"{id}\"", StringComparison.Ordinal) ? row.Replace($"\"type\":\"{from}\"", $"\"type\":\"{to}\"") : row;
        var (rows, id, from, source) = what switch
        {
            "nic" => (scene.Nics, Net.Nic(1), Net.NicType, SourceKind.NetworkInterfaces),
            "nsg" => (scene.Related, Net.NicNsg, Net.NsgType, SourceKind.NetworkRelated),
            "vnet" => (scene.Related, Net.Vnet, Net.VnetType, SourceKind.NetworkRelated),
            _ => (scene.Related, Net.Pip(1), Net.PublicIpType, SourceKind.NetworkRelated)
        };
        var changed = rows.Select(r => Retype(r, id, from, "microsoft.network/routetables")).ToArray();
        Assert.NotEqual(rows, changed);
        rows.Clear();
        rows.AddRange(changed);
        var report = scene.Report();
        Assert.StartsWith("NotChecked:", Net.Where(report, "V1"));
        Assert.StartsWith("NotChecked:", Net.Where(report, "V2"));
        Assert.True(Net.Source(report, source).NotUsed > 0);
        Assert.DoesNotContain("NSG settings allow any", Sec.Text(report));
        Assert.DoesNotContain("show no allow", Sec.Text(report));
    }

    [Fact]
    public void TheIdOfARowIsComparedWithoutRegardToCase()
    {
        var scene = Net.Vm(nic: Rules(Net.DenyAll(100)));
        var upper = new Net.Scene();
        upper.Own.AddRange(scene.Own);
        upper.Nics.AddRange(scene.Nics.Select(r => r.Replace(Net.Nic(1), Net.Nic(1).ToUpperInvariant()).Replace(Net.Subnet, Net.Subnet.ToUpperInvariant())));
        upper.Related.AddRange(scene.Related.Select(r => r.Replace(Net.Vnet, Net.Vnet.ToLowerInvariant())));
        Assert.Equal("NoHit", Net.Where(upper.Report(), "V1"));
    }

    [Fact]
    public void AVirtualNetworkInASubscriptionThatCantBeReadLeavesTheUnitNotCheckedEvenWhenTheOtherLayerAllows()
    {
        var vnet = Net.Vnet.Replace(Azops.Sub, Net.OtherSub);
        var scene = Net.Vm(nic: Rules(Net.Allow()));
        scene.Nics.Clear();
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), false, Net.NicNsg, new Net.Ip(Subnet: vnet + "/subnets/default", PublicIp: Net.Pip(1))));
        scene.Related.RemoveAll(r => r.Contains(Net.VnetType, StringComparison.Ordinal));
        var report = scene.Report();
        Assert.Equal(("NotChecked:ScopePartial", "NotChecked:ScopePartial"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
        Assert.StartsWith("NotChecked: not returned or not usable: the virtual network; network interface NSG: rule \"", Net.Line(report, "V1", "TCP 3389"));
        Assert.DoesNotContain(Allowed, Sec.Text(report) + Json(report));
        Assert.Equal(SourceState.ScopePartial, Net.Source(report, SourceKind.NetworkRelated).State);
        Assert.Equal(SecurityStatus.Partial, report.Status);
    }

    [Fact]
    public void ASubnetThatIsNotInTheListOfItsVirtualNetworkIsNotNoNsg()
    {
        var scene = Net.Vm(nic: Rules(Net.Allow()));
        scene.Related.RemoveAll(r => r.Contains(Net.VnetType, StringComparison.Ordinal));
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Vnet + "/subnets/other", null)));
        var report = scene.Report();
        Assert.StartsWith("NotChecked: not returned or not usable: the subnet in the virtual network's own list", Net.Line(report, "V1", "TCP 3389"));
        Assert.DoesNotContain(Allowed, Sec.Text(report));
        // A virtual network whose subnets did not all come back is the same.
        scene.Related.RemoveAll(r => r.Contains(Net.VnetType, StringComparison.Ordinal));
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null), (Net.Vnet + "/subnets/other", null)).Take(1));
        Assert.StartsWith("NotChecked:", Net.Where(scene.Report(), "V1"));
    }

    [Fact]
    public void AnNsgOfTheSubnetThatDidNotComeBackIsNotNoNsg()
    {
        var scene = Net.Vm(subnet: Rules(Net.DenyAll(100)), nic: Rules(Net.Allow()));
        scene.SubnetNsgs.Clear();
        // The step was not sent, or failed: nothing is in the reads.
        var notSent = scene.Report();
        Assert.Equal("NotChecked:Failed", Net.Where(notSent, "V1"));
        Assert.Equal(SourceState.Failed, Net.Source(notSent, SourceKind.SubnetNsgs).State);
        // The step came back without the row.
        scene.Change[SourceKind.SubnetNsgs] = read => read;
        var empty = scene.Report();
        Assert.Equal("NotChecked:ScopePartial", Net.Where(empty, "V1"));
        Assert.StartsWith("NotChecked: not returned or not usable: the NSG of the subnet", Net.Line(empty, "V1", "TCP 3389"));
        Assert.DoesNotContain(Allowed, Sec.Text(empty));
    }

    [Fact]
    public void AnNsgWhoseRulesDidNotAllComeBackOrThatCameBackInTwoFormsIsNotJudged()
    {
        // Three rules in Azure, two rows: the missing one could be the rule that denies.
        var cut = Net.Vm();
        cut.Nics.Clear();
        cut.Nics.AddRange(Net.NicRows(Net.Nic(1), false, Net.NicNsg, new Net.Ip(PublicIp: Net.Pip(1))));
        cut.Related.AddRange(Net.NsgRows(Net.NicNsg, 3, Net.Allow(), Net.Allow("22", priority: 110, name: "ssh")));
        Assert.Equal("NotChecked: not returned or not usable: an NSG whose rules did not all come back", Net.Line(cut.Report(), "V1", "TCP 3389"));
        // The same rule twice with two contents.
        var twice = Net.Vm(nic: Rules(Net.Allow()));
        twice.Related.AddRange(Net.NsgRows(Net.NicNsg, Net.Rule("allow-example", 100, "Deny")));
        Assert.Equal("NotChecked: not returned or not usable: two copies of an NSG that differ", Net.Line(twice.Report(), "V1", "TCP 3389"));
        // The same row twice is one row.
        var same = Net.Vm(nic: Rules(Net.Allow()));
        same.Related.AddRange(Net.NsgRows(Net.NicNsg, Net.Allow()));
        Assert.Equal("Hit", Net.Where(same.Report(), "V1"));
        // An NSG without a rule of its own is whole, and its default rules are not resolved.
        var none = Net.Vm(nic: Rules()).Report();
        Assert.Contains("AllowVnetInBound", Net.Line(none, "V1", "TCP 3389"));
    }

    [Fact]
    public void ANetworkInterfaceWhoseIpConfigurationsDidNotAllComeBackOrDisagreeIsNotWhole()
    {
        var cut = Net.Vm(publicIp: false);
        cut.Nics.Clear();
        cut.Nics.AddRange(Net.NicRows(Net.Nic(1), false, null, new Net.Ip("a"), new Net.Ip("b", PublicIp: Net.Pip(1))).Take(1));
        var report = cut.Report();
        NotSaid(report, "V1", "V2", "V4");
        Assert.Equal("NotChecked:PagingIncomplete", Net.Where(report, "V1"));
        var conflict = Net.Vm(publicIp: false);
        conflict.Nics.AddRange(Net.NicRows(Net.Nic(1), false, null, new Net.Ip(PublicIp: Net.Pip(1))));
        Assert.Equal("NotChecked:ConflictingRows", Net.Where(conflict.Report(), "V1"));
        var forwarding = Net.Vm(publicIp: false);
        forwarding.Nics.AddRange(Net.NicRows(Net.Nic(1), true, null, new Net.Ip()));
        Assert.Equal("NotChecked:ConflictingRows", Net.Where(forwarding.Report(), "V4"));
    }

    [Fact]
    public void APublicIpThatDidNotComeBackOrAReferenceThatCantBeReadLeavesTheUnitNotChecked()
    {
        var scene = Net.Vm(nic: Rules(Net.Allow()));
        scene.Related.RemoveAll(r => r.Contains(Net.PublicIpType, StringComparison.Ordinal));
        var report = scene.Report();
        Assert.Equal("NotChecked: not returned or not usable: the public IP address", Net.Line(report, "V1", "TCP 3389"));
        Assert.Equal("NotChecked:ScopePartial", Net.Where(report, "V1"));
        var odd = Net.Vm(publicIp: false);
        odd.Nics.Clear();
        odd.Nics.AddRange(Net.NicRows(Net.Nic(1), false, null, new Net.Ip(PublicIp: "not an id")));
        var unreadable = odd.Report();
        Assert.Equal("NotChecked:ScopePartial", Net.Where(unreadable, "V1"));
        Assert.Contains("IP configurations whose public IP reference azops can't read (count) = 1", Sec.Text(unreadable));
        Assert.DoesNotContain("attached directly (count)", Sec.Text(unreadable));
    }

    [Theory]
    [InlineData("ResourceSettings", "PagingIncomplete")]
    [InlineData("NetworkInterfaces", "PagingIncomplete")]
    [InlineData("NetworkInterfaces", "ScopePartial")]
    [InlineData("NetworkInterfaces", "RowsRejected")]
    [InlineData("NetworkRelated", "PagingIncomplete")]
    [InlineData("NetworkRelated", "RowsRejected")]
    [InlineData("SubnetNsgs", "ScopePartial")]
    public void AReadThatIsNotWholeNeverGivesNoAllowOrNoPublicIpAndAHitFromItSaysSo(string sourceName, string problemName)
    {
        var (source, problem) = (Enum.Parse<SourceKind>(sourceName), Enum.Parse<ReadProblem>(problemName));
        SecurityRead Broken(SecurityRead read) => read with { Problem = problem, BadRows = problem == ReadProblem.RowsRejected ? 1 : 0 };
        // Every row is there. Only the read says that it is not whole.
        foreach (var scene in new[] { Net.Vm(subnet: Rules(Net.DenyAll(100)), nic: Rules(Net.DenyAll(100))), Net.Vm(subnet: Rules(Net.DenyAll(100)), publicIp: false) })
        {
            scene.Change[source] = Broken;
            var report = scene.Report();
            NotSaid(report, "V1", "V2");
        }
        var hit = Net.Vm(subnet: Rules(Net.Allow("*")), nic: Rules(Net.Allow("*")));
        hit.Change[source] = Broken;
        var findings = hit.Report().Findings.Where(f => f.Rule?.Id is "V1" or "V2").ToArray();
        Assert.Equal(2, findings.Length);
        Assert.All(findings, f => Assert.NotNull(f.Evidence[0].Gap));
        Assert.Contains("The read of the settings was not complete", Sec.Text(hit.Report()));
    }

    [Theory]
    [InlineData("Denied")]
    [InlineData("Timeout")]
    [InlineData("Failed")]
    public void AStepThatFailedLeavesEveryRuleThatNeedsItNotChecked(string problemName)
    {
        var problem = Enum.Parse<ReadProblem>(problemName);
        var scene = Net.Vm(nic: Rules(Net.DenyAll(100)), os: "Linux", password: true);
        scene.Nics.Clear();
        scene.Related.Clear();
        scene.Change[SourceKind.NetworkInterfaces] = _ => SecurityRead.Failure(problem);
        var report = scene.Report();
        NotSaid(report, "V1", "V2", "V4");
        Assert.Equal($"NotChecked:{problem}", Net.Where(report, "V1"));
        // The machine's own row was read whole, so its own setting is judged.
        Assert.Equal("NoHit", Net.Where(report, "V5"));
    }

    // ---- no public IP, and what is in front ----

    [Fact]
    public void NoPublicIpIsSaidOnlyWhenEveryNetworkInterfaceOfTheListCameBackWhole()
    {
        var report = Net.Vm(publicIp: false).Report();
        Assert.Equal(("NoHit", "NoHit"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
        Assert.Contains("network interfaces in the machine's list (count) = 1; network interfaces that came back whole (count) = 1; IP configurations with a public IP attached directly (count) = 0", Sec.Text(report));
        Assert.DoesNotContain("no public", Sec.Text(report), StringComparison.OrdinalIgnoreCase);
        Assert.Equal(SecurityStatus.Complete, report.Status);
    }

    [Theory]
    [InlineData(1, null, null)]
    [InlineData(null, 2, null)]
    [InlineData(null, null, 1)]
    public void AnIpConfigurationBehindALoadBalancerOrAGatewayNeedsConfirmation(int? pools, int? nat, int? gateway)
    {
        var scene = Net.Vm(publicIp: false);
        scene.Nics.Clear();
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), false, null, new Net.Ip(Pools: pools, NatRules: nat, GatewayPools: gateway)));
        var report = scene.Report();
        Assert.Equal(("Unconfirmed", "Unconfirmed"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
        Assert.Contains("It may be reached through that front end, which azops did not read.", Sec.Text(report));
        Assert.Contains("or with an inbound NAT rule (count) = 1", Sec.Text(report));
        // A count azops can't read is not "none".
        scene.Nics.Clear();
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), false, null, new Net.Ip(Pools: "many")));
        Assert.Equal("NotChecked:FieldUnknown", Net.Where(scene.Report(), "V1"));
    }

    [Fact]
    public void WhatTheNetworkChecksNeverReadIsSaidEveryTime()
    {
        foreach (var scene in new[] { Net.Vm(nic: Rules(Net.Allow())), Net.Vm(publicIp: false), new Net.Scene() })
        {
            var report = scene.Report();
            Assert.Contains(report.NotChecked, n => n is { What: NotCheckedWhat.NetworkPathsNotRead, Why: NotCheckedWhy.NotRead });
            Assert.Contains("- Other ways in and other filters: Virtual Network Manager security admin rules, load balancer and application gateway front ends, Azure Firewall DNAT rules, routes, UDP, and scale sets.", Sec.Text(report));
            Assert.Contains("\"NetworkPathsNotRead\"", Json(report));
        }
    }

    // ---- V4 and V5 ----

    [Fact]
    public void IpForwardingIsJudgedOnEveryNetworkInterfaceOfTheList()
    {
        SecurityReport Two(object? first, object? second, bool both = true)
        {
            var scene = new Net.Scene();
            scene.Own.AddRange(Net.VmRows([Net.Nic(1), Net.Nic(2)]));
            scene.Nics.AddRange(Net.NicRows(Net.Nic(1), first, null, new Net.Ip()));
            if (both)
                scene.Nics.AddRange(Net.NicRows(Net.Nic(2), second, null, new Net.Ip("ipconfig1", Address: "10.0.0.5")));
            scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
            return scene.Report();
        }
        var hit = Two(false, true);
        Assert.Equal("Hit", Net.Where(hit, "V4"));
        Assert.Equal("true", Net.Line(hit, "V4", "\"nic-2\": enableIPForwarding"));
        Assert.DoesNotContain(Net.Fields(hit, "V4"), f => f.Field.Contains("nic-1", StringComparison.Ordinal));
        Assert.Equal("NoHit", Net.Where(Two(false, false), "V4"));
        Assert.Contains("network interfaces with enableIPForwarding = true (count) = 0", Sec.Text(Two(false, false)));
        Assert.Equal("NotChecked:FieldUnknown", Net.Where(Two(false, null), "V4"));
        Assert.Equal("NotChecked:FieldUnknown", Net.Where(Two(false, "yes"), "V4"));
        // Resource Graph can give a boolean as 1 or 0.
        Assert.Equal(("Hit", "NoHit", "NotChecked:FieldUnknown"), (Net.Where(Two(0, 1), "V4"), Net.Where(Two(0, 0), "V4"), Net.Where(Two(0, 2), "V4")));
        // One network interface did not come back: a hit that was read stays and says so; "none" is not said.
        Assert.Equal(NotCheckedWhy.ScopePartial, Two(true, null, both: false).Findings.Single(f => f.Rule?.Id == "V4").Evidence[0].Gap);
        Assert.Equal("NotChecked:ScopePartial", Net.Where(Two(false, null, both: false), "V4"));
    }

    [Theory]
    [InlineData("Linux", false, "Hit")]
    [InlineData("linux", false, "Hit")]
    [InlineData("Linux", true, "NoHit")]
    // Resource Graph can give a boolean as 1 or 0.
    [InlineData("Linux", 0, "Hit")]
    [InlineData("Linux", 1, "NoHit")]
    [InlineData("Linux", 2, "NotChecked:FieldUnknown")]
    [InlineData("Linux", null, "NotChecked:FieldUnknown")]
    [InlineData("Linux", "false", "NotChecked:FieldUnknown")]
    [InlineData("Windows", null, "None")]
    [InlineData("Windows", false, "None")]
    [InlineData(null, false, "NotChecked:FieldUnknown")]
    [InlineData("Solaris", false, "NotChecked:FieldUnknown")]
    public void PasswordSignInIsJudgedForALinuxMachineOnly(string? os, object? password, string expected)
    {
        var report = Net.Vm(publicIp: false, os: os, password: password).Report();
        Assert.Equal(expected, Net.Where(report, "V5"));
        if (expected == "Hit")
            Assert.Contains("osProfile.linuxConfiguration.disablePasswordAuthentication = false. It meets the condition of the rule.", Sec.Text(report));
    }

    [Fact]
    public void TheMachinesOwnSettingNeedsARowThatIsWholeAndAgreesWithItself()
    {
        var conflict = Net.Vm(publicIp: false, os: "Linux", password: true);
        conflict.Own.AddRange(Net.VmRows([Net.Nic(1)], "Linux", false));
        Assert.Equal("NotChecked:ConflictingRows", Net.Where(conflict.Report(), "V5"));
        var cut = Net.Vm(publicIp: false, os: "Linux", password: true);
        cut.Change[SourceKind.ResourceSettings] = read => read with { Problem = ReadProblem.PagingIncomplete };
        Assert.Equal("NotChecked:PagingIncomplete", Net.Where(cut.Report(), "V5"));
        var hit = Net.Vm(publicIp: false, os: "Linux", password: false);
        hit.Change[SourceKind.ResourceSettings] = read => read with { Problem = ReadProblem.PagingIncomplete };
        Assert.Equal(NotCheckedWhy.PagingIncomplete, hit.Report().Findings.Single(f => f.Rule?.Id == "V5").Evidence[0].Gap);
        var other = new Net.Scene();
        other.Own.AddRange(Net.VmRows([Net.Nic(1)], "Linux", true, id: Sec.Vm + "-other"));
        Assert.Equal("NotChecked:NotThisResource", Net.Where(other.Report(), "V5"));
    }

    // ---- nothing that was compared is printed ----

    [Fact]
    public void NoAddressAndNoRangeIsPrintedAndANameThatHoldsOneIsMasked()
    {
        var scene = Net.Vm(subnet: Rules(Net.Rule("allow-from-203.0.113.9", 100, "Allow", source: "203.0.113.0/24", destination: "10.0.0.0/24")),
            nic: Rules(Net.Rule("to-10.0.0.4", 100, "Allow", destination: "10.0.0.4")));
        var report = scene.Report();
        var all = Sec.Text(report) + Json(report);
        foreach (var secret in new[] { "10.0.0", "203.0.113", "/24" })
            Assert.DoesNotContain(secret, all);
        Assert.Contains("allow-from-[masked]", all);
        var named = Net.Vm(nic: Rules(Net.Rule("to-10.0.0.4", 100, "Allow", destination: "10.0.0.4"))).Report();
        Assert.Contains("rule \"to-[masked]\"", Sec.Text(named));
        Assert.DoesNotContain("10.0.0", Sec.Text(named) + Json(named));
        var v6 = Net.Vm(nic: Rules(Net.Rule("six", 100, "Allow", source: "2001:db8::/32", destination: "fd00::/64")), version: "IPv6", address: "fd00::4").Report();
        Assert.DoesNotContain("fd00", Sec.Text(v6) + Json(v6));
        Assert.DoesNotContain("2001:db8", Sec.Text(v6) + Json(v6));
    }

    [Fact]
    public void ALongListOfIpConfigurationsIsKeptWholeAndTheTextPutsTheLinesTogether()
    {
        var scene = new Net.Scene();
        scene.Own.AddRange(Net.VmRows([Net.Nic(1)]));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), false, null, [.. Enumerable.Range(1, 10).Select(i => new Net.Ip($"ipconfig{i:00}", Address: $"10.0.0.{i + 3}", PublicIp: Net.Pip(i)))]));
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
        scene.Related.AddRange(Enumerable.Range(1, 10).Select(i => Net.PipRow(Net.Pip(i))));
        // Each IP configuration and each port has its line, and the JSON has them all. The text puts the ten that say the same together.
        var fields = Net.Fields(scene.Report(), "V1");
        Assert.Equal(20, fields.Count(f => f.Field.Contains(", TCP ", StringComparison.Ordinal)));
        var json = JsonDocument.Parse(Json(scene.Report())).RootElement.GetProperty("findings").EnumerateArray().Single(f => f.GetProperty("rule").GetProperty("id").GetString() == "V1");
        Assert.Equal(20, json.GetProperty("evidence")[0].GetProperty("fields").EnumerateArray().Count(f => f.GetProperty("field").GetString()!.Contains("IP configuration \"ipconfig", StringComparison.Ordinal)));
        var text = Sec.Text(scene.Report());
        Assert.Contains("10 IP configurations on 1 network interface, TCP 22 = no NSG at the subnet and none at the network interface", text);
        Assert.Contains("10 IP configurations on 1 network interface, TCP 3389 = no NSG at the subnet and none at the network interface", text);
        Assert.DoesNotContain("IP configuration \"ipconfig01\"", text);
    }

    // ---- the other two starts ----

    [Fact]
    public void ANetworkInterfaceThatIsAskedAboutIsJudgedFromItsOwnRows()
    {
        Net.Scene Scene(Dictionary<string, object?>[]? nic, bool publicIp = true, object? forwarding = null)
        {
            var from = Net.Vm(nic: nic, publicIp: publicIp, forwarding: forwarding);
            var scene = new Net.Scene { Id = Net.Nic(1), Type = Net.NicType };
            scene.Own.AddRange(from.Nics);
            scene.Related.AddRange(from.Related);
            return scene;
        }
        var hit = Scene(Rules(Net.Allow("*")), forwarding: true).Report();
        Assert.Equal(("Hit", "Hit", "Hit", "None"), (Net.Where(hit, "V1"), Net.Where(hit, "V2"), Net.Where(hit, "V4"), Net.Where(hit, "V5")));
        Assert.DoesNotContain(hit.Sources, s => s.Source == SourceKind.NetworkInterfaces);
        var none = Scene(null, publicIp: false).Report();
        Assert.Equal(("NoHit", "NoHit", "NoHit"), (Net.Where(none, "V1"), Net.Where(none, "V2"), Net.Where(none, "V4")));
        Assert.Contains("IP configurations with a public IP attached directly (count) = 0", Sec.Text(none));
        // The row did not come back, or is another network interface's.
        var empty = new Net.Scene { Id = Net.Nic(1), Type = Net.NicType };
        Assert.Equal(("NotChecked:ZeroRows", "NotChecked:ZeroRows"), (Net.Where(empty.Report(), "V1"), Net.Where(empty.Report(), "V4")));
        var other = new Net.Scene { Id = Net.Nic(1), Type = Net.NicType };
        other.Own.AddRange(Net.NicRows(Net.Nic(2), false, null, new Net.Ip()));
        Assert.Equal("NotChecked:NotThisResource", Net.Where(other.Report(), "V1"));
        Assert.DoesNotContain("attached directly (count)", Sec.Text(other.Report()) + Sec.Text(empty.Report()));
    }

    [Fact]
    public void APublicIpThatIsAskedAboutIsJudgedOnTheIpConfigurationThatHoldsIt()
    {
        Net.Scene Scene(string? attached, params Dictionary<string, object?>[] nic)
        {
            var scene = new Net.Scene { Id = Net.Pip(1), Type = Net.PublicIpType };
            scene.Own.Add(Net.PipRow(Net.Pip(1), "Standard", attached));
            scene.Nics.AddRange(Net.NicRows(Net.Nic(1), true, Net.NicNsg, new Net.Ip("with", PublicIp: Net.Pip(1)), new Net.Ip("other", Address: "10.0.0.5", PublicIp: Net.Pip(2))));
            scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
            scene.Related.AddRange([Net.PipRow(Net.Pip(1), "Standard", attached), Net.PipRow(Net.Pip(2))]);
            scene.Related.AddRange(Net.NsgRows(Net.NicNsg, nic));
            return scene;
        }
        var on = Net.Nic(1) + "/ipConfigurations/with";
        var hit = Scene(on, Net.Allow("*")).Report();
        Assert.Equal(("Hit", "Hit", "None", "None"), (Net.Where(hit, "V1"), Net.Where(hit, "V2"), Net.Where(hit, "V4"), Net.Where(hit, "V5")));
        // Only the IP configuration that holds this public IP has lines.
        Assert.All(Net.Fields(hit, "V1").Where(f => f.Field.Contains(", TCP ", StringComparison.Ordinal)), f => Assert.Contains("\"with\"", f.Field));
        Assert.Equal("NoHit", Net.Where(Scene(on, Net.DenyAll(100)).Report(), "V1"));
        // Attached to something that is not a network interface, or to nothing: not judged, and said.
        foreach (var elsewhere in new[] { null, $"{Net.Rg}/Microsoft.Network/loadBalancers/lb-example/frontendIPConfigurations/front" })
        {
            var scene = new Net.Scene { Id = Net.Pip(1), Type = Net.PublicIpType };
            scene.Own.Add(Net.PipRow(Net.Pip(1), "Standard", elsewhere));
            var report = scene.Report();
            Assert.Equal(("NotChecked:NotSupported", "NotChecked:NotSupported"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
            Assert.Contains(elsewhere is null ? "the IP configuration the public IP is attached to = NotReturned"
                : "the public IP is attached to = something that is not an IP configuration of a network interface", Sec.Text(report));
        }
        // The network interface it names does not hold it.
        var stale = Scene(Net.Nic(1) + "/ipConfigurations/gone", Net.Allow("*"));
        stale.Related.RemoveAll(r => r.Contains(Net.Pip(1), StringComparison.Ordinal));
        stale.Nics.Clear();
        stale.Nics.AddRange(Net.NicRows(Net.Nic(1), false, null, new Net.Ip("other")));
        Assert.Equal("NotChecked:NotThisResource", Net.Where(stale.Report(), "V1"));
    }

    [Fact]
    public void AnNsgAndAnyOtherTypeHaveNoNetworkChecks()
    {
        Assert.Null(SecurityRules.Plan(Net.NicNsg, Net.NsgType));
        Assert.Null(SecurityRules.Plan(Net.Vnet, Net.VnetType));
        Assert.Equal(["V1", "V2", "V4", "V5"], SecurityRules.For(Sec.VmType).Select(r => r.Id));
        Assert.Equal(["V1", "V2", "V4"], SecurityRules.For(Net.NicType).Select(r => r.Id));
        Assert.Equal(["V1", "V2"], SecurityRules.For(Net.PublicIpType).Select(r => r.Id));
        // None of them is tied to a Defender assessment, so none is merged with one or set against one.
        Assert.All(SecurityRules.For(Sec.VmType), r => Assert.True(r.AssessmentKey is null && !r.CanContradict));
    }

    // ---- the reads follow one another ----

    private static Net.Scene As(Net.Scene vm, string id, string type)
    {
        var scene = new Net.Scene { Id = id, Type = type };
        if (type == Net.NicType)
            scene.Own.AddRange(vm.Nics);
        else
        {
            scene.Own.Add(Net.PipRow(Net.Pip(1), "Standard", Net.Nic(1) + "/ipConfigurations/ipconfig1"));
            scene.Nics.AddRange(vm.Nics);
        }
        scene.Related.AddRange(vm.Related);
        scene.SubnetNsgs.AddRange(vm.SubnetNsgs);
        return scene;
    }

    [Theory]
    [InlineData("vm", true, "check-sec-config-vm,check-sec-network-nics,check-sec-network-related,check-sec-network-related")]
    [InlineData("vm", false, "check-sec-config-vm,check-sec-network-nics,check-sec-network-related")]
    [InlineData("nic", true, "check-sec-network-nics,check-sec-network-related,check-sec-network-related")]
    [InlineData("nic", false, "check-sec-network-nics,check-sec-network-related")]
    [InlineData("pip", true, "check-sec-network-related,check-sec-network-nics,check-sec-network-related,check-sec-network-related")]
    [InlineData("pip", false, "check-sec-network-related,check-sec-network-nics,check-sec-network-related")]
    public void EachStartSendsItsStepsInOrderAndTheSubnetStepOnlyWhenAnNsgIsNotReadYet(string start, bool subnetNsg, string expected)
    {
        var vm = Net.Vm(subnet: subnetNsg ? Rules(Net.DenyAll(100)) : null, nic: Rules(Net.Allow()));
        var scene = start == "vm" ? vm : start == "nic" ? As(vm, Net.Nic(1), Net.NicType) : As(vm, Net.Pip(1), Net.PublicIpType);
        var (sent, reads) = SecurityRulesProbe.Run(scene);
        Assert.Equal(expected, string.Join(",", sent.Select(s => s.Query)));
        // One request for each step, whatever the number of IDs, and every request names its own subscriptions.
        Assert.All(sent, s => Assert.Equal([Azops.Sub], s.Subscriptions));
        // What the chain read gives the report that the same rows give when they are handed over directly.
        Assert.Equal(Sec.Text(scene.Report()), Sec.Text(Net.Report(scene.Id, scene.Type, reads)));
        Assert.Equal(subnetNsg ? "NoHit" : "Hit", Net.Where(Net.Report(scene.Id, scene.Type, reads), "V1"));
        // Every query asks for IDs in lowercase, and for the NSG of the subnet only in the last step.
        Assert.All(sent, s => Assert.Equal(s.Text, s.Text.Replace(Net.Rg, Net.Rg.ToLowerInvariant())));
        var last = sent[^1].Text;
        Assert.Equal(subnetNsg, last.Contains(Net.SubnetNsg.ToLowerInvariant(), StringComparison.Ordinal) && !last.Contains(Net.NicNsg.ToLowerInvariant(), StringComparison.Ordinal));
    }

    [Fact]
    public void AStepThatThrowsEndsTheChainAndCostsOnlyWhatNeedsIt()
    {
        var scene = Net.Vm(subnet: Rules(Net.DenyAll(100)), nic: Rules(Net.Allow()), os: "Linux", password: false);
        for (var failing = 1; failing <= 4; failing++)
        {
            var at = failing;
            var (sent, reads) = SecurityRulesProbe.Run(scene, (_, n) => n == at ? throw new InvalidOperationException("example fault") : null);
            Assert.Equal(at, sent.Count);
            var report = Net.Report(scene.Id, scene.Type, reads);
            Assert.StartsWith("NotChecked:", Net.Where(report, "V1"));
            Assert.DoesNotContain(NoAllow, Sec.Text(report));
            Assert.DoesNotContain(Allowed, Sec.Text(report));
            Assert.Equal(SecurityStatus.Partial, report.Status);
            // The machine's own setting is lost only with the machine's own row, and IP forwarding only with the network interfaces.
            Assert.Equal(at == 1 ? "NotChecked:Failed" : "Hit", Net.Where(report, "V5"));
            Assert.Equal(at <= 2 ? "NotChecked:Failed" : "NoHit", Net.Where(report, "V4"));
        }
    }

    [Fact]
    public async Task ACancelByTheUserIsNotSwallowed()
    {
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        var budget = new SecurityBudget(cancel.Token, () => TimeSpan.Zero, cancel.Token);
        var reader = new SecurityRulesProbe.Cancelling();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => SecurityRules.ReadNetworkAsync(SecurityRules.Plan(Sec.Vm, Sec.VmType)!, reader, budget));
    }

    [Fact]
    public void MoreIdsThanOneQueryTakesAreNotAskedForAndThatIsNotNone()
    {
        var scene = new Net.Scene();
        scene.Own.AddRange(Net.VmRows([.. Enumerable.Range(1, SecurityRules.MaxNetworkIds + 1).Select(Net.Nic)]));
        var (sent, reads) = SecurityRulesProbe.Run(scene);
        Assert.Single(sent);
        var report = Net.Report(scene.Id, scene.Type, reads);
        Assert.Equal(("NotChecked:NotRead", "NotChecked:NotRead", "NotChecked:NotRead"), (Net.Where(report, "V1"), Net.Where(report, "V2"), Net.Where(report, "V4")));
        Assert.DoesNotContain("attached directly (count)", Sec.Text(report));
    }

    [Fact]
    public void AVirtualNetworkInAnotherSubscriptionIsAskedForThere()
    {
        var vnet = Net.Vnet.Replace(Azops.Sub, Net.OtherSub);
        var scene = Net.Vm(nic: Rules(Net.Allow()));
        scene.Nics.Clear();
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), false, Net.NicNsg, new Net.Ip(Subnet: vnet + "/subnets/default", PublicIp: Net.Pip(1))));
        var related = SecurityRulesProbe.Run(scene).Sent.Single(s => s.Query == "check-sec-network-related");
        Assert.Equal(new[] { Azops.Sub, Net.OtherSub }.Order(), related.Subscriptions.Order());
        Assert.Contains(vnet.ToLowerInvariant(), related.Text);
    }

    [Theory]
    [InlineData("/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm'x")]
    [InlineData("/subscriptions/not-a-guid/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm")]
    [InlineData("/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm/extensions/x")]
    public void AnIdThatDoesNotHaveTheFormOfTheTypeMakesNoRequest(string id)
    {
        var plan = SecurityRules.Plan(id, Sec.VmType)!;
        Assert.True(plan.Unusable);
        var report = SecurityCheck.Evaluate(SecurityRules.ApplyNetwork(Sec.Ev() with { Id = id }, plan, new Dictionary<SourceKind, SecurityRead>()));
        Assert.Contains(report.NotChecked, n => n is { What: NotCheckedWhat.TypeSettings, Why: NotCheckedWhy.TargetNotRecognized });
    }
}

/// <summary>What each step of the network checks would ask for, given what a scene holds.</summary>
internal static class SecurityRulesProbe
{
    private sealed class Reader(Net.Scene scene, List<(string Query, string Text, string[] Subscriptions)> sent, Func<string, int, SecurityRead?>? on) : ISecurityReader
    {
        private int step;

        public Task<SecurityRead> GraphAsync(KqlQuery query, string[] subscriptions, SecurityBudget budget)
        {
            sent.Add((query.Name, query.Text, subscriptions));
            var reads = scene.Reads();
            // The steps in the order of each start; a query is known by its name and by how often it was sent.
            SourceKind[] order = scene.Type == Net.NicType ? [SourceKind.ResourceSettings, SourceKind.NetworkRelated, SourceKind.SubnetNsgs]
                : [SourceKind.ResourceSettings, SourceKind.NetworkInterfaces, SourceKind.NetworkRelated, SourceKind.SubnetNsgs];
            var source = order[Math.Min(step++, order.Length - 1)];
            return Task.FromResult(on?.Invoke(query.Name, sent.Count) ?? reads.GetValueOrDefault(source) ?? Sec.Zero);
        }

        public Task<SecurityRead> ArmListAsync(ArmRead request, SecurityBudget budget) => throw new InvalidOperationException("The network checks make no ARM request.");
        public Task<JsonElement?> ArmObjectAsync(ArmRead request, SecurityBudget budget) => throw new InvalidOperationException("The network checks make no ARM request.");
        public Task<SecurityRead> ArmFieldsAsync(ArmRead request, IReadOnlyList<string> keep, SecurityBudget budget) => throw new InvalidOperationException("The network checks make no ARM request.");
    }

    public sealed class Cancelling : ISecurityReader
    {
        public Task<SecurityRead> GraphAsync(KqlQuery query, string[] subscriptions, SecurityBudget budget) => Task.FromCanceled<SecurityRead>(budget.UserCancel);
        public Task<SecurityRead> ArmListAsync(ArmRead request, SecurityBudget budget) => throw new InvalidOperationException();
        public Task<JsonElement?> ArmObjectAsync(ArmRead request, SecurityBudget budget) => throw new InvalidOperationException();
        public Task<SecurityRead> ArmFieldsAsync(ArmRead request, IReadOnlyList<string> keep, SecurityBudget budget) => throw new InvalidOperationException();
    }

    public static (List<(string Query, string Text, string[] Subscriptions)> Sent, IReadOnlyDictionary<SourceKind, SecurityRead> Reads) Run(Net.Scene scene, Func<string, int, SecurityRead?>? on = null)
    {
        var sent = new List<(string, string, string[])>();
        var budget = new SecurityBudget(CancellationToken.None, () => TimeSpan.FromSeconds(30), CancellationToken.None);
        var reads = SecurityRules.ReadNetworkAsync(SecurityRules.Plan(scene.Id, scene.Type)!, new Reader(scene, sent, on), budget).GetAwaiter().GetResult();
        return (sent, reads);
    }
}
