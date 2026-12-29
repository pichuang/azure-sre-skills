using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzOps.Tests;

// The cases of the second review of the network checks. A check is first a list of entries, one for each smallest
// unit (an IP configuration and a set of ports, or a network interface for V4), each with exactly one result. The
// items, the counts, the JSON and the first line all come from that list, so a result that is known is never left out
// because another one is shown. All data is synthetic.
public partial class SecurityNetworkReview2Tests
{
    private const string Allowed = "NSG settings allow any Internet source";
    private const string NoAllow = "NSG settings show no allow for any Internet source";
    private const string Confirm = "NSG settings need confirmation";
    private const string NotDecided = "NSG settings not decided";
    private const string PartOfPortsName = "An NSG rule allows any Internet source to part of the TCP ports";
    private const string Entries = "IP configuration and port entries";
    private const string Rest = Entries + " of what was not read";

    private static Dictionary<string, object?>[] Rules(params Dictionary<string, object?>[] rules) => rules;
    private static JsonElement Json(SecurityReport report) => JsonDocument.Parse(SecurityOutput.Json(report)).RootElement;
    private static string Config(int nic, string name = "ipconfig1") => $"{Net.Nic(nic)}/ipConfigurations/{name}";

    private static (string Field, string Value)[] JsonFields(JsonElement item) => item.TryGetProperty("fields", out var fields)
        ? [.. fields.EnumerateArray().Select(f => (f.GetProperty("field").GetString()!, f.GetProperty("value").GetString()!))] : [];

    private static JsonElement[] Findings(SecurityReport report, string rule) =>
        [.. Json(report).GetProperty("findings").EnumerateArray().Where(f => f.TryGetProperty("rule", out var r) && r.GetProperty("id").GetString() == rule).Select(f => f.GetProperty("evidence")[0])];

    private static JsonElement[] NotChecked(SecurityReport report, string rule) =>
        [.. Json(report).GetProperty("notChecked").EnumerateArray().Where(n => n.TryGetProperty("rule", out var r) && r.GetProperty("id").GetString() == rule)];

    private static JsonElement[] NoneFound(SecurityReport report, string rule) =>
        [.. Json(report).GetProperty("checkedNoneFound").EnumerateArray().Where(n => n.TryGetProperty("rule", out var r) && r.GetProperty("id").GetString() == rule)];

    /// <summary>Two network interfaces, each with one IP configuration and a public IP, each with its own rules at the network interface.</summary>
    private static Net.Scene Two(Dictionary<string, object?>[]? first, Dictionary<string, object?>[]? second)
    {
        var scene = new Net.Scene();
        scene.Own.AddRange(Net.VmRows([Net.Nic(1), Net.Nic(2)]));
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
        foreach (var (n, rules) in new[] { (1, first), (2, second) })
        {
            var nsg = $"{Net.Rg}/Microsoft.Network/networkSecurityGroups/nsg-nic-{n}";
            scene.Nics.AddRange(Net.NicRows(Net.Nic(n), false, rules is null ? null : nsg, new Net.Ip(Address: $"10.0.0.{n + 3}", PublicIp: Net.Pip(n))));
            scene.Related.Add(Net.PipRow(Net.Pip(n), "Standard", Config(n)));
            if (rules is not null)
                scene.Related.AddRange(Net.NsgRows(nsg, rules));
        }
        return scene;
    }

    // ---- 1. a hit does not take what is not decided or not read off the first line ----

    [Fact]
    public void AHitOnOnePortLeavesTheOtherPortUnderNotCheckedAndOnTheFirstLine()
    {
        // One IP configuration. A rule allows any source to 3389; 22 is left to the default rules.
        var report = Net.Vm(nic: Rules(Net.Allow("3389", name: "rdp"))).Report();
        var hit = Assert.Single(Findings(report, "V1"));
        Assert.Equal("SettingHit", hit.GetProperty("kind").GetString());
        // Each entry is in one place only: 3389 in the hit, 22 under Not checked.
        Assert.Contains(JsonFields(hit), f => f.Field.EndsWith(", TCP 3389", StringComparison.Ordinal) && f.Value.StartsWith(Allowed, StringComparison.Ordinal));
        Assert.DoesNotContain(JsonFields(hit), f => f.Field.EndsWith(", TCP 22", StringComparison.Ordinal));
        var open = Assert.Single(NotChecked(report, "V1"));
        Assert.Equal("NotDecided", open.GetProperty("why").GetString());
        Assert.Contains(JsonFields(open), f => f.Field.EndsWith(", TCP 22", StringComparison.Ordinal) && f.Value.StartsWith(NotDecided, StringComparison.Ordinal));
        Assert.DoesNotContain(JsonFields(open), f => f.Field.EndsWith(", TCP 3389", StringComparison.Ordinal));
        // Both have the numbers of every kind, and they add up.
        foreach (var fields in new[] { JsonFields(hit), JsonFields(open) })
        {
            Assert.Contains((Entries + " (count)", "2"), fields);
            Assert.Contains((Entries + " where NSG settings allow (count)", "1"), fields);
            Assert.Contains((Entries + " not decided (count)", "1"), fields);
        }
        // V2: the rule covers part of the ports, which was read and needs confirmation. Nothing of V2 is open.
        Assert.Empty(NotChecked(report, "V2"));
        Assert.Equal(1, report.SettingsNotChecked);
        Assert.Contains("1 setting check not checked", Sec.Text(report).Split('\n')[0]);
        Assert.Equal(1, Json(report).GetProperty("settingsNotChecked").GetInt32());
    }

    [Fact]
    public void AHitOnOneNetworkInterfaceLeavesTheOneThatWasNotCheckedOnTheFirstLineEvenWhenEverySourceIsComplete()
    {
        // nic-1 allows every TCP port. The public IP of nic-2 names another IP configuration.
        var scene = Two(Rules(Net.Allow("*", name: "open")), Rules(Net.Allow("*", name: "open")));
        scene.Related.RemoveAll(r => r.Contains("pip-2", StringComparison.Ordinal));
        scene.Related.Add(Net.PipRow(Net.Pip(2), "Standard", Config(2, "another")));
        var report = scene.Report();
        Assert.All(report.Sources.Where(s => s.Source is SourceKind.ResourceSettings or SourceKind.NetworkInterfaces or SourceKind.NetworkRelated), s => Assert.Equal(SourceState.Complete, s.State));
        foreach (var rule in new[] { "V1", "V2" })
        {
            var hit = Assert.Single(Findings(report, rule));
            Assert.Equal("SettingHit", hit.GetProperty("kind").GetString());
            Assert.All(JsonFields(hit).Where(f => f.Field.Contains(" TCP ", StringComparison.Ordinal) && f.Field.StartsWith("network interface", StringComparison.Ordinal)), f => Assert.Contains("\"nic-1\"", f.Field));
            var open = Assert.Single(NotChecked(report, rule));
            Assert.Equal("ScopePartial", open.GetProperty("why").GetString());
            Assert.All(JsonFields(open).Where(f => f.Field.Contains(" TCP ", StringComparison.Ordinal) && f.Field.StartsWith("network interface", StringComparison.Ordinal)), f =>
            {
                Assert.Contains("\"nic-2\"", f.Field);
                Assert.StartsWith("NotChecked: the attachment of the public IP does not agree", f.Value);
            });
        }
        Assert.Equal(2, report.SettingsNotChecked);
        Assert.Contains("2 setting checks not checked", Sec.Text(report).Split('\n')[0]);
    }

    [Fact]
    public void OneRuleIdIsCountedOnceOnTheFirstLine()
    {
        var notChecked = Json(Net.Vm(nic: Rules(Net.Allow("3389", name: "rdp"))).Report()).GetProperty("notChecked").EnumerateArray()
            .Where(n => n.TryGetProperty("rule", out _)).Select(n => n.GetProperty("rule").GetProperty("id").GetString()).ToArray();
        Assert.Equal(notChecked.Distinct().Count(), notChecked.Length);
    }

    [Fact]
    public void TwoLinesOfOneRuleUnderNotCheckedAreOneCheckOnTheFirstLine()
    {
        // The count is of rule IDs, whatever gives the lines: here two results of one rule that were not read, for two reasons.
        var report = Net.Vm(nic: Rules(Net.Allow("3389", name: "rdp"))).Report();
        var rule = report.NotChecked.First(n => n.Rule?.Id == "V1").Rule!;
        var twice = SecurityCheck.Evaluate(Sec.Ev(settings:
        [
            new SettingResult(rule, SettingOutcome.NotRead) { Why = NotCheckedWhy.ScopePartial },
            new SettingResult(rule, SettingOutcome.NotRead) { Why = NotCheckedWhy.NotDecided }
        ]) with { SettingsSupported = true });
        Assert.Equal(2, twice.NotChecked.Count(n => n.Rule?.Id == "V1"));
        Assert.Equal(1, twice.SettingsNotChecked);
        Assert.Contains("1 setting check not checked", Sec.Text(twice).Split('\n')[0]);
    }

    [Fact]
    public void AHitKeepsTheNameOfTheCheckWhenAnotherEntryIsAnAllowForPartOfThePorts()
    {
        // nic-1 allows every TCP port: a hit. nic-2 allows any Internet source to one port: that entry needs confirmation, and the item is the hit.
        var report = Two(Rules(Net.Allow("*", name: "open")), Rules(Net.Allow("443", name: "any-443"))).Report();
        var hit = report.Findings.Single(f => f.Rule?.Id == "V2");
        Assert.Equal("All network ports should be restricted on network security groups associated to your virtual machine", hit.Rule!.Name);
        Assert.Equal("SettingHit", Assert.Single(Findings(report, "V2")).GetProperty("kind").GetString());
        var fields = JsonFields(Assert.Single(Findings(report, "V2")));
        Assert.Contains((Entries + " where NSG settings allow (count)", "1"), fields);
        Assert.Contains((Entries + " that need confirmation (count)", "1"), fields);
        Assert.Contains(fields, f => f.Field.Contains("\"nic-2\"", StringComparison.Ordinal) && f.Value.Contains("rule \"any-443\" allows any Internet source and covers only part of the TCP ports", StringComparison.Ordinal));
    }

    [Fact]
    public void AHitOnIpForwardingLeavesWhatCouldNotBeJudgedOnTheFirstLine()
    {
        var scene = new Net.Scene();
        scene.Own.AddRange(Net.VmRows([Net.Nic(1), Net.Nic(2), Net.Nic(3)]));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), true, null, new Net.Ip()));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(2), null, null, new Net.Ip(Address: "10.0.0.5")));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(3), false, null, new Net.Ip(Address: "10.0.0.6")));
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
        var report = scene.Report();
        var hit = Assert.Single(Findings(report, "V4"));
        var open = Assert.Single(NotChecked(report, "V4"));
        Assert.Equal("FieldUnknown", open.GetProperty("why").GetString());
        foreach (var fields in new[] { JsonFields(hit), JsonFields(open) })
        {
            Assert.Contains(("network interfaces with enableIPForwarding = true (count)", "1"), fields);
            Assert.Contains(("network interfaces with enableIPForwarding = false (count)", "1"), fields);
            Assert.Contains(("network interfaces whose enableIPForwarding was not returned (count)", "1"), fields);
        }
        Assert.Contains(report.NotChecked, n => n.Rule?.Id == "V4");
        Assert.True(report.SettingsNotChecked >= 1);
    }

    // ---- 2. a deny of part does not hide an allow for any source ----

    [Fact]
    public void ADenyOfPartBeforeAnAllowForAnySourceKeepsTheNameOfThatAllowAndTheNameOfTheCheck()
    {
        var report = Net.Vm(nic: Rules(Net.Rule("no-ssh", 100, "Deny", "22"), Net.Allow("443", "*", 110, "any-443"), Net.Allow("*", "*", 120, "open"))).Report();
        Assert.Equal("Unconfirmed", Net.Where(report, "V2"));
        Assert.Equal(PartOfPortsName, report.Findings.Single(f => f.Rule?.Id == "V2").Rule!.Name);
        Assert.Equal(Confirm + " (network interface NSG: rule \"any-443\" allows any Internet source and covers only part of the TCP ports; " +
            "rule \"no-ssh\" denies part of it before rule \"open\", which allows all of it; subnet: no NSG)", Net.Line(report, "V2", "every TCP port"));
        // With more allows before the one that ends the walk, each kind is counted.
        var more = Net.Vm(nic: Rules(Net.Allow("80", "203.0.113.0/24", 100, "office-web"), Net.Rule("no-ssh", 110, "Deny", "22"), Net.Allow("443", "*", 120, "any-443"),
            Net.Allow("8443", "*", 130, "any-8443"), Net.Allow("*", "*", 140, "open"))).Report();
        Assert.Equal(PartOfPortsName, more.Findings.Single(f => f.Rule?.Id == "V2").Rule!.Name);
        Assert.Equal(Confirm + " (network interface NSG: rule \"any-443\" allows any Internet source and covers only part of the TCP ports; " +
            "rule \"no-ssh\" denies part of it before rule \"open\", which allows all of it; 1 more rule allows any Internet source to part of the TCP ports; " +
            "1 more rule allows some source addresses; subnet: no NSG)", Net.Line(more, "V2", "every TCP port"));
        // A deny of part and nothing else before the allow: the allow is named too, and the check keeps its own name.
        var plain = Net.Vm(nic: Rules(Net.Rule("no-ssh", 100, "Deny", "22"), Net.Allow("*", "*", 120, "open"))).Report();
        Assert.NotEqual(PartOfPortsName, plain.Findings.Single(f => f.Rule?.Id == "V2").Rule!.Name);
        Assert.Equal(Confirm + " (network interface NSG: rule \"no-ssh\" denies part of it before rule \"open\", which allows all of it; subnet: no NSG)", Net.Line(plain, "V2", "every TCP port"));
    }

    [Fact]
    public void BothLayersAreSaidAlsoWhenOneOfThemDeniesOrWasNotRead()
    {
        // The subnet denies and the network interface allows: no allow, and the allow that was read is said beside it.
        var denied = Net.Vm(subnet: Rules(Net.DenyAll(100, "closed")), nic: Rules(Net.Allow("*", name: "open"))).Report();
        Assert.Equal("NoHit", Net.Where(denied, "V2"));
        Assert.Equal(NoAllow + " (subnet NSG: rule \"closed\" denies it; network interface NSG: rule \"open\" allows any Internet source)", Net.Line(denied, "V2", "every TCP port"));
        // The NSG of the subnet did not come back. The unit is not checked, and what the other layer says is kept.
        var scene = Net.Vm(subnet: Rules(Net.DenyAll(100)), nic: Rules(Net.Allow("*", name: "open")));
        scene.SubnetNsgs.Clear();
        scene.Change[SourceKind.SubnetNsgs] = r => r;
        var missing = scene.Report();
        Assert.Equal("NotChecked:ScopePartial", Net.Where(missing, "V2"));
        Assert.Equal("NotChecked: not returned or not usable: the NSG of the subnet; network interface NSG: rule \"open\" allows any Internet source", Net.Line(missing, "V2", "every TCP port"));
    }

    // ---- what is known is listed beside what is not ----

    [Fact]
    public void AnIpConfigurationWithoutAnyNsgIsListedAlsoWhenAnotherNetworkInterfaceDidNotComeBack()
    {
        var scene = Two(null, null);
        scene.Nics.RemoveAll(r => r.Contains("nic-2", StringComparison.Ordinal));
        scene.Related.RemoveAll(r => r.Contains("pip-2", StringComparison.Ordinal));
        var report = scene.Report();
        // What was read whole is a fact that is said, and the item says that the read was not complete.
        var finding = report.Findings.Single(f => f.Rule?.Id == "V1");
        Assert.Equal(EvidenceKind.SettingUnconfirmed, finding.Evidence[0].Kind);
        Assert.Equal(NotCheckedWhy.ScopePartial, finding.Evidence[0].Gap);
        Assert.StartsWith("no NSG at the subnet and none at the network interface", Net.Line(report, "V1", "\"nic-1\", IP configuration \"ipconfig1\" (IPv4), TCP 22"));
        var open = Assert.Single(NotChecked(report, "V1"));
        Assert.Equal("ScopePartial", open.GetProperty("why").GetString());
        // The network interface that is missing has entries nobody can count: that is said, and no number is given for them.
        foreach (var fields in new[] { JsonFields(Findings(report, "V1")[0]), JsonFields(open) })
        {
            Assert.Contains((Entries + " (count)", "2"), fields);
            Assert.Contains((Entries + " that need confirmation (count)", "2"), fields);
            Assert.Contains((Rest, "not known"), fields);
            Assert.DoesNotContain(fields, f => f.Field == Entries + " not checked (count)");
        }
        Assert.Contains("network interfaces that did not come back (count) = 1", Sec.Text(report));
        Assert.Empty(NoneFound(report, "V1"));
    }

    [Fact]
    public void WithANetworkInterfaceThatDidNotComeBackTheKnownNumberIsGivenAndTheRestIsNotKnown()
    {
        var scene = Two(Rules(Net.Allow("3389", "203.0.113.0/24", name: "office"), Net.DenyAll()), Rules(Net.DenyAll(100)));
        scene.Nics.RemoveAll(r => r.Contains("nic-2", StringComparison.Ordinal));
        scene.Related.RemoveAll(r => r.Contains("pip-2", StringComparison.Ordinal) || r.Contains("nsg-nic-2", StringComparison.Ordinal));
        var report = scene.Report();
        var needs = JsonFields(Assert.Single(Findings(report, "V1")));
        var open = JsonFields(Assert.Single(NotChecked(report, "V1")));
        foreach (var fields in new[] { needs, open })
        {
            Assert.Contains((Entries + " (count)", "2"), fields);
            Assert.Contains((Entries + " that need confirmation (count)", "1"), fields);
            Assert.Contains((Entries + " not checked (count)", "1"), fields);
            Assert.Contains((Rest, "not known"), fields);
        }
        // Port 22 of nic-1 has a rule that denies it. From a reading that is not whole that is not "no allow": the entry is not checked, and the rule that was read is still said.
        Assert.Contains(open, f => f.Field.EndsWith(", TCP 22", StringComparison.Ordinal) &&
            f.Value == "NotChecked: the read was not whole, so nothing is concluded for this entry (network interface NSG: rule \"deny-everything\" denies it)");
        Assert.DoesNotContain(NoAllow, Sec.Text(report) + SecurityOutput.Json(report));
        Assert.Empty(NoneFound(report, "V1"));
        Assert.Contains(Rest + " = not known", Sec.Text(report));
    }

    [Fact]
    public void WithoutAHitIpForwardingGivesBothReasonsAndBothNumbers()
    {
        // nic-1 is off, nic-2 came back without the value, nic-3 did not come back.
        var scene = new Net.Scene();
        scene.Own.AddRange(Net.VmRows([Net.Nic(1), Net.Nic(2), Net.Nic(3)]));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), false, null, new Net.Ip()));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(2), null, null, new Net.Ip(Address: "10.0.0.5")));
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
        var report = scene.Report();
        var open = Assert.Single(NotChecked(report, "V4"));
        Assert.Equal("ScopePartial", open.GetProperty("why").GetString());
        var fields = JsonFields(open);
        Assert.Contains(("network interfaces in the machine's list (count)", "3"), fields);
        Assert.Contains(("network interfaces that did not come back (count)", "1"), fields);
        Assert.Contains(("network interfaces whose enableIPForwarding was not returned (count)", "1"), fields);
        Assert.Contains(("network interfaces with enableIPForwarding = false (count)", "1"), fields);
        Assert.Contains(("network interfaces with enableIPForwarding = true (count)", "0"), fields);
        Assert.Empty(NoneFound(report, "V4"));
    }

    [Fact]
    public void TwelveLinesAreTheMostForOneItemAndEachItemCountsWhatItLeavesOutByKind()
    {
        // Thirteen network interfaces. Each allows some sources to 3389 and leaves 22 to the default rules... with a limit on source ports, so no two lines are the same.
        var scene = new Net.Scene();
        scene.Own.AddRange(Net.VmRows([.. Enumerable.Range(1, 13).Select(Net.Nic)]));
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
        foreach (var n in Enumerable.Range(1, 13))
        {
            var nsg = $"{Net.Rg}/Microsoft.Network/networkSecurityGroups/nsg-nic-{n}";
            scene.Nics.AddRange(Net.NicRows(Net.Nic(n), false, nsg, new Net.Ip(Address: $"10.0.0.{n + 3}", PublicIp: Net.Pip(n))));
            scene.Related.Add(Net.PipRow(Net.Pip(n), "Standard", Config(n)));
            scene.Related.AddRange(Net.NsgRows(nsg, Net.Allow("3389", "203.0.113.0/24", name: $"office-{n}"), Net.Rule($"odd-{n}", 200, "Deny", "22", source: "AzureCloud")));
        }
        var text = Sec.Text(scene.Report()).Split('\n');
        var needs = text.Single(l => l.Contains("TCP 3389 = " + Confirm, StringComparison.Ordinal));
        Assert.Equal(12, Regex.Count(needs, "TCP 3389 = "));
        Assert.Contains("not listed in the text: NSG settings need confirmation (entries not listed of all) = 1 of 13", needs);
        Assert.DoesNotContain("TCP 22 = ", needs);
        var open = text.Single(l => l.Contains("TCP 22 = " + NotDecided, StringComparison.Ordinal));
        Assert.Equal(12, Regex.Count(open, "TCP 22 = "));
        Assert.Contains("not listed in the text: NSG settings not decided (entries not listed of all) = 1 of 13", open);
    }

    // ---- the setting checks of the other types ----

    [Fact]
    public void ASettingCheckOfAnotherTypeThatFoundSomethingAndCouldNotJudgeTheRestIsOnTheFirstLine()
    {
        // K5: an enabled audit log, and another log of the same list that can't be judged.
        var report = Cfg.Report(Cfg.Vault, arm: (SourceKind.DiagnosticSettings, Sec.Rows(Cfg.Diagnostic("one", ("AuditEvent", null, true), ("Unknown-Category", null, true)))));
        Assert.Contains(report.NotChecked, n => n.Rule?.Id == "K5" && n.Why == NotCheckedWhy.FieldUnknown);
        Assert.DoesNotContain(report.CheckedNoneFound, n => n.Rule?.Id == "K5");
        Assert.Equal(report.NotChecked.Where(n => n.What == NotCheckedWhat.Setting).Select(n => n.Rule!.Id).Distinct().Count(), report.SettingsNotChecked);
        Assert.True(report.SettingsNotChecked >= 1);
    }

    // ---- every combination keeps the same promises ----
    // This one reads the report only: it checks that what is printed agrees with itself, over rule sets that also depend
    // on the IP version. What each entry has to be, worked out from the scene and not from the report, is checked in
    // SecurityNetworkReview3Tests.EveryCombinationGivesTheEntriesAndTheResultsThatTheModelExpects.

    [GeneratedRegex(@"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|[0-9a-f]*::[0-9a-f:]*")]
    private static partial Regex AnAddress();

    private static readonly Func<int, Dictionary<string, object?>[]?>[] RuleSets =
    [
        _ => null,
        _ => [],
        n => [Net.Allow("*", name: $"open-{n}")],
        n => [Net.Allow("3389", name: $"rdp-{n}")],
        n => [Net.Allow("80,443", name: $"web-{n}"), Net.DenyAll()],
        n => [Net.Allow("3389", "203.0.113.0/24", name: $"office-{n}"), Net.DenyAll()],
        n => [Net.Allow("22", "198.51.100.0/24", name: $"office-ssh-{n}")],
        _ => [Net.DenyAll(100)],
        n => [Net.Rule($"no-ssh-{n}", 100, "Deny", "22"), Net.Allow("443", "*", 110, $"any-443-{n}"), Net.Allow("*", "*", 120, $"open-{n}")],
        n => [Net.Allow("80", "203.0.113.0/24", 100, $"office-web-{n}"), Net.Allow("443", "*", 110, $"any-443-{n}"), Net.DenyAll()],
        n => [Net.Rule($"dns-{n}", 300, "Allow", port: "53", protocol: "Udp")],
        n => [Net.Allow("3389", "AzureCloud", name: $"tagged-{n}")],
        n => [Net.Rule($"tag-deny-{n}", 100, "Deny", source: "AzureCloud"), Net.DenyAll(200)],
        n => [Net.Rule($"broken-{n}", 100, "Allow", set: ("ruleAccess", "Maybe")), Net.DenyAll(200)],
        n => [Net.Rule($"low-{n}", 99, "Deny", "*", protocol: "*"), Net.Allow("*", priority: 200, name: $"open-{n}")]
    ];

    /// <summary>
    /// One machine put together from a seed: 1 to 3 network interfaces, rules at both layers, and gaps in what was read.
    /// Gap says that the reading as a whole is not whole: a network interface did not come back, or a row came that was
    /// not asked for. A public IP or an NSG that is missing leaves its own entries not checked and is not such a gap.
    /// NicGap is the first of the two alone, which is all that the check of IP forwarding depends on.
    /// </summary>
    private static (Net.Scene Scene, bool Gap, bool NicGap) Random(int seed)
    {
        var random = new Random(seed);
        var scene = new Net.Scene();
        var nics = random.Next(1, 4);
        var (gap, nicGap) = (false, false);
        scene.Own.AddRange(Net.VmRows([.. Enumerable.Range(1, nics).Select(Net.Nic)], random.Next(4) == 0 ? "Linux" : "Windows", random.Next(3) switch { 0 => true, 1 => false, _ => null }));
        var subnetRules = RuleSets[random.Next(RuleSets.Length)](0);
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, subnetRules is null ? null : Net.SubnetNsg)));
        if (subnetRules is not null)
        {
            // The NSG of the subnet is sometimes missing, and then its step came back empty.
            if (random.Next(8) == 0)
                scene.Change[SourceKind.SubnetNsgs] = r => r;
            else
                scene.SubnetNsgs.AddRange(Net.NsgRows(Net.SubnetNsg, subnetRules));
        }
        var pip = 0;
        foreach (var n in Enumerable.Range(1, nics))
        {
            var rules = RuleSets[random.Next(RuleSets.Length)](n);
            var nsg = $"{Net.Rg}/Microsoft.Network/networkSecurityGroups/nsg-nic-{n}";
            object? forwarding = random.Next(6) switch { 0 => true, 1 => null, 2 => "yes", _ => false };
            var ips = Enumerable.Range(1, random.Next(1, 3)).Select(i =>
            {
                var v6 = random.Next(5) == 0;
                return new Net.Ip($"ipconfig{i}", v6 ? "IPv6" : "IPv4", v6 ? $"fd00::{n}{i}" : $"10.0.{n}.{i + 3}", PublicIp: random.Next(4) == 0 ? null : Net.Pip(++pip));
            }).ToArray();
            // A network interface that did not come back at all.
            if (random.Next(7) == 0)
            {
                (gap, nicGap) = (true, true);
                continue;
            }
            scene.Nics.AddRange(Net.NicRows(Net.Nic(n), forwarding, rules is null ? null : nsg, ips));
            foreach (var ip in ips.Where(ip => ip.PublicIp is not null))
                switch (random.Next(12))
                {
                    case 0: break;
                    case 1: scene.Related.Add(Net.PipRow(ip.PublicIp!, "Standard", Config(n, "another"))); break;
                    case 2: scene.Related.Add(Net.PipRow(ip.PublicIp!, "Standard", null)); break;
                    default: scene.Related.Add(Net.PipRow(ip.PublicIp!, random.Next(5) == 0 ? "Basic" : "Standard", Config(n, ip.Name))); break;
                }
            if (rules is not null)
            {
                if (random.Next(8) != 0)
                    scene.Related.AddRange(random.Next(10) == 0 ? [Net.NsgWithoutList(nsg)] : Net.NsgRows(nsg, rules));
            }
        }
        // A row of something that was not asked for.
        if (random.Next(10) == 0)
        {
            gap = true;
            scene.Related.Add(Net.PipRow(Net.Pip(99), "Standard", null));
        }
        return (scene, gap, nicGap);
    }

    [Fact]
    public void EveryCombinationKeepsThePromisesOfTheNetworkChecks()
    {
        var entry = new Regex(@"^network interface ""(nic-\d+)"", IP configuration ""(ipconfig\d+)"" \(IPv[46]\), (TCP 22|TCP 3389|every TCP port)$");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var seed = 1; seed <= 400; seed++)
        {
            var (scene, gap, nicGap) = Random(seed);
            var report = scene.Report();
            var text = Sec.Text(report);
            var json = SecurityOutput.Json(report);
            var open = new HashSet<string>(StringComparer.Ordinal);
            foreach (var rule in new[] { "V1", "V2", "V4" })
            {
                var items = (Findings: Findings(report, rule), Open: NotChecked(report, rule), None: NoneFound(report, rule));
                var all = items.Findings.Concat(items.Open).Concat(items.None).ToArray();
                Assert.True(all.Length is 1 or 2, $"seed {seed}: {rule} has {all.Length} items");
                Assert.True(items.Findings.Length <= 1 && items.Open.Length <= 1 && items.None.Length <= 1, $"seed {seed}: {rule} is twice in one place");
                // "None found" is the whole answer or it is not given.
                if (items.None.Length == 1)
                    Assert.True(all.Length == 1, $"seed {seed}: {rule} is none found and something else");
                if (rule == "V4")
                {
                    if (items.Open.Length == 1)
                        open.Add(rule);
                    // Each network interface has one result, and every item of the check gives the same numbers.
                    foreach (var item in all)
                    {
                        var fields = JsonFields(item);
                        int Number(string label) => fields.Where(f => f.Field == label).Select(f => int.Parse(f.Value, CultureInfo.InvariantCulture)).SingleOrDefault();
                        var (on, off) = (Number("network interfaces with enableIPForwarding = true (count)"), Number("network interfaces with enableIPForwarding = false (count)"));
                        var unjudged = Number("network interfaces whose enableIPForwarding was not returned (count)") + Number("network interfaces whose enableIPForwarding has a value azops does not recognize (count)");
                        var whole = Number("network interfaces that came back whole (count)");
                        var gone = Number("network interfaces that did not come back (count)") + Number("network interfaces that came back and are not whole (count)");
                        Assert.True(whole + gone == Number("network interfaces in the machine's list (count)"), $"seed {seed}: V4 loses a network interface of the list");
                        if (whole > 0)
                            Assert.True(on + off + unjudged == whole, $"seed {seed}: V4 numbers {on}+{off}+{unjudged} are not {whole}");
                        if (items.Findings.Contains(item))
                            Assert.True(on == fields.Count(f => f.Field.EndsWith(": enableIPForwarding", StringComparison.Ordinal)), $"seed {seed}: V4 does not list each hit");
                        Assert.True((on > 0) == (items.Findings.Length == 1), $"seed {seed}: V4 hit and number differ");
                        Assert.True((unjudged + gone > 0) == (items.Open.Length == 1), $"seed {seed}: V4 open part and numbers differ");
                        if (unjudged + gone > 0)
                            Assert.True(items.Open.Length == 1, $"seed {seed}: V4 could not judge a network interface and is not under Not checked");
                    }
                    // A row that was not asked for is not a network interface: only a network interface that did not come back matters here.
                    if (nicGap)
                        Assert.True(items.None.Length == 0, $"seed {seed}: V4 is none found with a gap");
                    seen.Add($"{rule}:{items.Findings.Length}{items.Open.Length}{items.None.Length}");
                    continue;
                }
                var lines = all.SelectMany(i => JsonFields(i).Where(f => entry.IsMatch(f.Field))).ToArray();
                // 1. Each entry is in one place and has one result.
                Assert.True(lines.Select(l => l.Field).Distinct().Count() == lines.Length, $"seed {seed}: {rule} has an entry twice");
                int Kind(string start) => lines.Count(l => l.Value.StartsWith(start, StringComparison.Ordinal));
                var kinds = new (string Label, int Count)[]
                {
                    (" where NSG settings allow (count)", Kind(Allowed)),
                    (" that need confirmation (count)", Kind(Confirm) + Kind("no NSG at the subnet and none at the network interface")),
                    (" not decided (count)", Kind(NotDecided)), (" not checked (count)", Kind("NotChecked")),
                    (" where NSG settings show no allow (count)", Kind(NoAllow))
                };
                Assert.True(kinds.Sum(k => k.Count) == lines.Length, $"seed {seed}: {rule} has an entry of no kind");
                // 2. Every item of the check gives the same numbers, and they are those of the entries.
                if (lines.Length > 0)
                    foreach (var item in all)
                    {
                        var fields = JsonFields(item);
                        Assert.Contains((Entries + " (count)", lines.Length.ToString(CultureInfo.InvariantCulture)), fields);
                        foreach (var (label, count) in kinds)
                            if (count > 0)
                                Assert.Contains((Entries + label, count.ToString(CultureInfo.InvariantCulture)), fields);
                            else
                                Assert.DoesNotContain(fields, f => f.Field == Entries + label);
                    }
                // 3. Anything that is not decided or not checked puts the check under Not checked, with those entries there and nowhere else.
                var undecided = lines.Where(l => l.Value.StartsWith(NotDecided, StringComparison.Ordinal) || l.Value.StartsWith("NotChecked", StringComparison.Ordinal)).ToArray();
                if (undecided.Length > 0)
                {
                    Assert.True(items.Open.Length == 1, $"seed {seed}: {rule} has entries that are not decided and is not under Not checked");
                    Assert.True(undecided.All(l => JsonFields(items.Open[0]).Contains(l)), $"seed {seed}: {rule} has an open entry outside Not checked");
                }
                if (items.Open.Length == 1)
                {
                    open.Add(rule);
                    Assert.DoesNotContain(JsonFields(items.Open[0]), l => entry.IsMatch(l.Field) && !undecided.Contains(l) && items.Findings.Length == 1);
                }
                // 4. An allow, and what needs confirmation because of a rule, names a rule.
                foreach (var line in lines.Where(l => l.Value.StartsWith(Allowed, StringComparison.Ordinal) || l.Value.StartsWith(Confirm, StringComparison.Ordinal)))
                    Assert.True(Regex.IsMatch(line.Value, @"rule ""[a-z0-9-]+"" allows") || Regex.IsMatch(line.Value, @"NSG: rule ""[a-z0-9-]+""[;)]"), $"seed {seed}: {rule} allows without a rule: {line.Value}");
                // 5. A hit is an item, whatever else there is.
                if (Kind(Allowed) > 0)
                    Assert.True(items.Findings.Length == 1 && items.Findings[0].GetProperty("kind").GetString() == "SettingHit", $"seed {seed}: {rule} lost a hit");
                // 6. While something was not read, the check is never "none found".
                if (gap)
                    Assert.True(items.None.Length == 0, $"seed {seed}: {rule} is none found with a gap");
                seen.Add($"{rule}:{items.Findings.Length}{items.Open.Length}{items.None.Length}");
            }
            // 7. The first line counts each check that has anything open, once.
            var v5 = NotChecked(report, "V5").Length;
            Assert.True(report.SettingsNotChecked == open.Count + v5, $"seed {seed}: first line {report.SettingsNotChecked}, open {open.Count + v5}");
            if (report.SettingsNotChecked > 0)
                Assert.Contains($"{report.SettingsNotChecked} setting check", text.Split('\n')[0]);
            // 8. No address in anything that is printed.
            Assert.False(AnAddress().IsMatch(text), $"seed {seed}: an address in the text");
            Assert.False(AnAddress().IsMatch(json), $"seed {seed}: an address in the JSON");
            Assert.DoesNotContain("/ipConfigurations/", text + json, StringComparison.OrdinalIgnoreCase);
            // 9. The order of the rows changes nothing.
            if (seed % 4 == 0)
            {
                scene.Own.Reverse();
                scene.Nics.Reverse();
                scene.Related.Reverse();
                scene.SubnetNsgs.Reverse();
                Assert.True(text == Sec.Text(scene.Report()), $"seed {seed}: the order of the rows changed the report");
            }
        }
        // The seeds reach every shape: a finding alone, a finding with an open part, an open part alone, and none found.
        string[] shapes = ["V1:100", "V1:110", "V1:010", "V1:001", "V2:100", "V2:110", "V2:010", "V2:001", "V4:100", "V4:110", "V4:010", "V4:001"];
        Assert.True(shapes.All(seen.Contains), "the seeds never gave: " + string.Join(", ", shapes.Except(seen)));
    }
}
