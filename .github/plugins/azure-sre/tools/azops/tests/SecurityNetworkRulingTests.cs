using System.Text.Json;

namespace AzOps.Tests;

// What the network checks say when the NSG settings do not decide. With evidence (a rule of the NSG allows something,
// or no NSG filters) the check needs confirmation. Without evidence (azops just can't tell) it is not checked. Neither
// is ever "no allow". All data is synthetic.
public class SecurityNetworkRulingTests
{
    private const string Allowed = "NSG settings allow any Internet source";
    private const string NoAllow = "NSG settings show no allow for any Internet source";
    private const string Confirm = "NSG settings need confirmation";
    private const string NotDecided = "NSG settings not decided";
    private const string AllPortsName = "All network ports should be restricted on network security groups associated to your virtual machine";
    private const string PartOfPortsName = "An NSG rule allows any Internet source to part of the TCP ports";

    private static Dictionary<string, object?>[] Rules(params Dictionary<string, object?>[] rules) => rules;
    // A rule that has no part in a TCP flow, so the NSG has rules and none of them decides.
    private static Dictionary<string, object?> Dns => Net.Rule("dns", 300, "Allow", port: "53", protocol: "Udp");
    private static JsonElement Json(SecurityReport report) => JsonDocument.Parse(SecurityOutput.Json(report)).RootElement;

    /// <summary>A machine with several network interfaces, one IP configuration with a public IP each, all with the same NSG at the network interface.</summary>
    private static Net.Scene Machine(int nics, params Dictionary<string, object?>[] rules)
    {
        var scene = new Net.Scene();
        scene.Own.AddRange(Net.VmRows([.. Enumerable.Range(1, nics).Select(Net.Nic)]));
        foreach (var n in Enumerable.Range(1, nics))
        {
            scene.Nics.AddRange(Net.NicRows(Net.Nic(n), false, Net.NicNsg, new Net.Ip(Address: $"10.0.0.{n + 3}", PublicIp: Net.Pip(n))));
            scene.Related.Add(Net.PipRow(Net.Pip(n), "Standard", Net.Nic(n) + "/ipConfigurations/ipconfig1"));
        }
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
        scene.Related.AddRange(Net.NsgRows(Net.NicNsg, rules));
        return scene;
    }

    // ---- 1. only the default rules are left ----

    [Fact]
    public void WhenOnlyTheDefaultRulesAreLeftTheCheckIsNotCheckedWithoutASeverityAndSaysWhy()
    {
        var report = Net.Vm(subnet: Rules(Dns)).Report();
        Assert.Equal(("NotChecked:NotDecided", "NotChecked:NotDecided"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
        Assert.DoesNotContain(report.Findings, f => f.Rule?.Id is "V1" or "V2");
        var text = Sec.Text(report);
        Assert.DoesNotContain("Setting check V", text);
        // The three things: no rule of the NSG allows the flow; the default rules decide; AllowVnetInBound uses a tag whose range depends on routes that were not read.
        var line = Net.Line(report, "V1", "TCP 3389");
        Assert.Equal(NotDecided + " (subnet NSG: no rule of the NSG itself allows this flow and none denies all of it, so its default rules decide; the default rule AllowVnetInBound " +
            "uses the VirtualNetwork tag, whose range depends on routes, and azops does not read routes; network interface: no NSG)", line);
        Assert.Equal(line, Net.Line(report, "V1", "TCP 22"));
        // The way to confirm by hand, and the count on the first line.
        Assert.Contains(": NotDecided (", text);
        Assert.Contains("The NSG settings that azops read do not decide this, so nothing is said about it.", text);
        Assert.Contains("Effective security rules", text);
        Assert.Contains("Network Watcher > IP flow verify", text);
        Assert.Equal(2, report.SettingsNotChecked);
        Assert.Contains("2 setting checks not checked", text);
        Assert.DoesNotContain(NoAllow, text);
        Assert.DoesNotContain(Allowed, text);
        var notChecked = Json(report).GetProperty("notChecked").EnumerateArray().Where(n => n.TryGetProperty("rule", out _)).ToArray();
        Assert.Equal(["V1", "V2"], notChecked.Select(n => n.GetProperty("rule").GetProperty("id").GetString()));
        Assert.All(notChecked, n => Assert.Equal("NotDecided", n.GetProperty("why").GetString()));
        Assert.Equal(2, Json(report).GetProperty("settingsNotChecked").GetInt32());
        // An NSG without any rule is the same case.
        Assert.Equal("NotChecked:NotDecided", Net.Where(Net.Vm(nic: Rules()).Report(), "V1"));
    }

    [Theory]
    // A rule that allows something azops can't size is evidence. A rule that denies something azops can't size is not.
    [InlineData("tag", "Allow", "Unconfirmed")]
    [InlineData("tag", "Deny", "NotChecked:NotDecided")]
    [InlineData("group", "Allow", "Unconfirmed")]
    [InlineData("group", "Deny", "NotChecked:NotDecided")]
    [InlineData("sourcePort", "Allow", "Unconfirmed")]
    [InlineData("sourcePort", "Deny", "NotChecked:NotDecided")]
    [InlineData("unreadable", "Allow", "NotChecked:NotDecided")]
    [InlineData("duplicate", "Allow", "NotChecked:NotDecided")]
    public void WhatCanNotBeDecidedNeedsConfirmationOnlyWhenARuleAllowsSomething(string what, string access, string expected)
    {
        var rule = what switch
        {
            "tag" => Net.Rule("odd", 200, access, source: "AzureCloud"),
            "group" => Net.Rule("odd", 200, access, set: [("sourceGroupCount", 1), ("sourcePrefix", null)]),
            "sourcePort" => Net.Rule("odd", 200, access, sourcePort: "1024-65535"),
            "unreadable" => Net.Rule("odd", 200, access, set: ("ruleAccess", "Maybe")),
            _ => Net.Rule("odd", 200, access)
        };
        var rules = what == "duplicate" ? Rules(rule, Net.DenyAll(200)) : Rules(rule);
        var report = Net.Vm(nic: rules).Report();
        Assert.Equal(expected, Net.Where(report, "V1"));
        Assert.StartsWith(expected == "Unconfirmed" ? Confirm : NotDecided, Net.Line(report, "V1", "TCP 3389"));
        Assert.DoesNotContain(NoAllow, Sec.Text(report));
        // A rule that allows part of it, before one azops can't read: the evidence stays.
        if (expected != "Unconfirmed")
        {
            var after = Net.Vm(nic: [Net.Allow(source: "203.0.113.0/24", priority: 100, name: "office"), .. rules.Select(r => new Dictionary<string, object?>(r))]).Report();
            Assert.Equal("Unconfirmed", Net.Where(after, "V1"));
            Assert.Equal(Confirm + " (network interface NSG: rule \"office\" allows some source addresses; subnet: no NSG)", Net.Line(after, "V1", "TCP 3389"));
        }
    }

    // ---- 2. a rule that allows the Internet to part of the ports ----

    [Theory]
    [InlineData("1-65535", "Hit")]
    [InlineData("80,443", "NotChecked:NotDecided")]
    [InlineData("22-80", "Hit")]
    [InlineData("3000-4000", "Hit")]
    public void ARuleThatAllowsTheInternetToPartOfThePortsNeedsConfirmationUnderItsOwnNameAndV1IsJudgedOnItsOwn(string ports, string v1)
    {
        var report = Net.Vm(nic: Rules(Net.Allow(ports, name: "wide"))).Report();
        Assert.Equal("Unconfirmed", Net.Where(report, "V2"));
        var finding = report.Findings.Single(f => f.Rule?.Id == "V2");
        Assert.Equal((FindingClass.NeedsConfirmation, Severity.High, PartOfPortsName), (finding.Class, finding.Severity, finding.Rule!.Name));
        Assert.Equal(Confirm + " (network interface NSG: rule \"wide\" allows any Internet source and covers only part of the TCP ports; subnet: no NSG)", Net.Line(report, "V2", "every TCP port"));
        var text = Sec.Text(report);
        Assert.Contains($"Setting check V2 \"{PartOfPortsName}\" [High]", text);
        Assert.DoesNotContain(AllPortsName, text);
        Assert.DoesNotContain(AllPortsName, SecurityOutput.Json(report));
        // V1 is judged on its own ports: a hit when the rule holds 22 or 3389, and not checked when it holds neither. Neither hides the other.
        Assert.Equal(v1, Net.Where(report, "V1"));
        if (v1 == "Hit")
            Assert.Equal((FindingClass.NeedsConfirmation, Severity.Medium), (report.Findings.Single(f => f.Rule?.Id == "V1").Class, report.Findings.Single(f => f.Rule?.Id == "V1").Severity));
    }

    [Fact]
    public void V2KeepsItsNameWhenEveryPortIsAllowedAndWhenNothingIsAllowed()
    {
        var hit = Net.Vm(nic: Rules(Net.Allow("*"))).Report();
        Assert.Equal(("Hit", AllPortsName), (Net.Where(hit, "V2"), hit.Findings.Single(f => f.Rule?.Id == "V2").Rule!.Name));
        var none = Net.Vm(nic: Rules(Net.DenyAll())).Report();
        Assert.Equal(("NoHit", AllPortsName), (Net.Where(none, "V2"), none.CheckedNoneFound.Single(n => n.Rule?.Id == "V2").Rule!.Name));
        // Some sources to every port is not "part of the ports": the name of the check stays.
        var sources = Net.Vm(nic: Rules(Net.Allow("*", source: "203.0.113.0/24", name: "office"))).Report();
        Assert.Equal(("Unconfirmed", AllPortsName), (Net.Where(sources, "V2"), sources.Findings.Single(f => f.Rule?.Id == "V2").Rule!.Name));
        Assert.Equal(Confirm + " (network interface NSG: rule \"office\" allows some source addresses; subnet: no NSG)", Net.Line(sources, "V2", "every TCP port"));
    }

    // ---- 3. the same reason on several network interfaces is one line of the text ----

    [Fact]
    public void LinesWithOneReasonAreOneLineOfTheTextWithTheirNumberAndTheJsonKeepsEachOne()
    {
        var report = Machine(3, Net.Allow("80,443", name: "web")).Report();
        var text = Sec.Text(report);
        var reason = Confirm + " (network interface NSG: rule \"web\" allows any Internet source and covers only part of the TCP ports; subnet: no NSG)";
        Assert.Contains($"3 IP configurations on 3 network interfaces, every TCP port = {reason}", text);
        Assert.DoesNotContain("network interface \"nic-1\", IP configuration \"ipconfig1\" (IPv4), every TCP port", text);
        // Each port is a line of its own, and V1 here is not checked.
        Assert.Contains("3 IP configurations on 3 network interfaces, TCP 22 = " + NotDecided, text);
        Assert.Contains("3 IP configurations on 3 network interfaces, TCP 3389 = " + NotDecided, text);
        // The JSON has every IP configuration.
        var fields = Json(report).GetProperty("findings").EnumerateArray().Single(f => f.GetProperty("rule").GetProperty("id").GetString() == "V2")
            .GetProperty("evidence")[0].GetProperty("fields").EnumerateArray().Select(f => (Field: f.GetProperty("field").GetString()!, Value: f.GetProperty("value").GetString()!)).ToArray();
        Assert.Equal(["nic-1", "nic-2", "nic-3"], fields.Where(f => f.Field.EndsWith(", every TCP port", StringComparison.Ordinal)).Select(f => f.Field.Split('"')[1]).Order());
        Assert.All(fields.Where(f => f.Field.EndsWith(", every TCP port", StringComparison.Ordinal)), f => Assert.Equal(reason, f.Value));
        Assert.DoesNotContain(fields, f => f.Field.StartsWith("3 IP configurations", StringComparison.Ordinal));
        var v1 = Json(report).GetProperty("notChecked").EnumerateArray().Single(n => n.TryGetProperty("rule", out var r) && r.GetProperty("id").GetString() == "V1");
        Assert.Equal(6, v1.GetProperty("fields").EnumerateArray().Count(f => f.GetProperty("field").GetString()!.Contains(", TCP ", StringComparison.Ordinal)));
    }

    [Fact]
    public void AHitIsNeverPutTogetherWithAnotherLineAndOneLineAloneStaysAsItIs()
    {
        var report = Machine(3, Net.Allow("3389", name: "rdp")).Report();
        var text = Sec.Text(report);
        Assert.Equal("Hit", Net.Where(report, "V1"));
        foreach (var n in new[] { 1, 2, 3 })
            Assert.Contains($"network interface \"nic-{n}\", IP configuration \"ipconfig1\" (IPv4), TCP 3389 = {Allowed} (network interface NSG: rule \"rdp\"; subnet: no NSG)", text);
        Assert.DoesNotContain("network interfaces, TCP 3389", text);
        // Port 22 of the same three is one line.
        Assert.Contains("3 IP configurations on 3 network interfaces, TCP 22 = " + NotDecided, text);
        // One IP configuration is never written as "1 IP configurations".
        var one = Sec.Text(Net.Vm(nic: Rules(Net.Allow("80,443"))).Report());
        Assert.Contains("network interface \"nic-1\", IP configuration \"ipconfig1\" (IPv4), every TCP port = " + Confirm, one);
        Assert.DoesNotContain("IP configurations on", one);
    }

    [Fact]
    public void TwoIpConfigurationsOfOneNetworkInterfaceAreCountedOnOneNetworkInterfaceAndDifferentReasonsStayApart()
    {
        var scene = new Net.Scene();
        scene.Own.AddRange(Net.VmRows([Net.Nic(1), Net.Nic(2)]));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), false, Net.NicNsg, new Net.Ip("a", Address: "10.0.0.4", PublicIp: Net.Pip(1)), new Net.Ip("b", Address: "10.0.0.5", PublicIp: Net.Pip(2))));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(2), false, null, new Net.Ip("c", Address: "10.0.0.6", PublicIp: Net.Pip(3))));
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
        scene.Related.AddRange([Net.PipRow(Net.Pip(1)), Net.PipRow(Net.Pip(2)), Net.PipRow(Net.Pip(3))]);
        scene.Related.AddRange(Net.NsgRows(Net.NicNsg, Net.Allow("80,443", name: "web")));
        var text = Sec.Text(scene.Report());
        Assert.Contains("2 IP configurations on 1 network interface, every TCP port = " + Confirm, text);
        Assert.Contains("network interface \"nic-2\", IP configuration \"c\" (IPv4), every TCP port = no NSG at the subnet and none at the network interface", text);
        // The order of the rows changes nothing.
        scene.Nics.Reverse();
        scene.Related.Reverse();
        Assert.Equal(text, Sec.Text(scene.Report()));
    }

    [Fact]
    public void TheTextListsTwelveLinesAtMostAfterPuttingTogetherAndTheJsonCountsWhatItLeavesOut()
    {
        // Thirteen hits are thirteen lines: twelve are printed and one is counted.
        var hits = Machine(13, Net.Allow("*", name: "all")).Report();
        var text = Sec.Text(hits);
        var v2 = text.Split('\n').Single(l => l.Contains("every TCP port = " + Allowed, StringComparison.Ordinal));
        Assert.Equal(12, System.Text.RegularExpressions.Regex.Count(v2, "every TCP port = "));
        Assert.Contains("not listed in the text: NSG settings allow (entries not listed of all) = 1 of 13", v2);
        // Thirteen with one reason are one line, and nothing is left out.
        var same = Sec.Text(Machine(13, Net.Allow("80,443", name: "web")).Report());
        Assert.Contains("13 IP configurations on 13 network interfaces, every TCP port = " + Confirm, same);
        Assert.DoesNotContain("not listed in the text", same.Split('\n').Single(l => l.Contains("13 IP configurations on 13 network interfaces, every TCP port", StringComparison.Ordinal)));
    }

    // ---- 4. two layers ----

    private static Dictionary<string, object?>[]? Layer(string kind) => kind switch
    {
        "allow" => Rules(Net.Allow(name: "open")),
        "evidence" => Rules(Net.Allow(source: "203.0.113.0/24", name: "office")),
        "undecided" => Rules(Dns),
        "deny" => Rules(Net.DenyAll(100)),
        _ => null
    };

    [Theory]
    // Each cell of the table in the README: the subnet layer, the network interface layer, where V1 ends, and how the line of TCP 3389 starts.
    [InlineData("allow", "allow", "Hit", Allowed)]
    [InlineData("allow", "evidence", "Unconfirmed", Confirm)]
    [InlineData("allow", "undecided", "Unconfirmed", Confirm)]
    [InlineData("allow", "deny", "NoHit", NoAllow)]
    [InlineData("allow", "none", "Hit", Allowed)]
    [InlineData("evidence", "allow", "Unconfirmed", Confirm)]
    [InlineData("evidence", "evidence", "Unconfirmed", Confirm)]
    [InlineData("evidence", "undecided", "Unconfirmed", Confirm)]
    [InlineData("evidence", "deny", "NoHit", NoAllow)]
    [InlineData("evidence", "none", "Unconfirmed", Confirm)]
    [InlineData("undecided", "allow", "Unconfirmed", Confirm)]
    [InlineData("undecided", "evidence", "Unconfirmed", Confirm)]
    [InlineData("undecided", "undecided", "NotChecked:NotDecided", NotDecided)]
    [InlineData("undecided", "deny", "NoHit", NoAllow)]
    [InlineData("undecided", "none", "NotChecked:NotDecided", NotDecided)]
    [InlineData("deny", "allow", "NoHit", NoAllow)]
    [InlineData("deny", "evidence", "NoHit", NoAllow)]
    [InlineData("deny", "undecided", "NoHit", NoAllow)]
    [InlineData("deny", "deny", "NoHit", NoAllow)]
    [InlineData("deny", "none", "NoHit", NoAllow)]
    [InlineData("none", "allow", "Hit", Allowed)]
    [InlineData("none", "evidence", "Unconfirmed", Confirm)]
    [InlineData("none", "undecided", "NotChecked:NotDecided", NotDecided)]
    [InlineData("none", "deny", "NoHit", NoAllow)]
    [InlineData("none", "none", "Unconfirmed", "no NSG at the subnet and none at the network interface")]
    public void TheTwoLayersArePutTogetherByTheTable(string subnet, string nic, string where, string line)
    {
        var report = Net.Vm(subnet: Layer(subnet), nic: Layer(nic)).Report();
        Assert.Equal(where, Net.Where(report, "V1"));
        Assert.StartsWith(line, Net.Line(report, "V1", "TCP 3389"));
        var text = Sec.Text(report);
        // "No allow" is said only when a layer denies, and "allow" as the verdict of the unit only when every layer with an NSG allows.
        Assert.Equal(where == "NoHit", text.Contains(NoAllow, StringComparison.Ordinal));
        Assert.Equal(where == "Hit", text.Contains("= " + Allowed, StringComparison.Ordinal));
        // Needs confirmation always has something that was read: a rule that allows, or no NSG at all.
        if (where == "Unconfirmed" && subnet != "none" || where == "Unconfirmed" && nic != "none")
            Assert.Matches("rule \"(open|office)\" allows", Net.Line(report, "V1", "TCP 3389"));
    }

    [Fact]
    public void BothLayersAreNamedWhenTheyDoNotAgree()
    {
        var report = Net.Vm(subnet: Layer("allow"), nic: Layer("undecided")).Report();
        Assert.Equal(Confirm + " (subnet NSG: rule \"open\" allows any Internet source; network interface NSG: no rule of the NSG itself allows this flow and none denies all of it, so its default rules decide; " +
            "the default rule AllowVnetInBound uses the VirtualNetwork tag, whose range depends on routes, and azops does not read routes)", Net.Line(report, "V1", "TCP 3389"));
    }
}
