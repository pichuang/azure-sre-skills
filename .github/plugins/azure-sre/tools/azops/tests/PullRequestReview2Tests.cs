using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Xunit;

namespace AzOps.Tests;

// What the second review of the 0.5.0 pull request found: a gap that was not listed or not counted, a sentence that
// said more than was read, a name that was refused or cut, and an address or an ID that was printed. Synthetic data
// only. Nothing here reads the output of a run line by line, so the line ending of the platform changes nothing.
public sealed class PullRequestReview2Tests
{
    private const string G = "11111111-2222-3333-4444-555555555555";

    private static SecurityReport WithAlerts(SecurityRead alerts) => SecurityCheck.Evaluate(Sec.Ev(
        plans: Sec.Rows(Sec.Plan("VirtualMachines", "Standard")), assessments: Sec.Rows(Sec.Assessment("a1", "Example assessment", "Healthy")),
        alerts: alerts, policy: Sec.Rows(Sec.Policy("Compliant")), roles: Sec.Rows(Sec.Role(1, Sec.Vm))));

    private static NotCheckedItem[] AlertEntries(SecurityReport r) => r.NotChecked.Where(n => n.What == NotCheckedWhat.DefenderAlerts).ToArray();

    /// <summary>The lines of the text between the heading "Not checked" and the next heading.</summary>
    private static string[] NotCheckedLines(SecurityReport r) =>
        SecurityOutput.Lines(r).SkipWhile(l => l != "Not checked").Skip(1).TakeWhile(l => l.StartsWith("- ", StringComparison.Ordinal) || l.StartsWith(' ')).ToArray();

    private static JsonElement[] JsonNotChecked(SecurityReport r)
    {
        using var json = JsonDocument.Parse(SecurityOutput.Json(r));
        return json.RootElement.GetProperty("notChecked").EnumerateArray().Select(x => x.Clone()).ToArray();
    }

    // ---- 1: an alerts read that is not whole is under "Not checked" ----

    [Theory]
    [InlineData("Denied")]
    [InlineData("Timeout")]
    [InlineData("Failed")]
    [InlineData("PagingIncomplete")]
    [InlineData("ScopePartial")]
    public void F1_AnAlertsReadThatIsNotWholeIsOneEntryInTheTextAndTheJsonAndIsCounted(string state)
    {
        var (problem, why) = (Enum.Parse<ReadProblem>(state), Enum.Parse<NotCheckedWhy>(state));
        var whole = WithAlerts(Sec.Zero);
        // With no row, and with an alert that did come back before the read stopped.
        foreach (var read in new[] { Sec.Rows(problem), Sec.Rows(problem, Sec.Alert("/alerts/1", "Example alert")) })
        {
            var r = WithAlerts(read);
            Assert.Equal(SecurityStatus.Partial, r.Status);
            Assert.Equal(why, Assert.Single(AlertEntries(r)).Why);
            Assert.Single(NotCheckedLines(r), l => l.StartsWith($"- Defender alerts: {why}", StringComparison.Ordinal));
            var inJson = Assert.Single(JsonNotChecked(r), x => x.GetProperty("what").GetString() == "DefenderAlerts");
            Assert.Equal(why.ToString(), inJson.GetProperty("why").GetString());
            Assert.Equal(whole.NotChecked.Count + 1, r.NotChecked.Count);
            Assert.Contains($"entries under Not checked {r.NotChecked.Count}.", string.Join('\n', SecurityOutput.Conclusion(r)));
        }
    }

    [Fact]
    public void F1_NoAlertAtAllStaysOutOfNotCheckedAndRowsThatWereNotUsedAreSaidOnce()
    {
        var zero = WithAlerts(Sec.Zero);
        Assert.Equal(SecurityStatus.Complete, zero.Status);
        Assert.Empty(AlertEntries(zero));
        Assert.DoesNotContain(NotCheckedLines(zero), l => l.Contains("Defender alerts", StringComparison.Ordinal));
        Assert.DoesNotContain(JsonNotChecked(zero), x => x.GetProperty("what").GetString() == "DefenderAlerts");

        var read = WithAlerts(Sec.Rows(Sec.Alert("/alerts/1", "Example alert")));
        Assert.Equal(SecurityStatus.Complete, read.Status);
        Assert.Empty(AlertEntries(read));

        // A reply with a row that is not an object: one entry, with the number of rows.
        var rejected = WithAlerts(Sec.Rows(ReadProblem.RowsRejected, Sec.Alert("/alerts/1", "Example alert")) with { BadRows = 2 });
        var entry = Assert.Single(AlertEntries(rejected));
        Assert.Equal((NotCheckedWhy.NotThisResource, 2), (entry.Why, entry.Count));
    }

    [Fact]
    public void F1_ARowOfAnotherResourceIsCountedOnceAlsoWhenTheReadIsNotWhole()
    {
        const string other = "/subscriptions/" + Azops.Sub + "/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-other-01";
        var partial = ReadProblem.PagingIncomplete;
        var r = SecurityCheck.Evaluate(Sec.Ev(
            assessments: Sec.Rows(partial, Sec.Assessment("a1", "Example assessment", "Healthy"), Sec.Assessment("a2", "Example other", "Healthy", resource: other)),
            alerts: Sec.Rows(partial, Sec.Alert("/alerts/1", "Example alert"), Sec.Alert("/alerts/2", "Example other", resource: other)),
            policy: Sec.Rows(partial, Sec.Policy("Compliant"), Sec.Policy("Compliant", resource: other))));
        foreach (var what in new[] { NotCheckedWhat.DefenderAssessments, NotCheckedWhat.DefenderAlerts, NotCheckedWhat.PolicyStates })
        {
            var entries = r.NotChecked.Where(n => n.What == what).ToArray();
            // Two gaps, two entries; the row that was left out is in one number only.
            Assert.Equal([(NotCheckedWhy.PagingIncomplete, null), (NotCheckedWhy.NotThisResource, 1)], entries.Select(n => (n.Why, n.Count)));
        }
        var json = JsonNotChecked(r).Where(x => x.GetProperty("why").GetString() == "PagingIncomplete").ToArray();
        Assert.Equal(3, json.Length);
        Assert.All(json, x => Assert.False(x.TryGetProperty("count", out var count) && count.ValueKind == JsonValueKind.Number));
        Assert.Equal(3, NotCheckedLines(r).Count(l => l.Contains(": PagingIncomplete", StringComparison.Ordinal) && !l.Contains("1 row", StringComparison.Ordinal)));
        Assert.Equal(3, NotCheckedLines(r).Count(l => l.Contains(": NotThisResource", StringComparison.Ordinal) && l.Contains("1 row", StringComparison.Ordinal)));
    }

    // ---- 2: an ID that is not sent leaves every setting check of the type unchecked, and that is counted ----

    [Theory]
    [InlineData("Microsoft.Storage/storageAccounts/stexample01", "microsoft.storage/storageaccounts", false)]
    [InlineData("Microsoft.KeyVault/vaults/kv-example-01", "microsoft.keyvault/vaults", false)]
    [InlineData("Microsoft.Compute/virtualMachines/vm-app-01", "microsoft.compute/virtualmachines", true)]
    [InlineData("Microsoft.Network/publicIPAddresses/pip-1", "microsoft.network/publicipaddresses", true)]
    public void F2_ChecksOfAnIdThatIsNotSentAreCounted(string tail, string type, bool network)
    {
        var id = $"/subscriptions/{Azops.Sub}/resourceGroups/rg-éxample/providers/{tail}";
        var plan = SecurityRules.Plan(id, type)!;
        Assert.True(plan.Unusable);
        var none = new Dictionary<SourceKind, SecurityRead>();
        var evidence = Sec.Ev(type: type) with { Id = id };
        var r = SecurityCheck.Evaluate(network ? SecurityRules.ApplyNetwork(evidence, plan, none) : SecurityRules.Apply(evidence, plan, none));
        var rules = SecurityRules.For(type).Count;
        Assert.True(rules > 0);
        Assert.Equal(rules, r.SettingsNotChecked);
        Assert.NotNull(Sec.NotChecked(r, NotCheckedWhat.TypeSettings, NotCheckedWhy.TargetNotRecognized));
        Assert.Contains($"{rules} setting check{(rules == 1 ? "" : "s")} not checked", SecurityOutput.Lines(r)[0]);
        Assert.Contains($"setting checks not checked {rules};", string.Join('\n', SecurityOutput.Conclusion(r)));
        using var json = JsonDocument.Parse(SecurityOutput.Json(r));
        Assert.Equal(rules, json.RootElement.GetProperty("settingsNotChecked").GetInt32());
    }

    [Fact]
    public void F2_ATypeWithoutSettingChecksCountsNone()
    {
        const string type = "microsoft.network/virtualnetworks";
        Assert.Null(SecurityRules.Plan(Net.Vnet, type));
        var r = SecurityCheck.Evaluate(Sec.Ev(type: type) with { Id = Net.Vnet });
        Assert.NotNull(Sec.NotChecked(r, NotCheckedWhat.TypeSettings, NotCheckedWhy.NotSupported));
        Assert.Equal(0, r.SettingsNotChecked);
        Assert.DoesNotContain("not checked", SecurityOutput.Lines(r)[0]);
    }

    // ---- 3: the sentence about alerts says so when an alert has no start time ----

    [Fact]
    public void F3_TheSentenceSaysStartedInThePeriodOnlyOfAlertsWithAStartTime()
    {
        var timed = Sec.Text(SecurityCheck.Evaluate(Sec.Ev(alerts: Sec.Rows(Sec.Alert("/alerts/1", "Example one"), Sec.Alert("/alerts/2", "Example two")))));
        Assert.Contains("- 2 alerts matched this resource by Azure resource ID and started in the period (7d). Alerts that name", timed);
        Assert.DoesNotContain("no start time", timed);

        var r = SecurityCheck.Evaluate(Sec.Ev(alerts: Sec.Rows(Sec.Alert("/alerts/1", "Example one"), Sec.Alert("/alerts/2", "Example two", start: null))));
        Assert.Equal(1, r.AlertsWithoutTime);
        Assert.Contains("- 2 alerts matched this resource by Azure resource ID and started in the period (7d), or have no start time azops can read (1). Alerts that name", Sec.Text(r));

        var only = SecurityCheck.Evaluate(Sec.Ev(alerts: Sec.Rows(Sec.Alert("/alerts/2", "Example two", start: null))));
        Assert.Contains("- 1 alert matched this resource by Azure resource ID and started in the period (7d), or have no start time azops can read (1).", Sec.Text(only));
    }

    // ---- 4: for a public IP, only the IP configurations that hold it decide ----

    private static Net.Scene PublicIp(params Net.Ip[] ips)
    {
        var attached = Net.Nic(1) + "/ipConfigurations/ipconfig1";
        var scene = new Net.Scene { Id = Net.Pip(1), Type = Net.PublicIpType };
        scene.Own.Add(Net.PipRow(Net.Pip(1), "Standard", attached));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), false, Net.NicNsg, ips));
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
        scene.Related.Add(Net.PipRow(Net.Pip(1), "Standard", attached));
        scene.Related.AddRange(Net.NsgRows(Net.NicNsg, Net.DenyAll()));
        return scene;
    }

    private static Net.Ip Holder(object? pools = null) => new(PublicIp: Net.Pip(1), Pools: pools);
    private static Net.Ip Sibling(object? pools = null, string? publicIp = null) => new("other", Address: "10.0.0.5", PublicIp: publicIp, Pools: pools);

    [Fact]
    public void F4_AnotherIpConfigurationOfTheNetworkInterfaceDoesNotDecideAPublicIp()
    {
        foreach (var scene in new[] { PublicIp(Holder()), PublicIp(Holder(), Sibling()), PublicIp(Holder(), Sibling(pools: 1)), PublicIp(Holder(), Sibling(pools: Net.NullCount)),
            PublicIp(Holder(), Sibling(pools: 1, publicIp: Net.Pip(2))) })
        {
            var r = scene.Report();
            Assert.Equal("NoHit", Net.Where(r, "V1"));
            Assert.Equal("NoHit", Net.Where(r, "V2"));
            Assert.DoesNotContain("back-end pool", Sec.Text(r));
        }
    }

    [Fact]
    public void F4_TheIpConfigurationThatHoldsThePublicIpStillDecides()
    {
        var pooled = PublicIp(Holder(pools: 1), Sibling()).Report();
        Assert.Equal("Unconfirmed", Net.Where(pooled, "V1"));
        Assert.Equal("Unconfirmed", Net.Where(pooled, "V2"));
        Assert.Contains("IP configurations in a back-end pool of a load balancer or application gateway, or with an inbound NAT rule (count) = 1", Sec.Text(pooled));

        var unknown = PublicIp(Holder(pools: Net.NullCount), Sibling()).Report();
        Assert.Equal("NotChecked:FieldUnknown", Net.Where(unknown, "V1"));
        Assert.Equal("NotChecked:FieldUnknown", Net.Where(unknown, "V2"));
    }

    [Fact]
    public void F4_AnIpConfigurationThatMayHoldThePublicIpIsNeverLeftOut()
    {
        // The sibling has a public IP reference that azops can't read: it may be this public IP. Whatever its
        // load balancer references say, the check is not "none found".
        foreach (var pools in new object?[] { null, 1, Net.NullCount })
        {
            var r = PublicIp(Holder(), Sibling(pools, publicIp: "not-an-id")).Report();
            Assert.StartsWith("NotChecked:", Net.Where(r, "V1"));
            Assert.StartsWith("NotChecked:", Net.Where(r, "V2"));
            Assert.DoesNotContain(r.CheckedNoneFound, n => n.Rule?.Id is "V1" or "V2");
        }
    }

    [Fact]
    public void F4_ForAMachineEveryIpConfigurationStillCounts()
    {
        var scene = new Net.Scene();
        scene.Own.AddRange(Net.VmRows([Net.Nic(1)]));
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), false, Net.NicNsg, Holder(), Sibling(pools: 1)));
        scene.Related.AddRange(Net.VnetRows(Net.Vnet, (Net.Subnet, null)));
        scene.Related.Add(Net.PipRow(Net.Pip(1), "Standard", Net.Nic(1) + "/ipConfigurations/ipconfig1"));
        scene.Related.AddRange(Net.NsgRows(Net.NicNsg, Net.DenyAll()));
        var r = scene.Report();
        Assert.Equal("Unconfirmed", Net.Where(r, "V1"));
        Assert.Equal("Unconfirmed", Net.Where(r, "V2"));
    }

    // ---- 5: the resource group of an ID that is sent ----

    private static readonly (string Tail, string Type)[] Kinds =
    [
        ("Microsoft.Storage/storageAccounts/stexample01", "microsoft.storage/storageaccounts"), ("Microsoft.KeyVault/vaults/kv-example-01", "microsoft.keyvault/vaults"),
        ("Microsoft.Web/sites/app-example-01", "microsoft.web/sites"), ("Microsoft.Sql/servers/sql-example-01", "microsoft.sql/servers"),
        ("Microsoft.Compute/virtualMachines/vm-app-01", "microsoft.compute/virtualmachines"), ("Microsoft.Network/networkInterfaces/nic-1", "microsoft.network/networkinterfaces"),
        ("Microsoft.Network/publicIPAddresses/pip-1", "microsoft.network/publicipaddresses")
    ];

    private static string InGroup(string group, string tail) => $"/subscriptions/{Azops.Sub}/resourceGroups/{group}/providers/{tail}";

    public static TheoryData<string> GroupsThatAreSent() =>
        ["rg-example", "RG-Example", "_rg", "(rg)", "rg_(1)", ".rg-example", "-rg-example", "..rg", "a.b", "a..b", "-", "_", "r", new string('a', 90), "." + new string('a', 89)];

    public static TheoryData<string> GroupsThatAreNotSent() =>
        [".", "..", "...", "rg.", "a..", "-.", "", new string('a', 91), "rg-éxample", "資源群組", "rg example", " rg", "rg/..", "../rg", "rg/x", "rg\\x", "rg%2e", "%2e%2e", "..%2f", "rg?x=1",
         "rg#x", "rg;x", "rg@x", "rg:x", "rg+x", "rg~x", "rg*", "rg\tx", "rg\nx", "rg\u0000", "rg\u202Ex",
         // Letters outside ASCII that have an ASCII letter as their other case: the Kelvin sign, and the two "i" of Turkish.
         "rg-\u212A", "\u212A", "r\u0130g", "r\u0131g", "rg-\u017F"];

    [Theory]
    [MemberData(nameof(GroupsThatAreSent))]
    public void F5_AResourceGroupNameAzureAllowsInAsciiIsSentAndStaysOnePieceOfThePath(string group)
    {
        foreach (var (tail, type) in Kinds)
        {
            var id = InGroup(group, tail);
            Assert.False(SecurityRules.Plan(id, type)!.Unusable, $"{group} {type}");
            // The path is what is asked for: nothing in it is taken as "this folder" or "the folder above", and nothing is escaped.
            var uri = new Uri("https://management.example" + id);
            Assert.Equal(id, uri.AbsolutePath);
            Assert.Equal(group, uri.Segments[4].TrimEnd('/'));
        }
        Assert.True(SecurityRules.IsSettingsRead(InGroup(group, "Microsoft.KeyVault/vaults/kv-example-01") + "/providers/Microsoft.Insights/diagnosticSettings"));
        Assert.True(SecurityRules.IsSettingsRead(InGroup(group, "Microsoft.Sql/servers/sql-example-01") + "/firewallRules"));
    }

    [Theory]
    [MemberData(nameof(GroupsThatAreNotSent))]
    public void F5_AnyOtherResourceGroupNameIsNotSent(string group)
    {
        foreach (var (tail, type) in Kinds)
            Assert.True(SecurityRules.Plan(InGroup(group, tail), type)!.Unusable, $"{group} {type}");
        Assert.False(SecurityRules.IsSettingsRead(InGroup(group, "Microsoft.KeyVault/vaults/kv-example-01") + "/providers/Microsoft.Insights/diagnosticSettings"));
        Assert.False(SecurityRules.IsSettingsRead(InGroup(group, "Microsoft.Sql/servers/sql-example-01") + "/firewallRules"));
    }

    [Theory]
    [InlineData("\u212A")]   // the Kelvin sign: "k" without regard to case
    [InlineData("\u0130")]   // capital I with a dot
    [InlineData("\u0131")]   // small i without a dot
    [InlineData("\u017F")]   // long s
    public void F5_ALetterOutsideAsciiIsNeverTakenForAnAsciiLetter(string letter)
    {
        var ascii = letter switch { "\u212A" => 'k', "\u017F" => 's', _ => 'i' };
        foreach (var (tail, type) in Kinds)
        {
            var id = InGroup("rg-example", tail);
            Assert.False(SecurityRules.Plan(id, type)!.Unusable);
            // Each "k", "s" or "i" of the ID in turn, in either case: the fixed words of the path and the names alike.
            for (var at = 0; at < id.Length; at++)
                if (char.ToLowerInvariant(id[at]) == ascii)
                    Assert.True(SecurityRules.Plan(id[..at] + letter + id[(at + 1)..], type)!.Unusable, $"{type} at {at}");
        }
        foreach (var path in new[] { InGroup("rg-example", "Microsoft.KeyVault/vaults/kv-example-01") + "/providers/Microsoft.Insights/diagnosticSettings", InGroup("rg-example", "Microsoft.Sql/servers/sql-example-01") + "/firewallRules" })
        {
            Assert.True(SecurityRules.IsSettingsRead(path));
            for (var at = 0; at < path.Length; at++)
                if (char.ToLowerInvariant(path[at]) == ascii)
                    Assert.False(SecurityRules.IsSettingsRead(path[..at] + letter + path[(at + 1)..]), $"at {at}");
        }
    }

    [Fact]
    public void F5_TheNameOfASqlDatabaseIsNotSentAndMayHoldAnyLetter()
    {
        const string type = "microsoft.sql/servers/databases";
        var server = InGroup("rg-example", "Microsoft.Sql/servers/sql-example-01");
        Assert.False(SecurityRules.Plan(server + "/databases/db-example", type)!.Unusable);
        var plan = SecurityRules.Plan(server + "/databases/資料庫-\u212A", type)!;
        Assert.False(plan.Unusable);
        // What is sent is the server, and it is ASCII.
        Assert.Equal(server, plan.TargetId, ignoreCase: true);
        Assert.True(SecurityRules.Plan(InGroup("rg-\u212A", "Microsoft.Sql/servers/sql-example-01") + "/databases/db-example", type)!.Unusable);
        Assert.True(SecurityRules.Plan(InGroup("rg-example", "Microsoft.Sql/servers/sql-\u212A") + "/databases/db-example", type)!.Unusable);
    }

    // ---- 6: an address or an ID next to other text ----

    // The 20 forms that were printed as they came.
    public static TheoryData<string, string> FormsThatWerePrinted() => new()
    {
        { "peer:2001:db8::1", "peer:[masked]" }, { "2001:db8::1.", "[masked]." }, { "host2001:db8::1", "host[masked]" }, { "x2001:db8::1", "x[masked]" },
        { "addr 2001:db8::1:", "addr [masked]:" }, { "2001:db8::1.2001:db8::2", "[masked].[masked]" }, { "name.2001:db8::1", "name.[masked]" }, { "v6:2001:db8::1", "v[masked]" },
        { "a.192.0.2.1", "a.[masked]" },
        { $"ref{G}", "ref[masked]" }, { $"id{G}", "id[masked]" }, { $"{G}abc", "[masked]abc" }, { $"a{G}", "a[masked]" }, { $"f{G}f", "f[masked]f" }, { $"{G}{G}", "[masked]" },
        { $"0{G}", "0[masked]" }, { $"{G}0", "[masked]0" }, { $"deadbeef{G}", "deadbeef[masked]" },
        // Two more of the same kind: a sentence that ends with an address, and one with a zone.
        { "The source was 2001:db8::1.", "The source was [masked]." }, { "gw:fe80::1%eth0.", "gw:[masked]." }
    };

    // Found by the first review of this change: hexadecimal letters right before or after a whole address, and an
    // address without a digit after a name and a colon.
    public static TheoryData<string, string> FormsOfTheFirstReview() => new()
    {
        { "node2001:db8:0:1:2:3:4:5", "node[masked]" }, { "2001:db8:0:1:2:3:4:5face", "[masked]e" }, { "peer:dead::beef", "peer:[masked]" },
        { "abcdef2001:db8::1", "abcdef[masked]" }, { "2001:db8::1:2:3:4:5:6:7", "[masked]" }, { "::ffff:192.0.2.1999", "[masked]9" }, { "src.dead::beef", "src.[masked]" },
        { "beefdead::beef", "beefdead::beef" },
        // After a zone or a prefix length, which end in letters or digits.
        { "fe80::1%eth02001:db8::2", "[masked]" }, { ":198.51.100.0/242001:db8::2", ":[masked]" }, { "2001:db8::/32:2001:db8::2", "[masked]" },
        // Found by the second review: text with "%" or "/" that is no address, right before an address.
        { "aa:bb%2001:db8:14:27:31:42:59:7c", "aa:bb%[masked]" }, { "note12:04:59%2001:db8:14:27:31:42:59:7c", "note12:04:59%[masked]" }, { "12:04:59/2001:db8::1", "12:04:59/[masked]" },
        // A zone or a prefix length that is also the start of an address: all of both is masked.
        { "fe80::1%2001:db8::2", "[masked]" }, { "fe80::1%192.0.2.1", "[masked]" }, { "fe80::1%dead::beef", "[masked]" }, { "2001:db8::/641::2", "[masked]" },
        // A zone and a prefix length are not printed, and what follows them is.
        { "fe80::1%eth0/64 up", "[masked] up" }, { "fe80::1%eth0-2", "[masked]-2" }, { "fe80::1% x", "[masked]% x" }, { "2001:db8::/ x", "[masked]/ x" },
        // An IPv4 address before an IPv6 one.
        { "192.0.2.1:2001:db8::1", "[masked]" }
    };

    // The forms that were masked before, with what is printed for each. One differs from before: see the last line.
    public static TheoryData<string, string> FormsThatWereMasked() => new()
    {
        { "2001:db8::1", "[masked]" }, { "to 2001:db8::1 now", "to [masked] now" }, { "[2001:db8::1]", "[[masked]]" }, { "[2001:db8::1]:443", "[[masked]]:443" },
        { "ip=2001:db8::1", "ip=[masked]" }, { "(2001:db8::1)", "([masked])" }, { "2001:db8::1,", "[masked]," }, { "2001:db8::1;", "[masked];" }, { "::1", "[masked]" },
        { "fe80::1%eth0", "[masked]" }, { "2001:db8::/32", "[masked]" }, { "2001:db8:0:0:0:0:0:1", "[masked]" }, { "::ffff:192.0.2.1", "[masked]" }, { "2001:db8::1/64.", "[masked]." },
        { "\"2001:db8::1\"", "\"[masked]\"" }, { "'2001:db8::1'", "'[masked]'" }, { "<2001:db8::1>", "<[masked]>" }, { "2001:db8::1)", "[masked])" }, { "2001:db8::1]", "[masked]]" },
        { "2001:DB8::1", "[masked]" }, { "2001:db8::1-2001:db8::2", "[masked]-[masked]" },
        { "192.0.2.1", "[masked]" }, { "192.0.2.1.", "[masked]." }, { "ip192.0.2.1", "ip[masked]" }, { "v192.0.2.1", "v[masked]" }, { "192.0.2.1:443", "[masked]:443" },
        { "peer:192.0.2.1", "peer:[masked]" }, { "192.0.2.1/24", "[masked]" }, { "192.0.2.1,192.0.2.2", "[masked],[masked]" }, { "192.0.2.1.5", "[masked]" }, { "192.0.2.1x", "[masked]x" },
        { "192.0.2.1-192.0.2.9", "[masked]-[masked]" }, { "192.0.2.001", "[masked]" }, { "_192.0.2.1_", "_[masked]_" },
        { G, "[masked]" }, { $"x{G}", "x[masked]" }, { $"{G}x", "[masked]x" }, { $"-{G}-", "-[masked]-" }, { $"_{G}_", "_[masked]_" }, { "11111111-2222-3333-4444-55555555AAAA", "[masked]" },
        { "11111111222233334444555555555555", "[masked]" }, { $"{{{G}}}", "{[masked]}" }, { $"vm-{G}", "vm-[masked]" },
        { $"/subscriptions/{G}/resourceGroups/rg-example", "/subscriptions/[masked]/resourceGroups/rg-example" },
        { "user@example.com", "[masked]" }, { "user@example.com.", "[masked]." }, { "a.user+tag@example.co.uk", "[masked]" }, { "mailto:user@example.com", "mailto:[masked]" },
        { "<user@example.com>", "<[masked]>" }, { "x_user@example.com", "[masked]" }, { "user@sub.example.com,", "[masked]," },
        { new string('a', 110) + " 2001:db8::1 tail", "[masked] [masked] tail" }, { new string('a', 100) + " " + G, "[masked] [masked]" }, { new string('a', 112) + " 192.0.2.1", "[masked] [masked]" },
        // Before, "b" of "sub" and the ID were taken together as one long run of hexadecimal characters. Now the ID is masked first.
        { $"sub{G}/rg", "[masked]" },
        // Colons alone, and letters only: masked when nothing is before them, as before.
        { "a :: b", "a [masked] b" }, { "dead::beef", "[masked]" }, { "to face::b00c.", "to [masked]." }
    };

    // Ordinary text that is printed as it came, as before.
    public static TheoryData<string> OrdinaryText() =>
    [
        "12:34:56", "at 12:34:56 today", "2026-01-15T02:00:00Z", "2026-01-15 10:00:00", "02:00:00.0000000", "12:34:56.789", "1:30", "ratio 16:9", "1.2.3", "v1.2.3", "1.2.3-rc.1+build",
        "version 10.0", "net10.0", "TLS 1.2", "3.14", "1.2.3.", "a.1.2.3", "Microsoft.Network/networkSecurityGroups", "microsoft.compute/virtualmachines", "Microsoft.Web/sites/slots",
        "publicIPAddresses", "00:1a:2b:3c:4d:5e", "00-1A-2B-3C-4D-5E", "001a.2b3c.4d5e", "key: value", "a:b", "note:", "C:\\temp", "https://example.com:8080/path", "tcp:443", "ports 22,3389",
        "deadbeef", "abc-def", "cafe:", "Allow SSH", "rule-100", "user@example", "10.0.19041.1234", "1.2.3456", "1234-5678", "11111111-2222-3333-4444", "0x1F", "f00d:cafe", "Step 1: stop. Step 2: go.",
        "A:B:C", "x::y", "T::U", "Type::Member", "std::cout", "Namespace::Type", "x::", "Data::Model", "Core::Type::Member",
        // "Bearer" as the end of another word, as before.
        "JwtBearer authentication failed (invalid issuer)", "OAuthBearer handler", "Microsoft.AspNetCore.Authentication.JwtBearer was not registered"
    ];

    // Text that is masked now and was not before, because it is the form of an address with a letter or a full stop
    // next to it. The same form is masked without them, now and before.
    public static TheoryData<string, string> TextThatIsMaskedMoreThanBefore() => new()
    {
        { "pkg.1.2.3.4", "pkg.[masked]" }, { "see 1.2.3.4.5.6.7.8", "see [masked]" },
        // Four numbers joined by full stops with more digits before or after them.
        { "1192.0.2.1", "1[masked]" }, { "2024.1.2.3", "2[masked]" }, { "1.2.3.4567", "[masked]7" },
        // Letters a to f and colons after a colon: the form of an address without a digit.
        { "Module::face::Member", "Module::[masked]Member" }, { "x:::y", "x:[masked]y" }, { "a::b::Type", "[masked]Type" }
    };

    private static string InJson(string raw)
    {
        using var json = JsonDocument.Parse(JsonSerializer.Serialize(new Dictionary<string, SafeText> { ["name"] = SafeText.From(raw) }));
        return json.RootElement.GetProperty("name").GetString()!;
    }

    [Theory]
    [MemberData(nameof(FormsThatWerePrinted))]
    [MemberData(nameof(FormsOfTheFirstReview))]
    [MemberData(nameof(FormsThatWereMasked))]
    [MemberData(nameof(TextThatIsMaskedMoreThanBefore))]
    public void F6_AnAddressOrAnIdIsMaskedWhateverIsNextToIt(string raw, string cleaned)
    {
        Assert.Equal(cleaned, TextSafety.Clean(raw));
        Assert.Equal(cleaned, InJson(raw));
        // Cleaning what was cleaned changes nothing.
        Assert.Equal(cleaned, TextSafety.Clean(cleaned));
    }

    [Fact]
    public void F6_ThereAreTwentyFormsThatWerePrinted() => Assert.Equal(20, FormsThatWerePrinted().Count);

    [Theory]
    [MemberData(nameof(OrdinaryText))]
    public void F6_OrdinaryTextIsPrintedAsItCame(string raw)
    {
        Assert.Equal(raw, TextSafety.Clean(raw));
        Assert.Equal(raw, InJson(raw));
    }

    [Fact]
    public void F6_NoFormGetsIntoTheTextOrTheJsonOfAReport()
    {
        var forms = FormsThatWerePrinted().Concat(FormsOfTheFirstReview()).Concat(FormsThatWereMasked()).Select(row => (string)row[0]).Where(form => form != "beefdead::beef").ToArray();
        var report = SecurityCheck.Evaluate(Sec.Ev(
            alerts: Sec.Rows([.. forms.Select((form, n) => Sec.Alert($"/alerts/{n}", $"Example {form} end"))]),
            assessments: Sec.Rows([.. forms.Select((form, n) => Sec.Assessment($"key-{n}", $"Example {form} end"))])));
        Assert.Equal(forms.Length, report.Alerts.Count);
        var everything = Sec.Everything(report);
        Assert.Contains("[masked]", everything);
        foreach (var part in new[] { "db8", "DB8", "fe80", "192.0.2", "2222-3333", "222233334444", "@example", "::1", "::ffff", "dead::beef", "3:4:5" })
            Assert.DoesNotContain(part, everything);
    }

    // ---- 6 as a property: an address between any two pieces of text ----

    // Text that is no address and holds "%", "/", ":" or ".", and addresses with and without a zone or a prefix length.
    private static readonly string[] BeforeWithMarks = ["aa:bb%", "aa:bb/", "x%", "1:2%", "a::b%", "fe80::1%", "fe80::1%eth0", "2001:db8::/32", "note12:04:59%", "12:04:59/", "%", "/", "a.b:",
        "1.2.", "x/64", "fe80::1%eth0/64", "::%", "ab%cd/", "1:2:3%4/", "192.0.2.9/", "192.0.2.9/24", "cafe::%", "7%7/7:"];
    private static readonly string[] BeforeSimple = ["", "x", "node", "ab", "f", "abcde", "7", "12345", "g7", ":", "peer:", ".", "name.", "_", "-", "[", "(", " ", "2001:db8::2", "2001:db8::2 ", "192.0.2.9", G];
    // Each alone, and every one with marks followed by every other one with marks.
    private static readonly string[] Before = [.. BeforeSimple, .. BeforeWithMarks, .. BeforeWithMarks.SelectMany(first => BeforeWithMarks.Select(second => first + second))];
    private static readonly string[] After = ["", "face", "f", "7", "999", "xyz", ":", ".", "_", "-", "]", ")", " tail", "2001:db8::2", ":443", ".5", "192.0.2.9", G];

    // Whole, "::" at the start, in the middle and at the end, an IPv4 part at the end, a zone, a prefix length; with and without a digit.
    private static readonly string[] Ipv6WithADigit = ["2001:db8:0:1:2:3:4:5", "2001:db8::1", "::1", "1::", "2001:db8::", "2001:db8:1::a:b", "::ffff:192.0.2.1", "64:ff9b::192.0.2.33",
        "fe80::1%eth0", "2001:db8::/32", "fe80::a%3/64", "2001:DB8::A"];
    private static readonly string[] Ipv6WithoutADigit = ["dead::beef", "::face", "fade::", "a:b:c:d:e:f:a:b", "abcd:ef::fe:dcba", "::", "fe::a%eth", "DEAD::BEEF"];
    private static readonly string[] Ipv4Addresses = ["192.0.2.1", "10.0.0.4", "203.0.113.255", "0.0.0.0", "198.51.100.0/24", "1.1.1.1"];
    private static readonly string[] Guids = [G, "00000000-0000-0000-0000-0000000000aa", "ABCDEF01-2345-6789-ABCD-EF0123456789", "abcdefab-cdef-abcd-efab-cdefabcdefab"];

    /// <summary>The address without its zone and prefix length.</summary>
    private static string Core(string address) => address.Split('%', '/')[0];

    private static void NeverPrinted(string address, string before, string after)
    {
        var cleaned = TextSafety.Clean(before + address + after);
        Assert.False(cleaned.Contains(address, StringComparison.Ordinal) || cleaned.Contains(Core(address), StringComparison.Ordinal), $"\"{before}\" + \"{address}\" + \"{after}\" gave \"{cleaned}\"");
        // A piece that what is before or after the address has too says nothing about the address.
        var left = PieceLeft(cleaned, address, piece => before.Contains(piece, StringComparison.Ordinal) || after.Contains(piece, StringComparison.Ordinal));
        Assert.True(left is null, $"\"{before}\" + \"{address}\" + \"{after}\" gave \"{cleaned}\", which has {left} of the address next to a mask");
        Whole(before + address + after, cleaned);
    }

    /// <summary>
    /// The pieces of an address that must not be left next to a [masked]: two or more of the numbers of an IPv4
    /// address, three or more of the groups of an IPv6 address, as the address has them.
    /// </summary>
    private static IEnumerable<string> Pieces(string address)
    {
        var core = Core(address);
        static bool Joins(char c) => c is ':' or '.';
        var enough = core.Contains(':') ? 3 : 2;
        for (var start = 0; start < core.Length; start++)
            for (var end = start + 1; end <= core.Length; end++)
                if (!Joins(core[start]) && (start == 0 || Joins(core[start - 1])) && !Joins(core[end - 1]) && (end == core.Length || Joins(core[end])) &&
                    core[start..end].Split([':', '.'], StringSplitOptions.RemoveEmptyEntries).Length >= enough)
                    yield return core[start..end];
    }

    /// <summary>A piece of the address that stands directly before or after a [masked], or with one ":", ".", "/" or "%" between them.</summary>
    private static string? PieceLeft(string cleaned, string address, Func<string, bool>? skip = null)
    {
        const string joints = ":./%";
        foreach (var piece in Pieces(address).Where(piece => skip is null || !skip(piece)))
            for (var at = cleaned.IndexOf(piece, StringComparison.Ordinal); at >= 0; at = cleaned.IndexOf(piece, at + 1, StringComparison.Ordinal))
            {
                var (before, after) = (cleaned[..at], cleaned[(at + piece.Length)..]);
                if (before.EndsWith(TextSafety.Masked, StringComparison.Ordinal) || after.StartsWith(TextSafety.Masked, StringComparison.Ordinal) ||
                    (before.Length > 0 && joints.Contains(before[^1]) && before[..^1].EndsWith(TextSafety.Masked, StringComparison.Ordinal)) ||
                    (after.Length > 0 && joints.Contains(after[0]) && after[1..].StartsWith(TextSafety.Masked, StringComparison.Ordinal)))
                    return piece;
            }
        return null;
    }

    [Fact]
    public void F6_TheCheckForPiecesFindsWhatWasLeftInTheThirdReview()
    {
        Assert.NotNull(PieceLeft("https://192.0.2.[masked]", "192.0.2.126"));
        Assert.NotNull(PieceLeft("[masked]:db8:14:27:31:42:59:7c", "2001:db8:14:27:31:42:59:7c"));
        Assert.NotNull(PieceLeft("[masked].0.2.7", "23.0.2.7"));
        Assert.Equal("2001:db8:14", PieceLeft("2001:db8:14[masked]", "2001:db8:14:27:31:42:59:7c"));
        Assert.Equal("2.7", PieceLeft("[masked]/2.7", "23.0.2.7"));
        // One number or two groups say too little, and so does a piece with other text between it and the mask.
        Assert.Null(PieceLeft("[masked].7 and 2001:db8[masked]", "23.0.2.7"));
        Assert.Null(PieceLeft("[masked]:8080 2001:db8[masked] 192.0 [masked]", "192.0.2.126"));
        Assert.Null(PieceLeft("[masked] port 14:27:31", "2001:db8:14:27:31:42:59:7c"));
    }

    /// <summary>What holds for every text: the JSON is the same, a second cleaning changes nothing, and the slow check finds no address.</summary>
    private static void Whole(string raw, string cleaned)
    {
        Assert.Equal(cleaned, InJson(raw));
        Assert.Equal(cleaned, TextSafety.Clean(cleaned));
        Assert.True(AddressesLeft(cleaned).Count == 0, $"\"{raw}\" gave \"{cleaned}\", which holds {string.Join(", ", AddressesLeft(cleaned))}");
    }

    /// <summary>
    /// The slow and simple check, which shares nothing with the cleaning: every piece of the text of 45 characters at
    /// most that is an IPv6 address with a digit and at least two groups. No rule lets such a piece be printed.
    /// </summary>
    private static List<string> AddressesLeft(string text)
    {
        var found = new List<string>();
        for (var start = 0; start < text.Length; start++)
            for (var length = 3; length <= 45 && start + length <= text.Length; length++)
            {
                var piece = text.Substring(start, length);
                if (piece.All(c => char.IsAsciiHexDigit(c) || c is ':' or '.') && piece.Any(char.IsAsciiDigit) && piece.Split(':', StringSplitOptions.RemoveEmptyEntries).Length >= 2 &&
                    System.Net.IPAddress.TryParse(piece, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
                    found.Add(piece);
            }
        return found;
    }

    [Fact]
    public void F6_TheSlowCheckFindsAnAddressThatIsLeft()
    {
        Assert.Equal(["2001:db8:14:27:31:42:59:7c"], AddressesLeft("aa:bb%2001:db8:14:27:31:42:59:7c").Where(a => a.Length == 26));
        Assert.NotEmpty(AddressesLeft("x 1::2"));
        Assert.Empty(AddressesLeft("aa:bb%[masked] 12:04:59 Type::Member xdead::beef ::1 1.2.3 [masked]:443"));
    }

    [Fact]
    public void F6_TwoAndThreeAddressesWithAndWithoutSomethingBetweenThem()
    {
        string[] between = ["", " ", ":", ".", "%", "/", "-", ",", "::", "%/", "x"];
        var all = Ipv6WithADigit.Concat(Ipv6WithoutADigit).Concat(Ipv4Addresses).ToArray();
        foreach (var first in all)
            foreach (var second in all)
                foreach (var joint in between)
                {
                    var raw = first + joint + second;
                    var cleaned = TextSafety.Clean(raw);
                    Whole(raw, cleaned);
                    // An address with a digit, and an IPv4 address, is never printed: neither the first nor the second.
                    foreach (var address in new[] { first, second }.Where(a => !Ipv6WithoutADigit.Contains(a)))
                        Assert.False(cleaned.Contains(Core(address), StringComparison.Ordinal) || PieceLeft(cleaned, address) is not null, $"\"{raw}\" gave \"{cleaned}\"");
                }
        string[] three = ["2001:db8:0:1:2:3:4:5", "2001:db8::1", "::1", "1::", "fe80::1%eth0", "2001:db8::/32", "192.0.2.1", "dead::beef"];
        foreach (var first in three)
            foreach (var second in three)
                foreach (var third in three)
                    foreach (var joint in new[] { "", ":", "%", "/", " " })
                    {
                        var raw = first + joint + second + joint + third;
                        var cleaned = TextSafety.Clean(raw);
                        Whole(raw, cleaned);
                        foreach (var address in new[] { first, second, third }.Where(a => a != "dead::beef"))
                            Assert.False(cleaned.Contains(Core(address), StringComparison.Ordinal) || PieceLeft(cleaned, address) is not null, $"\"{raw}\" gave \"{cleaned}\"");
                    }
    }

    [Fact]
    public void F6_AnIpv6AddressWithADigitIsNeverPrintedWhateverIsBeforeAndAfterIt()
    {
        foreach (var address in Ipv6WithADigit)
            foreach (var before in Before)
                foreach (var after in After)
                    NeverPrinted(address, before, after);
    }

    [Fact]
    public void F6_AnIpv6AddressWithoutADigitIsPrintedOnlyDirectlyAfterALetterOrADigit()
    {
        var kept = 0;
        foreach (var address in Ipv6WithoutADigit)
            foreach (var before in Before)
                foreach (var after in After)
                {
                    // The one exception: the character directly before the address is a letter or a digit.
                    // Also left to the checks of every text: what is before it has an address without a digit of its
                    // own that is printed by the exception ("x/64cafe::%"), so the text holds "::" whatever happens here.
                    if ((before.Length > 0 && char.IsAsciiLetterOrDigit(before[^1])) || TextSafety.Clean(before).Contains("::", StringComparison.Ordinal))
                    {
                        var cleaned = TextSafety.Clean(before + address + after);
                        kept += cleaned.Contains(address, StringComparison.Ordinal) ? 1 : 0;
                        Whole(before + address + after, cleaned);
                    }
                    else
                        NeverPrinted(address, before, after);
                }
        // The exception is in use: these are the forms of "Type::Member".
        Assert.True(kept > 0);
        Assert.Equal("xdead::beef", TextSafety.Clean("xdead::beef"));
        Assert.Equal("Type::Member std::cout", TextSafety.Clean("Type::Member std::cout"));
    }

    [Fact]
    public void F6_AnIpv4AddressOrAGuidIsNeverPrintedWhateverIsBeforeAndAfterIt()
    {
        foreach (var address in Ipv4Addresses.Concat(Guids))
            foreach (var before in Before)
                foreach (var after in After)
                    NeverPrinted(address, before, after);
    }

    // ---- 6, find first and mask once: URLs, resource IDs, and secrets next to addresses ----

    // A key for tests only: Base64 of a made-up text.
    private const string FakeKey = "Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMTIzNDU2Nzg5MA==";
    private const string FakeHexKey = "0123456789abcdef0123456789abcdef";
    private const string FakeJwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJleGFtcGxlIn0.c2lnbmF0dXJlLWV4YW1wbGU";
    private const string FakeSignature = "ZmFrZS1zaWduYXR1cmUtZm9yLXRlc3Rz";

    public static TheoryData<string, string> UrlsIdsAndSecrets() => new()
    {
        // What was left in the third review: a mask that cut an address in two, and a prefix length that hid an address.
        { "HTTPS probe to https://192.0.2.126/health-check-for-azure-resource/state timed out.", "HTTPS probe to https://[masked] timed out." },
        { "192.0.2.1/23:db8:14:27:31:42:59:7c", "[masked]" }, { "192.0.2.1/23.0.2.7", "[masked]" },
        { FakeHexKey + "2001:db8:14:27:31:42:59:7c", "[masked]" }, { "2001:db8:14:27:31:42:59:7c" + FakeHexKey, "[masked]" },
        // URLs with an address as the host, with and without a port, and a long path.
        { "https://192.0.2.10/", "https://[masked]/" }, { "http://192.0.2.10:8080/api/v1/items", "http://[masked]:8080/api/v1/items" }, { "https://192.0.2.10:8443/a/b?x=1", "https://[masked]:8443/a/b?x=1" },
        { "https://[2001:db8::1]/", "https://[[masked]]/" }, { "https://[2001:db8::1]:8443/api/v1/items", "https://[[masked]]:8443/api/v1/items" }, { "https://[fe80::1%25eth0]:443/x", "https://[[masked]]:443/x" },
        { "https://[2001:db8::1]:8443/health-check-for-azure-resource/state/of/the/backend", "https://[[masked]]:[masked]" },
        // Storage and Key Vault URLs. The name of the account or the vault is printed; a signature and a version are not.
        { "https://stexample001.blob.core.windows.net/container/folder/file.txt", "https://stexample001.blob.core.windows.net/container/folder/file.txt" },
        { $"https://stexample001.blob.core.windows.net/container/file.txt?sv=2024-11-04&sp=r&sig={FakeSignature}", "https://stexample001.blob.core.windows.net/container/file.txt?sv=2024-11-04&sp=r&sig=[masked]" },
        { $"https://stexample001.blob.core.windows.net/container/file.txt?sig={FakeSignature}&se=2026-01-01", "https://stexample001.blob.core.windows.net/container/file.txt?sig=[masked]&se=2026-01-01" },
        { "https://kv-example.vault.azure.net/secrets/db-password", "https://kv-example.vault.azure.net/secrets/db-password" },
        { $"https://kv-example.vault.azure.net/secrets/db-password/{FakeHexKey}", "https://kv-example.vault.azure.[masked]" },
        // Resource IDs: the subscription ID is masked and the words are printed.
        { $"/subscriptions/{G}", "/subscriptions/[masked]" }, { $"/subscriptions/{G}/resourceGroups/rg-example", "/subscriptions/[masked]/resourceGroups/rg-example" },
        { $"/subscriptions/{G}/resourceGroups/rg-example/providers/Microsoft.Network/publicIPAddresses/pip-example", "/subscriptions/[masked]/resourceGroups/rg-example/providers/Microsoft.Network/publicIPAddresses/pip-example" },
        { $"/subscriptions/{G}/providers/Microsoft.Authorization/roleAssignments/{G}", "/subscriptions/[masked]/providers/Microsoft.Authorization/roleAssignments/[masked]" },
        // A GUID with a hexadecimal digit right next to it may be a piece of something longer: the long run it stands in is looked at as a whole, as before.
        { $"/subscriptions/ref{G}/resourceGroups/rg-example/providers/Microsoft.Network/publicIPAddresses/pip-example", "[masked].[masked]" },
        { $"/subscriptions/x{G}/resourceGroups/rg-example/providers/Microsoft.Network/publicIPAddresses/pip-example", "/subscriptions/x[masked]/resourceGroups/rg-example/providers/Microsoft.Network/publicIPAddresses/pip-example" },
        { $"/subscriptions/{G}/resourceGroups/rg-example/providers/Microsoft.Network/publicIPAddresses/192.0.2.1", "/subscriptions/[masked]/resourceGroups/rg-example/providers/Microsoft.Network/publicIPAddresses/[masked]" },
        // Keys, tokens and connection strings directly next to an address. Marks that touch are one [masked].
        { $"AccountKey={FakeKey}192.0.2.1", "AccountKey=[masked]" }, { $"192.0.2.1AccountKey={FakeKey}", "[masked]AccountKey=[masked]" }, { $"AccountKey={FakeKey};192.0.2.1", "AccountKey=[masked];[masked]" },
        { $"DefaultEndpointsProtocol=https;AccountName=stexample001;AccountKey={FakeKey};EndpointSuffix=core.windows.net", "DefaultEndpointsProtocol=https;AccountName=stexample001;AccountKey=[masked];EndpointSuffix=core.windows.net" },
        { "Server=tcp:192.0.2.5,1433;Database=db1;User ID=sqladmin;Password=fakePassw0rd;Encrypt=True;", "Server=tcp:[masked],1433;Database=db1;User ID=sqladmin;Password=[masked];Encrypt=True;" },
        { "Server=tcp:[2001:db8::5],1433;Password='fake Passw0rd';", "Server=tcp:[[masked]],1433;Password=[masked];" },
        { "Password='fakeSecretValue'192.0.2.1", "Password=[masked]" }, { "192.0.2.1Password='fakeSecretValue'", "[masked]Password=[masked]" },
        { "Bearer ZmFrZS10b2tlbi1mb3ItdGVzdHM 192.0.2.1", "[masked] [masked]" }, { FakeJwt + "2001:db8::1", "[masked]" }, { "2001:db8::1" + FakeJwt, "[masked]" },
        { "user@example.com192.0.2.1", "[masked]" }, { "192.0.2.1user@example.com", "[masked]" }, { "admin@[2001:db8::1]", "admin@[[masked]]" },
        // What stands right behind the closing quote of a value is taken with the value, so a second cleaning finds the same value.
        { "Password='fakeSecretValue'aa:bb next", "Password=[masked] next" }, { "pwd=\"fake value\"), then", "pwd=[masked], then" }, { "Password='fakeSecretValue'; Encrypt=True", "Password=[masked]; Encrypt=True" },
        // The name of a named secret and "=" are printed as before, also with spaces around the "=".
        { "password = fakeSecretValue", "password=[masked]" }, { "client_secret= 'x y'", "client_secret=[masked]" }, { "token =abc", "token=[masked]" }, { "sig=a&x=192.0.2.1", "sig=[masked]&x=[masked]" },
        // "Bearer" right after a digit or after a letter that is masked is the word; after a letter that is printed it is the end of another word.
        { "192.0.2.5Bearer ZmFrZS10b2tlbi1mb3ItdGVzdHM", "[masked]" }, { "2001:DB8::ABearer ZmFrZS10b2tlbi1mb3ItdGVzdHM", "[masked]" }, { "port 5Bearer abcdef", "port 5[masked]" },
        // A long run after "Microsoft." or with "providers" in it is left as an Azure path only when nothing in it or next to it is masked (the fourth review).
        { "fe80::4c%Microsoft.qhxdrs/qdwg/yzylxihw/dlpvmd/wjcmllaa", "[masked].[masked]" }, { "fe80::4c%providers/qhxdrs/qdwg/yzylxihw/dlpvmd/wjcmllaa", "[masked]" },
        { "fe80::4c%subscriptions/qhxdrs/qdwg/yzylxihw/dlpvmd/wjcmllaa", "[masked]" }, { "qhxdrs/qdwg/yzylxihw/dlpvmd/wjcmllaa", "[masked]" },
        // A value does not hide a name, a word or an ID that stands in it and reaches further.
        { "Bearer abc2001:db8::5Bearer ZmFrZS10b2tlbi1mb3ItdGVzdHM", "[masked]" }, { "key=abctoken = fakeSecretValue", "key=[masked]" },
        { "a@example.com@example.org", "[masked]" }, { $"{G}-2222-3333-4444-555555555555", "[masked]" },
        // Unless something else covers the name: an email address, a long run.
        { "user@example.com.token=abc", "[masked]" }, { "my.token=x@example.com", "my.token=[masked]" }
    };

    [Theory]
    [MemberData(nameof(UrlsIdsAndSecrets))]
    public void F6_EveryFormIsFoundInTheSameTextAndMaskedOnce(string raw, string cleaned)
    {
        Assert.Equal(cleaned, TextSafety.Clean(raw));
        Whole(raw, cleaned);
    }

    [Fact]
    public void F6_ASecretNextToAnAddressLeavesNoPieceOfEither()
    {
        // The text, and the part of it that must not be printed.
        (string Text, string Value)[] secrets =
        [
            ($"AccountKey={FakeKey}", FakeKey), ("Password='fakeSecretValue'", "fakeSecretValue"), ("Password=fakePassw0rd;", "fakePassw0rd"), ($"sig={FakeSignature}", FakeSignature),
            ("Bearer ZmFrZS10b2tlbi1mb3ItdGVzdHM", "ZmFrZS10b2tlbi1mb3ItdGVzdHM"), (FakeJwt, FakeJwt), (FakeHexKey, FakeHexKey), ("user@example.com", "user@example"), (G, G),
            ("client_secret=\"fake hidden value\"", "fake hidden value")
        ];
        string[] joints = ["", ":", ".", "/", "=", "%", "-", ";", " ", "://", "[", "]:"];
        var count = 0;
        foreach (var address in Ipv6WithADigit.Concat(Ipv4Addresses).Append("2001:db8:14:27:31:42:59:7c").Append("192.0.2.126"))
            foreach (var (text, value) in secrets)
                foreach (var joint in joints)
                    foreach (var raw in new[] { text + joint + address, address + joint + text, text + joint + address + joint + text, address + joint + text + joint + address })
                    {
                        var cleaned = TextSafety.Clean(raw);
                        count++;
                        Assert.False(cleaned.Contains(Core(address), StringComparison.Ordinal) || PieceLeft(cleaned, address) is not null, $"\"{raw}\" gave \"{cleaned}\"");
                        // No six characters in a row of the secret.
                        for (var at = 0; at + 6 <= value.Length; at++)
                            Assert.False(cleaned.Contains(value.Substring(at, 6), StringComparison.Ordinal), $"\"{raw}\" gave \"{cleaned}\"");
                        Whole(raw, cleaned);
                    }
        Assert.Equal(20 * 10 * 12 * 4, count);
    }

    [Fact]
    public void F6_AKeyIsNotLeftAsAnAzurePathWhenSomethingNextToItIsMasked()
    {
        // Base64 without padding that has the form of words joined by "/": masked on its own, and left only as an Azure path.
        string[] keys = ["qhxdrs/qdwg/yzylxihw/dlpvmd/wjcmllaa", "qhxdrs/qdwg/yzylxihw/dlpvmd/wjcmllaa/abcd/efgh", "aGVsbG8vd29ybGQvdGhpcy9pcy9hL2Zha2Uva2V5", FakeHexKey, FakeKey];
        string[] markers = ["Microsoft.", "microsoft.", "providers/", "subscriptions/", "resourceGroups/", "Microsoft.Network/"];
        string[] addresses = ["2001:db8:14:27:31:42:59:7c", "2001:db8::1", "fe80::4c", "fe80::4c%eth0", "fe80::4c%", "2001:db8::/32", "fe80::1%eth0/64", "192.0.2.1", "192.0.2.1/24", "::1"];
        var count = 0;
        // The address stands directly against the marker or the key. With a character that is printed between them
        // ("Microsoft.<key>%<address>") nothing next to the run is masked, and it is left as before.
        foreach (var key in keys)
            foreach (var marker in markers)
                foreach (var address in addresses)
                        foreach (var raw in new[] { address + marker + key, marker + key + address, address + marker + key + address, marker + address + key })
                        {
                            var cleaned = TextSafety.Clean(raw);
                            count++;
                            for (var at = 0; at + 8 <= key.Length; at++)
                                Assert.False(cleaned.Contains(key.Substring(at, 8), StringComparison.Ordinal), $"\"{raw}\" gave \"{cleaned}\"");
                            Assert.False(cleaned.Contains(Core(address), StringComparison.Ordinal) || PieceLeft(cleaned, address) is not null, $"\"{raw}\" gave \"{cleaned}\"");
                            Whole(raw, cleaned);
                        }
        Assert.Equal(5 * 6 * 10 * 4, count);
        // With nothing masked in it or next to it, an Azure type and a resource ID are printed as before.
        Assert.Equal("Microsoft.Network/networkSecurityGroups/securityRules", TextSafety.Clean("Microsoft.Network/networkSecurityGroups/securityRules"));
        Assert.Equal("at [masked]: Microsoft.Network/networkSecurityGroups/securityRules", TextSafety.Clean("at 192.0.2.1: Microsoft.Network/networkSecurityGroups/securityRules"));
        Assert.Equal("/subscriptions/[masked]/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-example",
            TextSafety.Clean($"/subscriptions/{G}/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-example"));
    }

    [Fact]
    public void F6_ATextThatIsCutIsTheSameWhenItIsCleanedAgain()
    {
        // The example of the third review: the cut came right after "Password=[masked]", and a second cleaning took the three full stops for the value.
        var example = string.Concat(Enumerable.Repeat("rg ", 32)) + "gggggg Password='fakeSecretValue' extra output";
        Assert.EndsWith("gggggg Password=[masked]...", TextSafety.Clean(example));
        string[] ends = ["Password='fakeSecretValue' extra output", "token=fakeSecretValue and more text", "192.0.2.1 and more text after it", "2001:db8::1 and more text after it", $"{G} and more text after it",
            "Bearer fakeSecretValue and more text", "user@example.com and more text", $"AccountKey={FakeKey} and more"];
        foreach (var end in ends)
            for (var length = 80; length <= 125; length++)
            {
                var raw = new string('g', length % 3) + string.Concat(Enumerable.Repeat("rg ", length / 3)) + end;
                var cleaned = TextSafety.Clean(raw);
                Assert.True(cleaned.Length <= TextSafety.MaxLength + 3);
                Assert.Equal(cleaned, TextSafety.Clean(cleaned));
                Assert.Equal(cleaned, InJson(raw));
                // A [masked] is whole or is not there; and the cut text was not shown.
                Assert.DoesNotContain("[", cleaned.Replace(TextSafety.Masked, "", StringComparison.Ordinal), StringComparison.Ordinal);
                Assert.DoesNotContain("fakeS", cleaned, StringComparison.Ordinal);
                Assert.DoesNotContain("192.0", cleaned, StringComparison.Ordinal);
                Assert.DoesNotContain("db8", cleaned, StringComparison.Ordinal);
            }
        // What this function prints at a cut is not a new value. Anything else after the name still is.
        Assert.Equal("password=[masked]...", TextSafety.Clean("password=[masked]..."));
        Assert.Equal("password=[masked]", TextSafety.Clean("password=[masked]...x"));
        Assert.Equal("Password=[masked]", TextSafety.Clean("Password=[masked]realSecret"));
        Assert.Equal("password=[masked] next", TextSafety.Clean("password=... next"));
    }

    [Fact]
    public void F6_ALongRunOfTheCharactersOfAnAddressCostsABoundedAmountOfWork()
    {
        static string Times(string piece, int length) => new StringBuilder().Insert(0, piece, length / piece.Length + 1).ToString();
        string[] hostile =
        [
            Times(":", 9000), Times("a:", 9000), Times("a.", 9000), Times("a.a:", 9000), Times("1.", 9000), Times("::1.", 9000), Times("1:2:3:4:5:6:7:", 9000), Times("f", 9000),
            Times("ffff:", 9000) + ":1", Times("0123456789abcdef-", 9000), Times("1234-", 9000) + G, Times("x:", 9000), Times("9.9.9.", 9000), Times(":.", 9000), Times("a:b.c:", 9000),
            Times("12345678-1234-1234-1234-12345678901", 9000), Times("%", 9000), Times("::%a/", 9000), Times("a::", 9000),
            Times("abcde", 9000) + ":", Times("abcdef:", 9000), Times("1:2:3:4:5:6:7:8", 9000), Times("fffff:", 9000) + ":1", "::" + Times("f", 9000), Times("1.2.3.4", 9000), Times("1234.", 9000),
            Times("key=", 9000), Times("k", 4000) + "ey=" + Times("v", 5000), Times("bearer ", 9000), Times("bearer\t", 9000), Times("a@b.c", 9000), Times("a", 4000) + "@" + Times("b.c", 5000),
            Times("abcdefghijklmnop.", 9000), Times("eyJabcde.", 9000), Times("11111111-2222-3333-4444-", 9000), Times("token = ", 9000), Times("pwd='", 9000)
        ];
        TextSafety.Clean("warm up 2001:db8::1");
        var watch = Stopwatch.StartNew();
        foreach (var text in hostile)
        {
            var cleaned = TextSafety.Clean(text);
            Assert.True(cleaned.Length <= TextSafety.MaxLength + 3);
        }
        // 37 values, each cut to 8192 characters before any matching. Measured at 2.2 seconds in all on the machine this
        // was written on; the limit is for a slow machine.
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(20), $"Cleaning took {watch.Elapsed.TotalSeconds:F1} s.");
    }

    // ---- 7: a character outside the first plane is kept whole ----

    // Both columns are UTF-16 code units in hexadecimal: half of a pair on its own can't be given to a test as text.
    [Theory]
    [InlineData("D842 DFB7 91CE 5BB6", "D842 DFB7 91CE 5BB6")]              // a CJK character of Extension B, then two ordinary ones
    [InlineData("0076 006D 002D D83D DE00 002D 0070", "0076 006D 002D D83D DE00 002D 0070")] // an emoji in a name
    [InlineData("D842 DFB7 D842 DFB8", "D842 DFB7 D842 DFB8")]              // a name of such characters only
    [InlineData("0061 D800 0062", "0061 0062")]                             // the first half of a pair on its own
    [InlineData("DC00 0078", "0078")]                                       // the second half on its own
    [InlineData("0078 DE00 D83D 0079", "0078 0079")]                        // the two halves in the wrong order
    [InlineData("0078 D83D", "0078")]                                       // the first half at the end
    [InlineData("D83D D83D DE00 DE00", "D83D DE00")]                        // a pair between two halves
    [InlineData("0061 FFFD 0062", "0061 FFFD 0062")]                        // a replacement character that came as one: kept, as before
    [InlineData("0061 DB40 DC01 0062", "0061 0062")]                        // U+E0001, a tag character (format)
    [InlineData("0061 DB40 DC41 DB40 DC7F 0062", "0061 0062")]              // U+E0041 and U+E007F, tag characters (format)
    [InlineData("0061 DB40 DC00 0062", "0061 0062")]                        // U+E0000, not assigned
    [InlineData("0061 DB80 DC00 DBFF DFFD 0062", "0061 0062")]              // U+F0000 and U+10FFFD, private use
    [InlineData("0061 D834 DD73 0062", "0061 0062")]                        // U+1D173, a musical format character
    [InlineData("0061 200B 202E 0007 0062", "0061 0062")]                   // format and control characters of the first plane, as before
    [InlineData("0061 0020 D83D DE00 0020 0009 0062", "0061 0020 D83D DE00 0020 0062")] // white space around it is still one space
    [InlineData("65E5 672C 8A9E 0020 0065 0301", "65E5 672C 8A9E 0020 0065 0301")]
    public void F7_ACharacterOfTwoCodeUnitsIsKeptWholeOrLeftOutWhole(string raw, string cleaned)
    {
        static string Text(string units) => new([.. units.Split(' ').Select(u => (char)Convert.ToInt32(u, 16))]);
        static string Units(string text) => string.Join(' ', text.Select(c => ((int)c).ToString("X4", CultureInfo.InvariantCulture)));
        Assert.Equal(cleaned, Units(TextSafety.Clean(Text(raw))));
        Assert.Equal(cleaned, Units(SafeText.From(Text(raw)).Value));
        // In the JSON, as text that is whole: no half of a pair is written.
        Assert.Equal(cleaned, Units(InJson(Text(raw))));
    }

    [Fact]
    public void F7_TheCutNeverLeavesHalfOfAPair()
    {
        foreach (var lead in new[] { 118, 119, 120, 121 })
        {
            var cleaned = TextSafety.Clean(string.Concat(Enumerable.Repeat("abc ", 40))[..lead] + "\U0001F600\U0001F600 tail");
            Assert.EndsWith("...", cleaned);
            Assert.DoesNotContain(cleaned.EnumerateRunes(), r => r.Value == 0xFFFD);
        }
    }

    [Fact]
    public void F7_EveryCharacterOfTheFirstPlaneIsHandledAsBefore()
    {
        for (var value = 0; value <= char.MaxValue; value++)
        {
            var c = (char)value;
            // "@" and so on between two letters is no form that is masked, so only the handling of the character shows.
            var category = char.GetUnicodeCategory(c);
            var before = char.IsWhiteSpace(c) || category is UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator ? "x y"
                : char.IsControl(c) || category is UnicodeCategory.Format or UnicodeCategory.Surrogate or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned ? "xy"
                : $"x{c}y";
            if (c == ':')
                continue; // "x:y" is ordinary text; see OrdinaryText
            Assert.True(before == TextSafety.Clean($"x{c}y"), $"U+{value:X4}");
        }
    }

    // ---- 8: the documents say what the health part did not check ----

    [Fact]
    public void F8_TheDocumentsSayThatChangesAboveWereNotCheckedAndNotThatAssignmentsWereNotRead()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "global.json")))
            root = Path.GetDirectoryName(root) ?? throw new InvalidOperationException("The repository root was not found.");
        var plugin = Path.Combine(root, ".github", "plugins", "azure-sre");
        var skill = File.ReadAllText(Path.Combine(plugin, "skills", "az-check", "SKILL.md")).ReplaceLineEndings("\n");
        Assert.Contains("the health part didn't check changes to role assignments made on the resource group or above", skill);
        Assert.Contains("the security part counts the current ones", skill);
        var readme = File.ReadAllText(Path.Combine(plugin, "tools", "azops", "README.md")).ReplaceLineEndings("\n");
        Assert.Contains("It doesn't check changes to role assignments made on the resource group, the subscription, or a management group", readme);
        // What azops prints is the same statement, about changes.
        Assert.Contains("did not check changes to them", ResourceCheck.RolesAbove);
        foreach (var file in Directory.EnumerateFiles(plugin, "*.md", SearchOption.AllDirectories).Append(Path.Combine(root, "README.md")))
        {
            var text = File.ReadAllText(file);
            Assert.DoesNotContain("or above weren't checked", text);
            Assert.DoesNotContain("management group aren't checked", text);
        }
    }
}
