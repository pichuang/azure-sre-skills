using System.Text.RegularExpressions;
using System.Text.Json;
using Xunit;

namespace AzOps.Tests;

// What was changed before 0.5.0, after a trial by someone who had not seen the code. Synthetic data only.
public sealed class Release050Tests
{
    private static SecurityRule_ Keyed(string type, string id) => new(SecurityRules.For(type).Single(r => r.Id == id));
    private sealed record SecurityRule_(SettingRule Rule);

    private static string Unhealthy(string type, string rule, string resource, string severity = "Medium", string risk = "") =>
        Sec.Assessment(Keyed(type, rule).Rule.AssessmentKey!, Keyed(type, rule).Rule.Name, severity: severity, risk: risk, resource: resource);

    private static Finding DefenderItem(SecurityReport r, string name) => r.Findings.Single(f => f.Kind == FindingKind.Defender && f.Name!.Value == name);

    // ---- 1. a setting that is not flagged, and Defender's Unhealthy verdict for the same check ----

    private static SecurityReport StorageClosedWithDefaultAllow(string severity = "Medium", params string[] more) =>
        Cfg.Report(Cfg.Storage, Sec.Rows(Cfg.Row(Cfg.Storage, Cfg.StorageType, ("publicNetworkAccess", "Disabled"), ("defaultAction", "Allow"), ("ipRuleCount", 0), ("virtualNetworkRuleCount", 0))),
            Sec.Rows([Unhealthy(Cfg.StorageType, "S3", Cfg.Storage, severity), .. more]));

    [Fact]
    public void ASettingThatIsNotFlaggedAndAnUnhealthyVerdictOfTheSameCheckNameEachOther()
    {
        var r = StorageClosedWithDefaultAllow();
        var item = DefenderItem(r, "Storage accounts should restrict network access using virtual network rules");
        // Defender's verdict is still an item of its own, with its own severity and class.
        Assert.Equal((FindingClass.NeedsConfirmation, Severity.Medium, false), (item.Class, item.Severity, item.Contradiction));
        var beside = Assert.Single(item.Evidence, e => e.Kind == EvidenceKind.SettingNotFlagged);
        Assert.Equal(("S3", SettingNote.PublicAccessOffDefaultAllows), (beside.Rule!.Id, beside.Note));
        Assert.Equal(item.Number, Cfg.None(r, "S3")!.DefenderItem);
        var text = Sec.Text(r);
        Assert.Contains($"Defender's verdict for the same check is Unhealthy: see item {item.Number}.", text);
        Assert.Contains("publicNetworkAccess = Disabled; networkAcls.defaultAction = Allow", text.Split('\n').Single(l => l.Contains("Setting read this time (S3 ")));
        Assert.Contains("Azure Storage documents that publicNetworkAccess takes precedence, and that Defender also reports on networkAcls.defaultAction", text);
        Assert.Contains("https://learn.microsoft.com/azure/storage/common/storage-network-security-limitations", text);
        Assert.Contains("azops does not lower Defender's verdict", text);
    }

    [Fact]
    public void AHighVerdictStaysAConfirmedRiskWhenTheSettingIsNotFlagged()
    {
        var r = StorageClosedWithDefaultAllow("High");
        var item = DefenderItem(r, "Storage accounts should restrict network access using virtual network rules");
        Assert.Equal((FindingClass.ConfirmedRisk, Severity.High), (item.Class, item.Severity));
        Assert.Equal(1, r.Counts.ConfirmedRisk);
    }

    [Fact]
    public void AnItemThatAnotherLinePointsToIsAlwaysListed()
    {
        var r = StorageClosedWithDefaultAllow("Low", [.. Enumerable.Range(1, 8).Select(i => Sec.Assessment($"h{i}", $"Example high severity recommendation {i}", resource: Cfg.Storage))]);
        var item = DefenderItem(r, "Storage accounts should restrict network access using virtual network rules");
        Assert.True(item.Listed);
        Assert.Contains($"{item.Number}. \"Storage accounts should restrict network access using virtual network rules\" [Low]", Sec.Text(r));
        // The limit on the other items is what it was.
        Assert.Equal(SecurityCheck.ListLimit + 1, r.Findings.Count(f => f.Listed));
    }

    public static TheoryData<string, string> KeyedRulesThatCanBeNotFlagged() => new()
    {
        { Cfg.Storage, "S3" }, { Cfg.Storage, "S4" }, { Cfg.Vault, "K3" }, { Cfg.Vault, "K5" }, { Cfg.Site, "A1" }, { Cfg.Site, "A2" },
        { Cfg.Site, "A3" }, { Cfg.Site, "A4" }, { Cfg.Site, "A5" }, { Cfg.Server, "Q3a" }, { Cfg.Server, "Q4" }
    };

    [Theory]
    [MemberData(nameof(KeyedRulesThatCanBeNotFlagged))]
    public void EveryRuleWithAnAssessmentKeyPointsToAnUnhealthyVerdictOfItsCheck(string id, string rule)
    {
        var type = Cfg.Type(id);
        var r = Cfg.Report(id, assessments: Sec.Rows(Unhealthy(type, rule, id)));
        var item = DefenderItem(r, Keyed(type, rule).Rule.Name);
        Assert.Equal(rule, Assert.Single(item.Evidence, e => e.Kind == EvidenceKind.SettingNotFlagged).Rule!.Id);
        Assert.Equal(item.Number, Cfg.None(r, rule)!.DefenderItem);
        Assert.True(item.Listed);
    }

    // ---- a setting check whose field did not come back is counted, whatever else names it ----

    public static TheoryData<string, string, string> FieldsThatDidNotComeBack() => new()
    {
        { Cfg.Site, "A5", "identityType" }, { Cfg.Site, "A1", "httpsOnly" }, { Cfg.Storage, "S1", "supportsHttpsTrafficOnly" }, { Cfg.Storage, "S4", "minimumTlsVersion" },
        { Cfg.Vault, "K2", "enableSoftDelete" }, { Cfg.Vault, "K4", "enableRbacAuthorization" }, { Cfg.Server, "Q1", "publicNetworkAccess" }, { Cfg.Server, "Q4", "minimalTlsVersion" }
    };

    [Theory]
    [MemberData(nameof(FieldsThatDidNotComeBack))]
    public void AFieldThatDidNotComeBackIsUnderNotCheckedAndCountedAlsoWhenDefenderHasAVerdict(string id, string rule, string field)
    {
        var type = Cfg.Type(id);
        var plan = SecurityRules.Plan(id, type)!;
        var row = Sec.Rows(Cfg.Row(plan.TargetId, plan.TargetType, (field, Cfg.Absent)));
        foreach (var defender in new[] { true, false })
        {
            var r = Cfg.Report(id, row, defender ? Sec.Rows(Unhealthy(type, rule, id)) : null);
            var unchecked_ = Cfg.Unchecked(r, rule);
            Assert.NotNull(unchecked_);
            Assert.Equal(NotCheckedWhy.FieldUnknown, unchecked_.Why);
            // One field can be read by two checks (the SQL server's public access and TLS fields are), so the number is
            // that of the checks that read it. Defender's verdict never makes it smaller.
            var expected = rule is "Q1" or "Q4" ? 2 : 1;
            Assert.Equal(expected, r.SettingsNotChecked);
            Assert.Contains($"{expected} setting check{(expected == 1 ? "" : "s")} not checked", SecurityOutput.Headline(r));
            if (!defender)
            {
                Assert.Null(unchecked_.DefenderItem);
                continue;
            }
            var item = DefenderItem(r, Keyed(type, rule).Rule.Name);
            Assert.Equal(item.Number, unchecked_.DefenderItem);
            Assert.True(item.Listed);
            Assert.Contains(item.Evidence, e => e.Kind == EvidenceKind.SettingFieldUnknown && e.Rule!.Id == rule);
            Assert.Contains($"Defender's verdict for the same check is Unhealthy: see item {item.Number}.", Sec.Text(r));
            Assert.Contains("It is counted under Not checked.", Sec.Text(r));
        }
    }

    [Fact]
    public void ASettingThatIsAlreadyAnItemToConfirmIsNotCountedAsNotChecked()
    {
        // K1 without the field is an item that needs confirmation (example 3 of the skill): it is not counted twice.
        var r = SecurityCheck.Evaluate(Sec.Example3());
        Assert.Equal("Unconfirmed", Cfg.Where(r, "K1"));
        Assert.Equal(0, r.SettingsNotChecked);
    }

    // ---- 11. a setting azops never reads points to Defender's verdict for it ----

    [Fact]
    public void ACheckThatIsNotReadPointsToDefendersVerdictForIt()
    {
        var r = Cfg.Report(Cfg.Server, assessments: Sec.Rows(Unhealthy(Cfg.ServerType, "Q5", Cfg.Server, "Low")));
        var item = DefenderItem(r, "Auditing on SQL server should be enabled");
        Assert.Equal(item.Number, Cfg.Unchecked(r, "Q5")!.DefenderItem);
        Assert.True(item.Listed);
        var line = Sec.Text(r).Split('\n').Single(l => l.Contains("Setting Q5 "));
        Assert.Contains($"Defender's verdict for the same check is Unhealthy: see item {item.Number}.", line);
        Assert.Contains(item.Evidence, e => e.Kind == EvidenceKind.SettingNotRead && e.Rule!.Id == "Q5");
        // Without a verdict the line is what it was.
        Assert.Null(Cfg.Unchecked(Cfg.Report(Cfg.Server), "Q5")!.DefenderItem);
    }

    // ---- 6. K3 ----

    private static SecurityReport Vault(object access, object? action, bool counts, SecurityRead? assessments = null) =>
        Cfg.Report(Cfg.Vault, Sec.Rows(Cfg.Row(Cfg.Vault, Cfg.VaultType, ("publicNetworkAccess", access), ("defaultAction", action ?? Cfg.Absent),
            ("ipRuleCount", counts ? 0 : Cfg.Absent), ("virtualNetworkRuleCount", counts ? 0 : Cfg.Absent))), assessments);

    [Fact]
    public void AVaultWithPublicAccessOffIsNotFlaggedWhateverItsFirewallAndTheTrustedServicesAreSaid()
    {
        foreach (var action in new[] { null, "Deny", "Allow" })
        {
            var r = Vault("Disabled", action, action is not null);
            Assert.Equal("NoHit", Cfg.Where(r, "K3"));
            var line = Sec.Text(r).Split('\n').Single(l => l.Contains("K3 "));
            Assert.Contains("publicNetworkAccess = Disabled", line);
            Assert.Contains("Public network access is off, which Key Vault documents as blocking connections from public networks whatever the firewall says. Trusted Microsoft services can still pass when the vault lets them bypass the firewall (networkAcls.bypass)", line);
            Assert.Contains("https://learn.microsoft.com/azure/key-vault/general/network-security", line);
        }
    }

    [Fact]
    public void AVaultWithPublicAccessOnAndNoFirewallSettingAtAllNeedsConfirmation()
    {
        var r = Vault("Enabled", null, false);
        Assert.Equal("Unconfirmed", Cfg.Where(r, "K3"));
        var found = Cfg.Found(r, "K3")!;
        Assert.Equal((FindingClass.NeedsConfirmation, SettingNote.FirewallNotReturned), (found.Class, found.Evidence[0].Note));
        var text = Sec.Text(r);
        Assert.Contains("azops read no firewall setting (networkAcls) for this vault, so this is not a confirmed setting.", text);
        Assert.Contains("the firewall is off by default", text);
        Assert.Contains("az keyvault show --name <vault-name> --query properties.networkAcls", text);
        Assert.Equal(0, r.SettingsNotChecked);

        // With Defender's Unhealthy verdict of the same check it is one item, and the verdict is on it.
        var both = Vault("Enabled", null, false, Sec.Rows(Unhealthy(Cfg.VaultType, "K3", Cfg.Vault)));
        var item = Cfg.Found(both, "K3")!;
        Assert.Contains(item.Evidence, e => e.Kind == EvidenceKind.DefenderVerdict && e.State == AssessmentState.Unhealthy);
        Assert.DoesNotContain(both.Findings, f => f.Kind == FindingKind.Defender);
    }

    [Theory]
    [InlineData("Enabled", null, true)]        // the default action is missing and the lists are there: not the form of a vault without a firewall setting
    [InlineData("Enabled", "Sometimes", false)]
    [InlineData("Sometimes", null, false)]
    public void AnyOtherFormOfTheFirewallFieldsStaysNotChecked(string access, string? action, bool counts) =>
        Assert.Equal("FieldUnknown", Cfg.Where(Vault(access, action, counts), "K3"));

    [Fact]
    public void AVaultRowFromAReadThatWasNotCompleteIsNotJudgedByAFieldThatIsMissing()
    {
        var row = Sec.Rows(ReadProblem.PagingIncomplete, Cfg.Row(Cfg.Vault, Cfg.VaultType, ("publicNetworkAccess", "Enabled"), ("defaultAction", Cfg.Absent),
            ("ipRuleCount", Cfg.Absent), ("virtualNetworkRuleCount", Cfg.Absent)));
        Assert.Equal("NotRead", Cfg.Where(Cfg.Report(Cfg.Vault, row), "K3"));
    }

    // ---- 5. a public IP that is not on a network interface ----

    private const string NetworkRg = $"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers/Microsoft.Network";

    private static SecurityReport PublicIp(string? attached, string? natGateway = null)
    {
        var scene = new Net.Scene { Id = Net.Pip(1), Type = Net.PublicIpType };
        scene.Own.Add(Net.PipRow(Net.Pip(1), "Standard", attached, natGateway));
        return scene.Report();
    }

    [Theory]
    [InlineData("azureFirewalls/fw-example/azureFirewallIpConfigurations/config-a", "an Azure Firewall", "DNAT rules")]
    [InlineData("bastionHosts/bastion-example/bastionHostIpConfigurations/config-a", "an Azure Bastion host", "AzureBastionSubnet")]
    [InlineData("loadBalancers/lb-example/frontendIPConfigurations/config-a", "a load balancer", "inbound NAT rules")]
    [InlineData("applicationGateways/agw-example/frontendIPConfigurations/config-a", "an application gateway", "listeners")]
    [InlineData("virtualNetworkGateways/vgw-example/ipConfigurations/config-a", "a virtual network gateway (VPN or ExpressRoute)", "connections")]
    [InlineData("APPLICATIONGATEWAYS/agw-example/frontendIPConfigurations/config-a", "an application gateway", "listeners")]
    public void APublicIpOnSomethingElseNamesWhatItIsOnAndHowToCheckThat(string attached, string what, string how)
    {
        var r = PublicIp($"{NetworkRg}/{attached}");
        Assert.Equal(("NotChecked:NotSupported", "NotChecked:NotSupported"), (Net.Where(r, "V1"), Net.Where(r, "V2")));
        foreach (var line in Sec.Text(r).Split('\n').Where(l => l.Contains("Setting V1 ") || l.Contains("Setting V2 ")))
        {
            Assert.Contains($"the public IP is attached to = {what}", line);
            Assert.Contains(how, line);
            Assert.DoesNotContain("open the network interface", line);
            Assert.DoesNotContain("IP flow verify", line);
        }
        // What it is attached to is named by its kind only: no ID and no name of it is printed.
        var all = Sec.Everything(r);
        Assert.DoesNotContain("-example/", all);
        Assert.DoesNotContain("config-a", all);
    }

    [Fact]
    public void APublicIpOfANatGatewayIsNamedAsThat()
    {
        var r = PublicIp(null, $"{NetworkRg}/natGateways/nat-example");
        var line = Sec.Text(r).Split('\n').First(l => l.Contains("Setting V1 "));
        Assert.Contains("the public IP is attached to = a NAT gateway", line);
        Assert.DoesNotContain("open the network interface", line);
        Assert.DoesNotContain("nat-example", Sec.Everything(r));
    }

    [Theory]
    [InlineData($"{NetworkRg}/somethingNew/new-example/ipConfigurations/config-a")]
    [InlineData("/subscriptions/" + Azops.Sub + "/resourceGroups/rg-example/providers/Microsoft.Other/azureFirewalls/fw-example/ipConfigurations/config-a")]
    // Review round 1: the parent type and the child type have to be a pair that holds a public IP.
    [InlineData($"{NetworkRg}/LoadBalancers/lb-example/backendAddressPools/pool-a")]
    [InlineData($"{NetworkRg}/loadBalancers/lb-example/inboundNatRules/rule-a")]
    [InlineData($"{NetworkRg}/azureFirewalls/fw-example/frontendIPConfigurations/config-a")]
    [InlineData($"{NetworkRg}/bastionHosts/bastion-example/ipConfigurations/config-a")]
    [InlineData($"{NetworkRg}/applicationGateways/agw-example/backendAddressPools/pool-a")]
    [InlineData($"{NetworkRg}/virtualNetworkGateways/vgw-example/frontendIPConfigurations/config-a")]
    [InlineData("not-an-id")]
    public void AKindOfResourceThatAzopsDoesNotNameGetsNoStepsOfANetworkInterface(string attached)
    {
        var r = PublicIp(attached);
        var line = Sec.Text(r).Split('\n').First(l => l.Contains("Setting V1 "));
        Assert.Contains("the public IP is attached to = a kind of resource azops does not name", line);
        Assert.Contains("open the public IP address > Overview > Associated to", line);
        Assert.DoesNotContain("open the network interface", line);
        Assert.DoesNotContain("config-a", Sec.Everything(r));
    }

    [Fact]
    public void APublicIpThatNamesNothingIsNotSaidToBeOnAnything()
    {
        var line = Sec.Text(PublicIp(null)).Split('\n').First(l => l.Contains("Setting V1 "));
        Assert.Contains("NotReturned", line);
        Assert.DoesNotContain("open the network interface", line);
    }

    // ---- 10. App Service access restrictions ----

    [Fact]
    public void AnAppSaysThatItsAccessRestrictionsWereNotRead()
    {
        foreach (var id in new[] { Cfg.Site, Cfg.Slot })
        {
            var r = Cfg.Report(id);
            Assert.NotNull(Sec.NotChecked(r, NotCheckedWhat.AccessRestrictions, NotCheckedWhy.NotRead));
            Assert.Contains("- Access restrictions (the IP rules of the app and of its SCM site): NotRead. azops does not read this.", Sec.Text(r));
            Assert.Equal(0, r.SettingsNotChecked);
        }
        Assert.Null(Sec.NotChecked(Cfg.Report(Cfg.Storage), NotCheckedWhat.AccessRestrictions, NotCheckedWhy.NotRead));
    }

    // ---- 14. words ----

    [Fact]
    public void ACheckThatFoundNothingIsNotWordedAsARequirementThatIsNotMet()
    {
        var text = Sec.Text(Cfg.Report(Cfg.Storage));
        Assert.DoesNotContain("does not meet the condition", text);
        Assert.Contains("- Check S1 \"Secure transfer to storage accounts should be enabled\" found nothing to flag in the setting read this time (supportsHttpsTrafficOnly = true). That is not Defender's verdict.", text);
    }

    [Fact]
    public void TheDifferenceBetweenSeverityAndRiskLevelIsSaidWhereARiskLevelIsPrinted()
    {
        const string Said = "The severity in brackets is the one Defender gives the recommendation; Risk level is Defender's rating of this resource in its environment. The two can differ.";
        Assert.Contains(Said, Sec.Text(SecurityCheck.Evaluate(Sec.Ev(assessments: Sec.Rows(Sec.Assessment("k1", "Example A", risk: "Low"))))));
        Assert.DoesNotContain(Said, Sec.Text(SecurityCheck.Evaluate(Sec.Ev(assessments: Sec.Rows(Sec.Assessment("k1", "Example A"))))));
    }

    // ---- 2. the second line of the conclusion ----

    [Fact]
    public async Task TheSecuritySummaryIsTheSecondLineOfTheConclusionAndTheHealthPartIsWhatItWas()
    {
        var azure = new SecAzure { On = (source, _, _) => source == "assessments" ? Sec.Graph([Sec.Assessment("k1", "Example A")]) : null };
        var run = await azure.RunAsync();
        var lines = run.Lines;
        var at = Array.IndexOf(lines, "Conclusion");
        Assert.StartsWith("  No availability or operations problem found with vm-app-01:", lines[at + 1]);
        Assert.StartsWith("  Security, a separate part: confirmed risk items 1; items that need confirmation 0; setting checks not checked ", lines[at + 2]);
        Assert.EndsWith("See Security. The other lines of this conclusion cover availability and operations only.", lines[at + 2]);
        Assert.Equal(0, run.Exit);

        // The JSON has every field it had, with the same names.
        var json = (await azure.RunAsync(json: true)).Json();
        Assert.Equal("Healthy", json.GetProperty("verdict").GetString());
        Assert.Equal(1, json.GetProperty("security").GetProperty("counts").GetProperty("confirmedRisk").GetInt32());
    }

    // ---- the documents: items 7, 9, (2), (5) ----

    private static string Repo(params string[] parts)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "global.json")))
            dir = dir.Parent;
        // A checkout can have either line ending; the tests read one.
        return File.ReadAllText(Path.Combine([dir!.FullName, .. parts])).ReplaceLineEndings("\n");
    }

    private static string Skill(string name) => Repo(".github", "plugins", "azure-sre", "skills", name, "SKILL.md");

    [Fact]
    public void TheReadmeAsksForTheVersionThatPassesTheCapabilityCheck()
    {
        var readme = Repo("README.md");
        Assert.Contains("needs `azops` 0.5.0 or later", readme);
        Assert.Contains("If you installed `azops` 0.5.0 or later", readme);
        Assert.DoesNotContain("0.4.0 or later", readme);
        Assert.Contains("\"version\": \"0.5.0\"", Repo(".github", "plugins", "azure-sre", "plugin.json"));
        Assert.Contains("\"version\": \"0.5.0\"", Repo(".github", "plugin", "marketplace.json"));
        Assert.Contains("\n## 0.5.0\n", Repo(".github", "plugins", "azure-sre", "CHANGELOG.md"));
        Assert.DoesNotContain("## Unreleased", Repo(".github", "plugins", "azure-sre", "CHANGELOG.md"));
    }

    [Fact]
    public void TheReadmeGivesTheSmallestPermissionForNonInteractiveUseAndNoBlanketOne()
    {
        var readme = Repo("README.md");
        Assert.Contains("--allow-tool 'shell(azops:*)'", readme);
        Assert.Contains("--allow-all-paths", readme);
        Assert.Contains("reads an argument that starts with `/` as a file path", readme);
        Assert.Contains("Don't use `--allow-all` or `--allow-all-tools`", readme);
        // Review round 1: the first example gives a name, one rule for azops and no path option. The full ID is a
        // second example, with what the option removes and where to use it.
        var commands = Regex.Matches(readme, @"(?m)^\s*copilot [^\n]*--allow-tool[^\n]*$").Select(m => m.Value).ToArray();
        Assert.Equal(2, commands.Length);
        Assert.All(commands, c => Assert.Single(Regex.Matches(c, "--allow-tool")));
        Assert.Contains("-p '/az-check <resource-name>'", commands[0]);
        Assert.DoesNotContain("--allow-all-paths", commands[0]);
        Assert.Contains("--allow-all-paths -p '/az-check <resource-id>'", commands[1]);
        Assert.Contains("`--allow-all-paths` removes every path limit of the session", readme);
        Assert.Contains("Use it only in a controlled environment", readme);
        Assert.Contains("or use interactive mode", readme);
        Assert.DoesNotMatch(@"copilot [^\n]*--allow-all(-tools)?(\s|$)", readme);
    }

    [Theory]
    [InlineData("az-check")]
    [InlineData("az-conn")]
    [InlineData("az-run")]
    public void ASkillSaysThatARefusedCommandIsAPermissionAndDoesNotSendTheUserToInstallAgain(string name)
    {
        var skill = Skill(name);
        Assert.Contains("A command that your client refused to run is not a copy that failed the check.", skill);
        Assert.Contains("Don't give the install commands for that: installing azops again changes nothing.", skill);
        Assert.Contains("don't give the same install commands again", skill);
        Assert.DoesNotContain("azure-sre-preview-6", skill);
    }

    [Fact]
    public void AzRunChecksTheCapabilityBeforeItCreatesAnything()
    {
        var skill = Skill("az-run");
        var rule = skill.IndexOf("Create no file and no folder until a copy has passed it", StringComparison.Ordinal);
        Assert.True(rule > 0 && rule < skill.IndexOf("mktemp -d", StringComparison.Ordinal));
    }

    [Fact]
    public void TheReadmeAndTheChangelogSayWhatAOneSidedUpdateShows()
    {
        var readme = Repo("README.md");
        Assert.Contains("## Keep the plugin and azops at the same version", readme);
        Assert.Contains("| The plugin only; `azops` is still 0.4.0 |", readme);
        Assert.Contains("| `azops` only; the plugin is still 0.4.0 |", readme);
        Assert.Contains("don't install it again", readme);
        var log = Repo(".github", "plugins", "azure-sre", "CHANGELOG.md");
        Assert.Contains("With `azops` updated and the plugin still at 0.4.0", log);
        Assert.Contains("With the plugin updated and `azops` still at 0.4.0", log);
    }
}
