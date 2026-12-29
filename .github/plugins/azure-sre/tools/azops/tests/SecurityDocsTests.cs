using System.Text.RegularExpressions;

namespace AzOps.Tests;

// Test 61 of the design: the skill's headings, the three examples, and their numbers.
public class SecurityDocsTests
{
    private static string Plugin()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "global.json")))
            root = Path.GetDirectoryName(root) ?? throw new InvalidOperationException("The repository root was not found.");
        return Path.Combine(root, ".github", "plugins", "azure-sre");
    }

    private static string Read(params string[] parts) => File.ReadAllText(Path.Combine([Plugin(), .. parts])).Replace("\r\n", "\n");

    [Fact]
    public void TheReadmeListsEveryRuleOfTheTableWithItsFieldsItsSeverityAndItsDocument()
    {
        var readme = Read("tools", "azops", "README.md");
        var rules = SecurityRules.All.GroupBy(r => r.Id).ToArray();
        Assert.Equal(25, rules.Length);
        var rows = Regex.Matches(readme, @"(?m)^\| ([A-Z][0-9][a-z]?) \| (.*) \|$").ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value.Split(" | "));
        Assert.Equal(rules.Select(g => g.Key).Order(), rows.Keys.Order());
        foreach (var group in rules)
        {
            var rule = group.First();
            var row = rows[rule.Id];
            // The last word of each field the rule reads is in the row, and so is the rule's document.
            Assert.All(rule.Reads, read => Assert.Contains(Regex.Match(read, @"[A-Za-z]+(?=\W*(\(.*\))?$)").Value, row[0]));
            Assert.Contains($"({rule.Doc})", row[4]);
            // Q3a is never a hit, so its severity is never used.
            var severity = rule.Id == "Q3a" ? "not used" : rule.Severity == Severity.NotRated ? "none (Policy)" : rule.Severity.ToString();
            Assert.Equal(severity, row[3]);
            // Every variant of a rule (web app, function app, slot) reads the same fields and has the same severity.
            Assert.All(group, r => Assert.Equal((rule.Severity, rule.Doc), (r.Severity, r.Doc)));
        }
        var contradicting = string.Join(", ", SecurityRules.All.Where(r => r.CanContradict).Select(r => r.Id).Distinct().Order());
        Assert.Equal("K1, K2, K4, Q1, S1, S2, S5", contradicting);
        Assert.Contains("For K1, K2, K4, Q1, S1, S2, and S5, the built-in policy definition", readme);
        // What is never called is named, and the lab limit of the slot checks is said.
        foreach (var never in new[] { "`listKeys`", "`config/appsettings/list`", "`config/connectionstrings/list`", "`config/publishingcredentials/list`", "`publishxml`", "`vault.azure.net`" })
            Assert.Contains(never, readme);
        Assert.Contains("Not tested against a deployment slot in Azure", readme);
        Assert.Contains("never fills in a default for a missing field", readme);

        // The skill reads "Owner 0" as a number of the rows that were confirmed to apply.
        var skill = Read("skills", "az-check", "SKILL.md");
        Assert.Contains("A number such as `Owner 0` counts only the rows that were confirmed to apply to the resource.", skill);
        Assert.Contains("never write that there is no Owner", skill);
        Assert.Contains("`NotReturned`", skill);
        Assert.Contains("never say the setting is on, off, safe, or a default", skill);
    }

    [Fact]
    public void T61_TheSkillPutsTheSecurityPartBetweenWhatIsUnknownAndTheNextSteps()
    {
        var skill = Read("skills", "az-check", "SKILL.md");
        var section = skill[skill.IndexOf("## 3. Report the security part", StringComparison.Ordinal)..skill.IndexOf("<!-- shared:az-rules -->", StringComparison.Ordinal)];
        Assert.Contains("資安檢查 (Security check), between 還不知道的事 and 下一步", section);
        Assert.Contains("涵蓋範圍, Defender 告警, 確認的風險, 需要確認, 已檢查未發現, 未檢查, 在此範圍以上的角色指派", section);
        Assert.Contains("[security-examples.md](security-examples.md)", section);
        Assert.Contains("all synthetic data", section);
        // The order of the parts azops prints is the order the skill gives.
        var printed = Sec.Text(SecurityCheck.Evaluate(Sec.Ev(assessments: Sec.Rows(Sec.Assessment("k1", "Example A"), Sec.Assessment("k2", "Example B", severity: "Medium")),
            policy: Sec.Rows(Sec.Policy("Compliant")), roles: Sec.Rows(Sec.Role(1, $"/subscriptions/{Azops.Sub}")))));
        string[] parts = ["Coverage", "Defender alerts", "Confirmed risk (", "Needs confirmation (", "Checked, none found", "Not checked", "Role assignments at or above this scope"];
        var at = parts.Select(p => printed.IndexOf("\n" + p, StringComparison.Ordinal)).ToArray();
        Assert.All(at, i => Assert.True(i > 0, printed));
        Assert.Equal(at.Order(), at);
        // The shared rules still give the five headings, and the three skills still share them word for word.
        static string Shared(string text) => Regex.Match(text, "<!-- shared:az-rules -->.*<!-- /shared:az-rules -->", RegexOptions.Singleline).Value;
        Assert.Contains("結論、依據、還不知道的事、下一步、總耗時", Shared(skill));
        Assert.Equal(Shared(skill), Shared(Read("skills", "az-conn", "SKILL.md")));
        Assert.Equal(Shared(skill), Shared(Read("skills", "az-run", "SKILL.md")));
        Assert.Contains("the security part has its own status on the first line under `Security`", Shared(skill));
        // An older azops has no security part. The skill refuses it at the capability check, stops, and never reports a security check from it.
        Assert.Contains("A 0.4.0 build prints an older capability ID, fails the check, and is never run", section);
        Assert.Contains("don't write 資安檢查 or say that a security check was done unless the report you got has a `Security` section", section);
        Assert.Contains("Use the candidate only when the exit code is 0 and the output is exactly `azure-sre-preview-7`.", Shared(skill));
        Assert.Contains("If no candidate passes, tell the user which copies you tried and what each printed.", Shared(skill));
        Assert.Contains("Then stop. Don't answer the question with Azure CLI, Resource Graph, or KQL queries of your own", Shared(skill));
        Assert.Equal("azure-sre-preview-7", TriageArgs.Capability);
    }

    [Fact]
    public void T61_TheThreeExamplesAreMarkedAsSyntheticAndAreWhatAzopsPrints()
    {
        var doc = Read("skills", "az-check", "security-examples.md");
        Assert.Contains("**All three examples are synthetic data.**", doc);
        var headings = Regex.Matches(doc, @"(?m)^## (.+)$").Select(m => m.Groups[1].Value).ToArray();
        Assert.Equal(3, headings.Length);
        Assert.All(headings, h => Assert.EndsWith("(synthetic data)", h));
        var blocks = Regex.Matches(doc, "```text\n(.*?)\n```", RegexOptions.Singleline).Select(m => m.Groups[1].Value).ToArray();
        SecurityEvidence[] examples = [Sec.Example1(), Sec.Example2(), Sec.Example3()];
        Assert.Equal(examples.Length, blocks.Length);
        for (var i = 0; i < examples.Length; i++)
            Assert.Equal(Sec.Printed(SecurityCheck.Evaluate(examples[i])), blocks[i]);

        // The numbers of each example, counted again from the report.
        var one = SecurityCheck.Evaluate(examples[0]);
        Assert.Equal(new AssessmentCounts(20, 8, 9, 3, 0), one.Assessments);
        Assert.Equal((2, 9, 5, 6), (one.Counts.ConfirmedRisk, one.Counts.NeedsConfirmation, one.Counts.Listed, one.Counts.NotListedTotal));
        Assert.Equal(one.Findings.Count, one.Counts.Listed + one.Counts.NotListedTotal);
        Assert.Equal(9, one.Findings.Count(f => f.Kind == FindingKind.Defender));
        Assert.Equal((15, 13, 2), (one.Policy!.Total, one.Policy.Compliant, one.Policy.NonCompliant));
        var r = one.RoleAssignments!;
        Assert.Equal(r.Total, r.Root + r.ManagementGroup + r.Subscription + r.ResourceGroup + r.Resource + r.ScopeUnrecognized);
        Assert.Equal(r.Total, r.Users + r.Groups + r.ServicePrincipals + r.OtherPrincipals + r.PrincipalUnrecognized);
        Assert.Equal((12, 5, 4, 2, 1, 4, 3, 5, 3, 2, 1), (r.Total, r.ManagementGroup, r.Subscription, r.ResourceGroup, r.Resource, r.Users, r.Groups, r.ServicePrincipals, r.Owner, r.Contributor, r.UserAccessAdministrator));

        var two = SecurityCheck.Evaluate(examples[1]);
        Assert.Equal((SecurityStatus.Partial, 1, 6), (two.Status, two.Findings.Count, two.NotChecked.Count));
        Assert.Null(two.RoleAssignments);
        // Example 2: one setting hit (S5) and four settings that meet no rule. Example 3: K1 came without its field, needs confirmation, and is one item with the Defender verdict of the same key.
        Assert.Equal(("S5", 4, 6), (Assert.Single(two.Findings).Rule!.Id, two.CheckedNoneFound.Count, two.Sources.Count));
        Assert.Contains("6 sources = 1 denied + 4 with no data + 1 complete", doc);
        Assert.Contains("設定檢查 S5「Storage accounts should prevent shared key access」［Medium］", doc);

        var three = SecurityCheck.Evaluate(examples[2]);
        Assert.Equal(new AssessmentCounts(6, 4, 1, 1, 0), three.Assessments);
        Assert.Equal((8, 7, 1), (three.Policy!.Total, three.Policy.Compliant, three.Policy.NonCompliant));
        Assert.Equal((0, 2, 2), (three.Counts.ConfirmedRisk, three.Counts.NeedsConfirmation, three.Counts.Listed));
        Assert.Equal([EvidenceKind.SettingUnconfirmed, EvidenceKind.DefenderVerdict], three.Findings[0].Evidence.Select(e => e.Kind));
        Assert.Equal((4, 7, 2), (three.CheckedNoneFound.Count, three.Sources.Count, three.NotChecked.Count));
        Assert.DoesNotContain(three.NotChecked, n => n.Rule is not null);
        Assert.Equal((7, 3, 3, 1, 0, 2, 2, 3, 2, 1), (three.RoleAssignments!.Total, three.RoleAssignments.ManagementGroup, three.RoleAssignments.Subscription,
            three.RoleAssignments.ResourceGroup, three.RoleAssignments.Resource, three.RoleAssignments.Users, three.RoleAssignments.Groups, three.RoleAssignments.ServicePrincipals,
            three.RoleAssignments.Owner, three.RoleAssignments.Contributor));

        // The answers in the file use the numbers of the blocks.
        Assert.Contains("確認的風險（2 項，全部列出）", doc);
        Assert.Contains("需要確認（9 項，列出 3 項）", doc);
        Assert.Contains("沒列出的 6 項：Defender 判定不健康 4 筆（Low），原則狀態不合規 2 筆。", doc);
        Assert.Contains("在此範圍以上的角色指派：12 筆（根 0、管理群組 5、訂用帳戶 4、資源群組 2、資源 1）；主體型別為使用者 4、群組 3、服務主體 5。內建高權限角色：Owner 3、Contributor 2、User Access Administrator 1", doc);
        Assert.Contains("在此範圍以上的角色指派：7 筆（根 0、管理群組 3、訂用帳戶 3、資源群組 1、資源 0）；主體型別為使用者 2、群組 2、服務主體 3。內建高權限角色：Owner 2、Contributor 1；角色未識別 0。", doc);
        Assert.Contains("User Access Administrator 1、Role Based Access Control Administrator 0；角色未識別 0。", doc);
        Assert.Equal((0, 0), (one.RoleAssignments!.RoleNotIdentified, three.RoleAssignments.RoleNotIdentified));
        // Example 3 shows a display name that was read for a definition whose own name is masked.
        Assert.Equal(PolicyNameSource.DisplayName, Assert.Single(three.Findings, f => f.Kind == FindingKind.Policy).NameSource);
        Assert.Contains("定義「Key vaults should have deletion protection enabled」", doc);
        // No real ID, address or account in the examples.
        Assert.DoesNotMatch(@"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b|@[a-z0-9-]+\.", doc);
    }
}
