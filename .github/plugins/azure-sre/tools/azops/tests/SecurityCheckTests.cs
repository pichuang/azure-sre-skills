using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzOps.Tests;

// The security part of check, from evidence to report. The numbers in the test names are those of the design's test list.
public class SecurityCheckTests
{
    private static SecurityReport Eval(SecurityRead? plans = null, SecurityRead? assessments = null, SecurityRead? alerts = null,
        SecurityRead? policy = null, SecurityRead? roles = null, SettingResult[]? settings = null) =>
        SecurityCheck.Evaluate(Sec.Ev(plans, assessments, alerts, policy, roles, settings));

    private static bool NoneFound(SecurityReport r, CheckedNoneKind kind) => r.CheckedNoneFound.Any(n => n.Kind == kind);

    // ---- source completeness and the overall status ----

    [Fact]
    public void T01_AssessmentsWithNoRowsAreNotCheckedEvenWhenPlanSettingsWereRead()
    {
        var r = Eval(plans: Sec.Rows(Sec.Plan("VirtualMachines", "Standard")));
        Assert.NotNull(Sec.NotChecked(r, NotCheckedWhat.DefenderAssessments, NotCheckedWhy.ZeroRows));
        Assert.False(NoneFound(r, CheckedNoneKind.DefenderNoUnhealthy));
        Assert.Contains("Defender assessments: ZeroRows. No data was returned; the cause can be a missing permission", Sec.Text(r));
        Assert.Contains("The plan for this resource type (VirtualMachines) is Standard.", Sec.Text(r));
        Assert.Contains("A plan setting is not evidence that assessments or alerts exist or can be read", Sec.Text(r));
    }

    [Fact]
    public void T02_OnlyNotApplicableAssessmentsAreNotAResultOfNoneFound()
    {
        var r = Eval(assessments: Sec.Rows(Sec.Assessment("k1", "Example A", "NotApplicable"), Sec.Assessment("k2", "Example B", "NotApplicable")));
        Assert.False(NoneFound(r, CheckedNoneKind.DefenderNoUnhealthy));
        Assert.Equal(2, Sec.NotChecked(r, NotCheckedWhat.DefenderAssessments, NotCheckedWhy.NotApplicable)!.Count);
        Assert.DoesNotContain("none is unhealthy", Sec.Text(r));
        Assert.Empty(r.Findings);
    }

    [Fact]
    public void T03_NoneFoundNeedsACompleteReadWithAHealthyRowAndNoUnhealthyRow()
    {
        var healthy = Eval(assessments: Sec.Rows(Sec.Assessment("k1", "Example A", "Healthy"), Sec.Assessment("k2", "Example B", "Healthy"),
            Sec.Assessment("k3", "Example C", "NotApplicable")));
        Assert.Contains("- Defender returned 3 assessments for this resource and none is unhealthy (2 healthy, 1 not applicable).", Sec.Text(healthy));

        var mixed = Eval(assessments: Sec.Rows(Sec.Assessment("k1", "Example A", "Healthy"), Sec.Assessment("k2", "Example B", "Unhealthy")));
        Assert.False(NoneFound(mixed, CheckedNoneKind.DefenderNoUnhealthy));
        Assert.DoesNotContain("none is unhealthy", Sec.Text(mixed));
        Assert.Contains("- Assessment rows by status: Unhealthy 1, Healthy 1, NotApplicable 0, Unrecognized 0.", Sec.Text(mixed));
        Assert.Single(mixed.Findings);
    }

    [Fact]
    public void T04_AnAssessmentListThatWasNotReadToTheEndStillListsWhatWasRead()
    {
        var r = Eval(assessments: Sec.Rows(ReadProblem.PagingIncomplete, Sec.Assessment("k1", "Example A"), Sec.Assessment("k2", "Example B", "Healthy")));
        Assert.Single(r.Findings);
        Assert.True(r.Findings[0].Listed);
        Assert.NotNull(Sec.NotChecked(r, NotCheckedWhat.DefenderAssessments, NotCheckedWhy.PagingIncomplete));
        Assert.False(NoneFound(r, CheckedNoneKind.DefenderNoUnhealthy));
        Assert.Contains("Defender assessments: PagingIncomplete, 2 rows in 1 page. The source was not read to the end, so there can be more than what is listed.", Sec.Text(r));
        Assert.Equal(SecurityStatus.Partial, r.Status);
    }

    [Fact]
    public void T05_AlertsAreNeverAResultOfNoneFound()
    {
        var none = Eval();
        Assert.Contains("- No alert record was returned that matches this resource by Azure resource ID (period 7d). That does not mean there is no alert related to this resource.", Sec.Text(none));
        Assert.DoesNotContain(none.CheckedNoneFound, _ => true);
        Assert.DoesNotContain("Checked, none found", Sec.Text(none));

        var some = Eval(alerts: Sec.Rows(Sec.Alert("/alerts/1", "Example alert", "Medium")));
        Assert.Contains("  - \"Example alert\" [Medium] status Active, started 2026-01-14 08:00:00", Sec.Text(some));
        Assert.DoesNotContain(some.CheckedNoneFound, _ => true);
        // Only an identifier of the kind AzureResource with this resource's ID is a match.
        var query = Kql.Load("check-sec-alerts", ("id", "\"x\""), ("start", "datetime(2026-01-01)"), ("end", "datetime(2026-01-02)")).Text;
        Assert.Contains("tostring(identifier.Type) =~ 'AzureResource' and tolower(tostring(identifier.AzureResourceId)) == \"x\"", query);
        Assert.Contains("startedAt >= datetime(2026-01-01) and startedAt <= datetime(2026-01-02)", query);

        var failed = Eval(alerts: Sec.Rows(ReadProblem.Failed));
        Assert.Contains("The read ended as Failed.", Sec.Text(failed));
        Assert.Equal(SourceState.Failed, failed.Sources.Single(s => s.Source == SourceKind.DefenderAlerts).State);
    }

    [Fact]
    public void T06_PolicyStatesAreKeptPerAssignmentAndNeverHiddenByADefenderRow()
    {
        // One definition, two assignments, one compliant and one not.
        var two = Eval(policy: Sec.Rows(Sec.Policy("Compliant", "/assignments/a1"), Sec.Policy("NonCompliant", "/assignments/a2", assignmentName: "second-assignment")));
        var finding = Assert.Single(two.Findings);
        Assert.Equal(FindingKind.Policy, finding.Kind);
        Assert.Equal(FindingClass.NeedsConfirmation, finding.Class);
        Assert.Equal(Severity.NotRated, finding.Severity);
        Assert.Contains("Policy state NonCompliant, definition \"example-definition\" [no severity]", Sec.Text(two));
        Assert.Contains("assignment \"second-assignment\"", Sec.Text(two));
        Assert.False(NoneFound(two, CheckedNoneKind.PolicyAllCompliant));

        // Defender says Healthy for the same definition: the policy item stays. Unhealthy: both stay and name each other.
        foreach (var code in new[] { "Healthy", "NotApplicable", "Unhealthy" })
        {
            var r = Eval(assessments: Sec.Rows(Sec.Assessment("k1", "Example A", code, definition: "/definitions/d1"), Sec.Assessment("k2", "Example B", "Healthy")),
                policy: Sec.Rows(Sec.Policy("NonCompliant", definition: "/definitions/d1")));
            Assert.Single(r.Findings, f => f.Kind == FindingKind.Policy);
            Assert.Equal(code == "Unhealthy" ? 2 : 1, r.Findings.Count);
            Assert.All(r.Findings, f => Assert.Equal(code == "Unhealthy", f.SameDefinitionElsewhere));
        }

        // States that are not Compliant are counted on their own and are never "all compliant".
        var other = Eval(policy: Sec.Rows(Sec.Policy("Compliant", "/assignments/a1"), Sec.Policy("Unknown", "/assignments/a2"), Sec.Policy("Conflict", "/assignments/a3"),
            Sec.Policy("Exempt", "/assignments/a4"), Sec.Policy("SomethingNew", "/assignments/a5")));
        Assert.False(NoneFound(other, CheckedNoneKind.PolicyAllCompliant));
        Assert.DoesNotContain("are Compliant.", Sec.Text(other));
        Assert.Equal(new PolicyCounts(5, 1, 0, 1, 1, 1, 0, 0, 1), other.Policy);
        Assert.Equal(1, Sec.NotChecked(other, NotCheckedWhat.PolicyStates, NotCheckedWhy.Unrecognized)!.Count);
        Assert.DoesNotContain("SomethingNew", Sec.Everything(other));

        var all = Eval(policy: Sec.Rows(Sec.Policy("Compliant", "/assignments/a1"), Sec.Policy("Compliant", "/assignments/a2")));
        Assert.Contains("- All 2 policy states returned for this resource are Compliant.", Sec.Text(all));
    }

    [Fact]
    public void T07_DeniedRoleAssignmentsGiveNoNumber()
    {
        var r = Eval(roles: Sec.Rows(ReadProblem.Denied) with { HttpStatus = 403, Code = ErrorCode.AuthorizationFailed });
        Assert.Null(r.RoleAssignments);
        Assert.Equal(SourceState.Denied, r.Sources.Single(s => s.Source == SourceKind.RoleAssignments).State);
        var text = Sec.Text(r);
        Assert.Contains("- Role assignments at or above this scope: Denied (HTTP 403, AuthorizationFailed). The service refused the read.", text);
        Assert.Contains("- Not read; see Not checked. No number is given, because none is known.", text);
        Assert.DoesNotMatch(@"\b0 role assignment", text);
    }

    [Theory]
    [InlineData("Timeout")]
    [InlineData("Failed")]
    [InlineData("ScopePartial")]
    [InlineData("Denied")]
    [InlineData("PagingIncomplete")]
    public void T08_EachSourceReportsItsOwnProblemAndLeavesTheOthersAlone(string name)
    {
        var (problem, state, why) = (Enum.Parse<ReadProblem>(name), Enum.Parse<SourceState>(name), Enum.Parse<NotCheckedWhy>(name));
        var bad = Sec.Rows(problem);
        var good = new Dictionary<SourceKind, SecurityRead>
        {
            [SourceKind.DefenderPlans] = Sec.Rows(Sec.Plan("VirtualMachines", "Free")),
            [SourceKind.DefenderAssessments] = Sec.Rows(Sec.Assessment("k1", "Example A", "Healthy")),
            [SourceKind.DefenderAlerts] = Sec.Rows(Sec.Alert("/alerts/1", "Example alert")),
            [SourceKind.PolicyStates] = Sec.Rows(Sec.Policy("Compliant")),
            [SourceKind.RoleAssignments] = Sec.Rows(Sec.Role(1, $"/subscriptions/{Azops.Sub}"))
        };
        // The five general sources. The sources of the setting checks are tested with the checks.
        foreach (var kind in good.Keys)
        {
            SecurityRead Pick(SourceKind k) => k == kind ? bad : good[k];
            var r = Eval(Pick(SourceKind.DefenderPlans), Pick(SourceKind.DefenderAssessments), Pick(SourceKind.DefenderAlerts),
                Pick(SourceKind.PolicyStates), Pick(SourceKind.RoleAssignments));
            Assert.Equal(SecurityStatus.Partial, r.Status);
            Assert.All(r.Sources, s => Assert.Equal(s.Source == kind ? state : SourceState.Complete, s.State));
            if (kind != SourceKind.DefenderAlerts)
                Assert.Contains(r.NotChecked, n => n.Why == why && n.What.ToString() == kind.ToString());
            // What the other sources found is still there.
            Assert.Equal(kind != SourceKind.DefenderAssessments, NoneFound(r, CheckedNoneKind.DefenderNoUnhealthy));
            Assert.Equal(kind != SourceKind.PolicyStates, NoneFound(r, CheckedNoneKind.PolicyAllCompliant));
            Assert.Equal(kind != SourceKind.RoleAssignments, r.RoleAssignments is not null);
        }
    }

    [Fact]
    public void T09_TheOverallStatusComesFromThePlannedSourcesOnly()
    {
        var full = Eval(Sec.Rows(Sec.Plan("VirtualMachines", "Standard")), Sec.Rows(Sec.Assessment("k1", "Example A", "Healthy")),
            Sec.Rows(Sec.Alert("/alerts/1", "Example alert")), Sec.Rows(Sec.Policy("Compliant")), Sec.Rows(Sec.Role(1, $"/subscriptions/{Azops.Sub}")));
        Assert.Equal(SecurityStatus.Complete, full.Status);
        Assert.Equal("Security: Complete (reads finished)", SecurityOutput.Headline(full));

        var empty = Eval(assessments: Sec.Rows(Sec.Assessment("k1", "Example A", "Healthy")));
        Assert.Equal(SecurityStatus.Complete, empty.Status);
        Assert.Equal("Security: Complete (reads finished; 4 sources returned no data)", SecurityOutput.Headline(empty));
        // The entries azops never reads (NotRead, NotSupported) are listed and do not make the status Partial.
        Assert.Contains(empty.NotChecked, n => n.Why == NotCheckedWhy.NotRead);
        Assert.Contains(empty.NotChecked, n => n.Why == NotCheckedWhy.NotSupported);

        var one = Eval(assessments: Sec.Rows(Sec.Assessment("k1", "Example A", "Healthy")), alerts: Sec.Rows(Sec.Alert("/alerts/1", "Example alert")),
            plans: Sec.Rows(Sec.Plan("VirtualMachines", "Free")), policy: Sec.Rows(Sec.Policy("Compliant")));
        Assert.Equal("Security: Complete (reads finished; 1 source returned no data)", SecurityOutput.Headline(one));

        var denied = Eval(roles: Sec.Rows(ReadProblem.Denied));
        Assert.Equal("Security: Partial (1 source denied; 4 sources returned no data)", SecurityOutput.Headline(denied));
        var several = Eval(Sec.Rows(ReadProblem.Timeout), Sec.Rows(ReadProblem.Failed), Sec.Rows(ReadProblem.PagingIncomplete, Sec.Alert("/alerts/1", "Example alert")),
            Sec.Rows(ReadProblem.ScopePartial, Sec.Policy("Compliant")), Sec.Rows(ReadProblem.Timeout));
        Assert.Equal("Security: Partial (2 sources timed out; 1 source failed; 1 source not read to the end; 1 source limited in scope)", SecurityOutput.Headline(several));

        Assert.Equal("Security: NotChecked (the resource was not confirmed to exist)", SecurityOutput.Headline(SecurityReport.Skipped(NotCheckedReason.ResourceNotConfirmed)));
        Assert.Equal("Security: NotChecked (Timeout: less than 5 s of the time limit was left after the health check)", SecurityOutput.Headline(SecurityReport.Skipped(NotCheckedReason.Timeout)));
        Assert.Equal("Security: NotChecked (internal error)", SecurityOutput.Headline(SecurityReport.Skipped(NotCheckedReason.InternalError)));
        Assert.Equal(["Security: NotChecked (internal error)"], SecurityOutput.Lines(SecurityReport.Skipped(NotCheckedReason.InternalError)));
    }

    private static readonly SettingRule Medium = Sec.Rule("T1", "Example setting rule", Severity.Medium, "key-t1", canContradict: true);
    private static readonly SettingRule High = Sec.Rule("T2", "Example high rule", Severity.High, "key-t2");
    private static readonly SettingRule Rated = Sec.Rule("T3", "Example policy rule", Severity.NotRated);

    private static SecurityReport[] Scenarios() =>
    [
        Eval(),
        Eval(Sec.Rows(Sec.Plan("VirtualMachines", "Standard"), Sec.Plan("KeyVaults", "Free")),
            Sec.Rows(Sec.Assessment("k1", "Example A"), Sec.Assessment("k2", "Example B", "Healthy"), Sec.Assessment("k3", "Example C", "Unhealthy", "Low")),
            Sec.Rows(Sec.Alert("/alerts/1", "Example alert")), Sec.Rows(Sec.Policy("Compliant"), Sec.Policy("NonCompliant", "/assignments/a2")),
            Sec.Rows(Sec.Role(1, $"/subscriptions/{Azops.Sub}", role: Sec.Owner)), [new(Medium, SettingOutcome.Hit), new(High, SettingOutcome.NoHit), new(Rated, SettingOutcome.FieldUnknown)]),
        Eval(Sec.Rows(Sec.Plan("VirtualMachines", "Standard")), Sec.Rows(Sec.Assessment("k1", "Example A", "Healthy")), Sec.Rows(Sec.Alert("/alerts/1", "Example alert")),
            Sec.Rows(Sec.Policy("Compliant")), Sec.Rows(Sec.Role(1, $"/subscriptions/{Azops.Sub}"))),
        Eval(Sec.Rows(ReadProblem.Denied), Sec.Rows(ReadProblem.Timeout), Sec.Rows(ReadProblem.Failed), Sec.Rows(ReadProblem.PagingIncomplete, Sec.Policy("Compliant")), Sec.Rows(ReadProblem.ScopePartial)),
        SecurityReport.Skipped(NotCheckedReason.ResourceNotConfirmed), SecurityReport.Skipped(NotCheckedReason.Timeout), SecurityReport.Skipped(NotCheckedReason.InternalError)
    ];

    [Fact]
    public void T10_TheWordingOfAzopsNeverGivesAVerdictWithoutAScope()
    {
        foreach (var report in Scenarios())
        {
            var text = string.Join('\n', [.. SecurityOutput.Lines(report), .. SecurityOutput.Conclusion(report), .. SecurityOutput.NextSteps(report)]);
            Assert.DoesNotMatch(@"(?i)\b(secure|safe|passed|pass|score|no security (issue|problem|risk)s?|nothing wrong|no problem|all good)\b", text);
            // "Compliant" appears as a state name and in the sentence that is limited to the rows that were returned.
            foreach (Match m in Regex.Matches(text, "(?i)[^\n]*compliant[^\n]*"))
                Assert.Matches(@"Policy state rows by value: NonCompliant|policy states? returned for this resource are Compliant\.|Policy state(:)? (NonCompliant|Compliant|Conflict|Exempt|Unknown|Error|Protected)|policy state NonCompliant [0-9]+", m.Value);
            Assert.DoesNotMatch(@"[0-9]+ ?%|[0-9]+ ?/ ?[0-9]+ (points|score)", text);
        }
    }

    // ---- class, count and order ----

    [Fact]
    public void T11_OnlyTheSeverityDecidesTheClass()
    {
        var r = Eval(assessments: Sec.Rows(Sec.Assessment("k1", "Example critical", severity: "Critical"), Sec.Assessment("k2", "Example high", severity: "High", risk: "Low"),
            Sec.Assessment("k3", "Example medium", severity: "Medium", risk: "Critical"), Sec.Assessment("k4", "Example low", severity: "Low", risk: "High"),
            Sec.Assessment("k5", "Example medium two", severity: "Medium", risk: "Low")));
        string Class(string name) => r.Findings.Single(f => f.Name!.Value == name).Class.ToString();
        Assert.Equal("ConfirmedRisk", Class("Example critical"));
        Assert.Equal("ConfirmedRisk", Class("Example high"));
        Assert.Equal("NeedsConfirmation", Class("Example medium"));
        Assert.Equal("NeedsConfirmation", Class("Example low"));
        // The risk level changes the order inside one severity, never the class.
        Assert.Equal("NeedsConfirmation", Class("Example medium two"));
        Assert.Equal(["Example critical", "Example high", "Example medium", "Example medium two", "Example low"], r.Findings.Select(f => f.Name!.Value));
        Assert.Equal((2, 3), (r.Counts.ConfirmedRisk, r.Counts.NeedsConfirmation));
    }

    [Fact]
    public void T12_ASettingThatMeetsARuleTakesItsClassFromTheRuleSeverity()
    {
        var r = Eval(settings: [new(High, SettingOutcome.Hit), new(Medium, SettingOutcome.Hit), new(Rated, SettingOutcome.Hit),
            new(Sec.Rule("T4", "Example low rule", Severity.Low), SettingOutcome.Hit)]);
        Assert.Equal([FindingClass.ConfirmedRisk, FindingClass.NeedsConfirmation, FindingClass.NeedsConfirmation, FindingClass.NeedsConfirmation], r.Findings.Select(f => f.Class));
        var text = Sec.Text(r);
        Assert.Contains("1. Setting check T2 \"Example high rule\" [High]", text);
        Assert.Contains("Setting check T3 \"Example policy rule\" [no severity]", text);
        Assert.Contains("Setting read this time (2026-01-15 10:00:00): it meets the condition of the rule.", text);
    }

    [Fact]
    public void T13_AnItemWithASettingReadThisTimeIsAlwaysListedAndIsNotCounted()
    {
        var six = Enumerable.Range(1, 6).Select(i => Sec.Assessment($"k{i}", $"Example high {i}", changed: $"2026-01-0{i}T00:00:00Z")).ToArray();
        var r = Eval(assessments: Sec.Rows(six), settings: [new(Medium, SettingOutcome.Hit)]);
        Assert.Equal(7, r.Findings.Count);
        Assert.True(r.Findings.Single(f => f.SettingHit).Listed);
        Assert.Equal(5, r.Findings.Count(f => f is { Listed: true, Kind: FindingKind.Defender }));
        Assert.Equal([new NotListed(FindingKind.Defender, Severity.High, 1)], r.Counts.NotListed);
        var text = Sec.Text(r);
        Assert.Contains("Confirmed risk (6 items, 5 listed)", text);
        Assert.Contains("Needs confirmation (1 item, all listed)", text);
        Assert.Contains("Not listed: 1 item (Defender High 1).", text);
        // The item keeps its number, 7: the sixth is the one that is not listed. The JSON gives the same number.
        Assert.Contains("7. Setting check T1 \"Example setting rule\" [Medium]", text);
        Assert.Equal(7, r.Findings.Single(f => f.SettingHit).Number);
    }

    [Fact]
    public void T14_InOneSeverityASettingReadThisTimeComesBeforeADefenderRowOfHigherRisk()
    {
        var r = Eval(assessments: Sec.Rows(Sec.Assessment("k1", "Example medium", severity: "Medium", risk: "High")), settings: [new(Medium, SettingOutcome.Hit)]);
        Assert.Equal([FindingKind.Setting, FindingKind.Defender], r.Findings.Select(f => f.Kind));
        Assert.All(r.Findings, f => Assert.Equal(FindingClass.NeedsConfirmation, f.Class));
    }

    [Fact]
    public void T15_ASettingAndAnUnhealthyAssessmentOfTheSameCheckAreOneItem()
    {
        var r = Eval(assessments: Sec.Rows(Sec.Assessment("key-t1", "Example setting rule", severity: "High")), settings: [new(Medium, SettingOutcome.Hit)]);
        var one = Assert.Single(r.Findings);
        Assert.Equal((Severity.High, FindingClass.ConfirmedRisk, true), (one.Severity, one.Class, one.SettingHit));
        Assert.Equal([EvidenceKind.SettingHit, EvidenceKind.DefenderVerdict], one.Evidence.Select(e => e.Kind));

        // Another key: two items, each with its own severity.
        var two = Eval(assessments: Sec.Rows(Sec.Assessment("key-other", "Example other", severity: "High")), settings: [new(Medium, SettingOutcome.Hit)]);
        Assert.Equal([(FindingKind.Defender, Severity.High), (FindingKind.Setting, Severity.Medium)], two.Findings.Select(f => (f.Kind, f.Severity)));
    }

    [Fact]
    public void T16_AnOppositeValueOfTheSameCheckLowersTheItemAndSaysSo()
    {
        var r = Eval(assessments: Sec.Rows(Sec.Assessment("key-t1", "Example setting rule", severity: "High")), settings: [new(Medium, SettingOutcome.OppositeRead)]);
        var one = Assert.Single(r.Findings);
        Assert.Equal((FindingClass.NeedsConfirmation, Severity.High, true), (one.Class, one.Severity, one.Contradiction));
        Assert.Equal([EvidenceKind.DefenderVerdict, EvidenceKind.SettingOpposite], one.Evidence.Select(e => e.Kind));
        Assert.Contains("The two lines disagree, so this item needs confirmation whatever its severity.", Sec.Text(r));
    }

    [Fact]
    public void T17_NothingButAConfirmedOppositeValueLowersADefenderItem()
    {
        var unhealthy = Sec.Rows(Sec.Assessment("key-t2", "Example high rule", severity: "High"));
        // The rule can't contradict; the field is unknown; the setting did not meet the condition; another rule met its condition.
        foreach (var outcome in new[] { SettingOutcome.OppositeRead, SettingOutcome.FieldUnknown, SettingOutcome.NoHit })
        {
            var r = Eval(assessments: unhealthy, settings: [new(High, outcome), new(Medium, SettingOutcome.Hit)]);
            var defender = r.Findings.Single(f => f.Kind == FindingKind.Defender);
            Assert.Equal((FindingClass.ConfirmedRisk, false), (defender.Class, defender.Contradiction));
        }
        // An opposite value of a rule whose key is not the assessment's is no contradiction either.
        var other = Eval(assessments: unhealthy, settings: [new(Medium, SettingOutcome.OppositeRead)]);
        Assert.Equal(FindingClass.ConfirmedRisk, Assert.Single(other.Findings).Class);
    }

    [Fact]
    public void T18_AnUnknownFieldUnderADefenderItemIsNotASecondItemAndIsCountedAsNotChecked()
    {
        var r = Eval(assessments: Sec.Rows(Sec.Assessment("key-t1", "Example setting rule", severity: "Medium")), settings: [new(Medium, SettingOutcome.FieldUnknown)]);
        var one = Assert.Single(r.Findings);
        Assert.Equal([EvidenceKind.DefenderVerdict, EvidenceKind.SettingFieldUnknown], one.Evidence.Select(e => e.Kind));
        Assert.False(one.SettingHit);
        // The check was not made, so it is counted, whatever Defender says about the same check. The two name each other.
        Assert.Equal(1, Sec.NotChecked(r, NotCheckedWhat.Setting, NotCheckedWhy.FieldUnknown)!.DefenderItem);
        Assert.Equal(1, r.SettingsNotChecked);
        Assert.Contains("Setting read this time: the field was not returned or has a value azops does not know (T1 \"Example setting rule\")", Sec.Text(r));
    }

    [Fact]
    public void T19_ListedAndNotListedAddUpAndTheJsonHasEveryItem()
    {
        var rows = Enumerable.Range(1, 9).Select(i => Sec.Assessment($"k{i}", $"Example {i}", severity: i <= 2 ? "High" : i <= 5 ? "Medium" : "Low")).ToArray();
        var r = Eval(assessments: Sec.Rows(rows), policy: Sec.Rows(Sec.Policy("NonCompliant", "/assignments/a1"), Sec.Policy("NonCompliant", "/assignments/a2")),
            settings: [new(Medium, SettingOutcome.Hit)]);
        Assert.Equal(12, r.Findings.Count);
        Assert.Equal(r.Findings.Count, r.Counts.ConfirmedRisk + r.Counts.NeedsConfirmation);
        Assert.Equal(r.Findings.Count - r.Counts.Listed, r.Counts.NotListedTotal);
        Assert.Equal(r.Findings.Count(f => !f.Listed), r.Counts.NotListedTotal);
        using var json = JsonDocument.Parse(SecurityOutput.Json(r));
        Assert.Equal(12, json.RootElement.GetProperty("findings").GetArrayLength());
        Assert.Equal(6, json.RootElement.GetProperty("findings").EnumerateArray().Count(f => f.GetProperty("listed").GetBoolean()));
    }

    // ---- the design's three examples, counted again ----

    [Fact]
    public void T61_TheNumbersOfTheThreeExamplesAddUp()
    {
        // Example 1: a VM. 20 assessments, one setting that meets a Medium rule, 15 policy states, 12 role assignments.
        var assessments = Enumerable.Range(1, 2).Select(i => Sec.Assessment($"h{i}", $"Example high {i}", severity: "High"))
            .Concat(Enumerable.Range(1, 3).Select(i => Sec.Assessment($"m{i}", $"Example medium {i}", severity: "Medium")))
            .Concat(Enumerable.Range(1, 4).Select(i => Sec.Assessment($"l{i}", $"Example low {i}", severity: "Low")))
            .Concat(Enumerable.Range(1, 8).Select(i => Sec.Assessment($"g{i}", $"Example healthy {i}", "Healthy")))
            .Concat(Enumerable.Range(1, 3).Select(i => Sec.Assessment($"n{i}", $"Example not applicable {i}", "NotApplicable"))).ToArray();
        var policy = Enumerable.Range(1, 13).Select(i => Sec.Policy("Compliant", $"/assignments/c{i}"))
            .Concat(Enumerable.Range(1, 2).Select(i => Sec.Policy("NonCompliant", $"/assignments/n{i}"))).ToArray();
        var sub = $"/subscriptions/{Azops.Sub}";
        var roles = Enumerable.Range(1, 5).Select(i => Sec.Role(i, "/providers/Microsoft.Management/managementGroups/mg-example", i <= 2 ? "User" : i <= 4 ? "Group" : "ServicePrincipal", i <= 3 ? Sec.Owner : Sec.Contributor))
            .Concat(Enumerable.Range(6, 4).Select(i => Sec.Role(i, sub, i <= 7 ? "User" : "ServicePrincipal", i == 7 ? Sec.UserAccessAdministrator : "00000000-0000-0000-0000-0000000000aa")))
            .Concat(Enumerable.Range(10, 2).Select(i => Sec.Role(i, $"{sub}/resourceGroups/rg-example", i == 10 ? "Group" : "ServicePrincipal")))
            .Append(Sec.Role(12, Sec.Vm, "ServicePrincipal")).ToArray();
        var one = Eval(Sec.Rows(Sec.Plan("VirtualMachines", "Standard")), Sec.Rows(assessments), null, Sec.Rows(policy), Sec.Rows(roles),
            [new(Sec.Rule("V1", "Management ports should be closed on your virtual machines", Severity.Medium), SettingOutcome.Hit)]);
        Assert.Equal(new AssessmentCounts(20, 8, 9, 3, 0), one.Assessments);
        Assert.Equal((2, 10), (one.Counts.ConfirmedRisk, one.Counts.NeedsConfirmation));
        Assert.Equal(6, one.Counts.Listed);
        Assert.Equal(6, one.Counts.NotListedTotal);
        Assert.Equal([new NotListed(FindingKind.Defender, Severity.Low, 4), new NotListed(FindingKind.Policy, Severity.NotRated, 2)], one.Counts.NotListed);
        // The third item is the setting; the Medium Defender rows follow it.
        Assert.Equal([FindingKind.Defender, FindingKind.Defender, FindingKind.Setting, FindingKind.Defender, FindingKind.Defender, FindingKind.Defender],
            one.Findings.Where(f => f.Listed).Select(f => f.Kind));
        var r = one.RoleAssignments!;
        Assert.Equal((12, 5, 4, 2, 1), (r.Total, r.ManagementGroup, r.Subscription, r.ResourceGroup, r.Resource));
        Assert.Equal((4, 3, 5), (r.Users, r.Groups, r.ServicePrincipals));
        Assert.Equal((3, 2, 1), (r.Owner, r.Contributor, r.UserAccessAdministrator));
        Assert.Equal("Security: Complete (reads finished; 1 source returned no data)", SecurityOutput.Headline(one));
        Assert.StartsWith("Security, a separate part: confirmed risk items 2; items that need confirmation 10; setting checks not checked 0; entries under Not checked ", Assert.Single(SecurityOutput.Conclusion(one)));

        // Example 2: a storage account whose sign-in reads almost nothing. One setting meets a Medium rule.
        var two = SecurityCheck.Evaluate(Sec.Ev(roles: Sec.Rows(ReadProblem.Denied) with { HttpStatus = 403, Code = ErrorCode.AuthorizationFailed },
            settings: [new(Sec.Rule("S5", "Storage accounts should prevent shared key access", Severity.Medium), SettingOutcome.Hit)], type: "microsoft.storage/storageaccounts"));
        Assert.Equal("Security: Partial (1 source denied; 4 sources returned no data)", SecurityOutput.Headline(two));
        Assert.Equal((0, 1), (two.Counts.ConfirmedRisk, two.Counts.NeedsConfirmation));
        Assert.Contains("Confirmed risk: no item to list. That is not a finding of no risk; see Coverage and Not checked.", Sec.Text(two));

        // Example 3: a key vault. The unhealthy assessment and the setting rule are the same check; the field is unknown.
        var k1 = Sec.Rule("K1", "Key vaults should have purge protection enabled", Severity.Medium, "key-purge", canContradict: true);
        var three = SecurityCheck.Evaluate(Sec.Ev(Sec.Rows(Sec.Plan("KeyVaults", "Free")),
            Sec.Rows([Sec.Assessment("key-purge", "Key vaults should have purge protection enabled", severity: "Medium", definition: "/definitions/purge"),
                .. Enumerable.Range(1, 4).Select(i => Sec.Assessment($"g{i}", $"Example healthy {i}", "Healthy")), Sec.Assessment("n1", "Example not applicable", "NotApplicable")]),
            null, Sec.Rows([.. Enumerable.Range(1, 7).Select(i => Sec.Policy("Compliant", $"/assignments/c{i}")), Sec.Policy("NonCompliant", "/assignments/n1", "/definitions/purge")]),
            Sec.Rows(Enumerable.Range(1, 7).Select(i => Sec.Role(i, i <= 3 ? "/providers/Microsoft.Management/managementGroups/mg-example" : i <= 6 ? sub : $"{sub}/resourceGroups/rg-example")).ToArray()),
            [new(k1, SettingOutcome.FieldUnknown)], "microsoft.keyvault/vaults"));
        Assert.Equal(new AssessmentCounts(6, 4, 1, 1, 0), three.Assessments);
        Assert.Equal((8, 7, 1), (three.Policy!.Total, three.Policy.Compliant, three.Policy.NonCompliant));
        Assert.Equal((0, 2), (three.Counts.ConfirmedRisk, three.Counts.NeedsConfirmation));
        Assert.All(three.Findings, f => Assert.True(f is { Listed: true, SameDefinitionElsewhere: true }));
        Assert.False(NoneFound(three, CheckedNoneKind.DefenderNoUnhealthy));
        Assert.Equal("Security: Complete (reads finished; 1 source returned no data; 1 setting check not checked)", SecurityOutput.Headline(three));
        Assert.Contains("The plan for this resource type (KeyVaults) is Free.", Sec.Text(three));
        Assert.Equal((7, 3, 3, 1, 0), (three.RoleAssignments!.Total, three.RoleAssignments.ManagementGroup, three.RoleAssignments.Subscription, three.RoleAssignments.ResourceGroup, three.RoleAssignments.Resource));
    }

    // ---- the four points of the last design review ----

    [Theory]
    [InlineData("Healthy")]
    [InlineData("NotApplicable")]
    [InlineData("SomethingNew")]
    public void T62_AHighAssessmentThatIsNotUnhealthyDoesNotRaiseAMediumSetting(string code)
    {
        var r = Eval(assessments: Sec.Rows(Sec.Assessment("key-t1", "Example setting rule", code, "High")), settings: [new(Medium, SettingOutcome.Hit)]);
        var one = Assert.Single(r.Findings);
        Assert.Equal((Severity.Medium, FindingClass.NeedsConfirmation, FindingKind.Setting), (one.Severity, one.Class, one.Kind));
        Assert.Equal([EvidenceKind.SettingHit, EvidenceKind.DefenderNote], one.Evidence.Select(e => e.Kind));
        Assert.Contains("It is not a verdict of Unhealthy and does not change the severity.", Sec.Text(r));
        Assert.Equal(0, r.Counts.ConfirmedRisk);
    }

    [Fact]
    public void T63_WithoutAConfirmedKeyOrWithTwoRowsOfOneKeyNothingIsMerged()
    {
        // The same display name and no key in the table.
        var noKey = Sec.Rule("T5", "Example setting rule", Severity.Medium);
        var byName = Eval(assessments: Sec.Rows(Sec.Assessment("key-t1", "Example setting rule", severity: "High")), settings: [new(noKey, SettingOutcome.Hit)]);
        Assert.Equal([(FindingKind.Defender, Severity.High), (FindingKind.Setting, Severity.Medium)], byName.Findings.Select(f => (f.Kind, f.Severity)));
        Assert.All(byName.Findings, f => Assert.True(f.SameNameUnconfirmed));
        Assert.Contains("It is not confirmed that they are the same check, so they are two items.", Sec.Text(byName));

        // Two rows with the key: it is not known which one is the check.
        var twice = Eval(assessments: Sec.Rows(Sec.Assessment("key-t1", "Example setting rule", severity: "High") , Sec.Assessment("key-t1", "Example setting rule", severity: "High").Replace("assessments/key-t1", "assessments/key-t1-b")),
            settings: [new(Medium, SettingOutcome.Hit)]);
        Assert.Equal(3, twice.Findings.Count);
        Assert.Equal(Severity.Medium, twice.Findings.Single(f => f.Kind == FindingKind.Setting).Severity);
        Assert.Single(twice.Findings.Single(f => f.Kind == FindingKind.Setting).Evidence);

        // Two rows with the key and an opposite value: no contradiction, both stay confirmed.
        var opposite = Eval(assessments: Sec.Rows(Sec.Assessment("key-t1", "Example setting rule", severity: "High"), Sec.Assessment("key-t1", "Example setting rule", severity: "High").Replace("assessments/key-t1", "assessments/key-t1-b")),
            settings: [new(Medium, SettingOutcome.OppositeRead)]);
        Assert.All(opposite.Findings, f => Assert.Equal(FindingClass.ConfirmedRisk, f.Class));
    }

    [Fact]
    public void T64_OnlyAMetConditionOrAnUnhealthyVerdictMakesAnItem()
    {
        var r = Eval(assessments: Sec.Rows(Sec.Assessment("k1", "Example A", "Healthy", "Critical"), Sec.Assessment("k2", "Example B", "NotApplicable", "Critical"),
            Sec.Assessment("k3", "Example C", "SomethingNew", "Critical")),
            settings: [new(High, SettingOutcome.FieldUnknown), new(Medium, SettingOutcome.NoHit), new(Rated, SettingOutcome.OppositeRead)]);
        Assert.Empty(r.Findings);
        Assert.Equal((0, 0), (r.Counts.ConfirmedRisk, r.Counts.NeedsConfirmation));
        Assert.NotNull(Sec.NotChecked(r, NotCheckedWhat.Setting, NotCheckedWhy.FieldUnknown));
        Assert.Equal(2, r.CheckedNoneFound.Count(n => n.Kind == CheckedNoneKind.SettingNoHit));
        Assert.Contains("- Setting T2 \"Example high rule\": FieldUnknown. A field was not returned or has a value azops does not know.", Sec.Text(r));
    }

    [Fact]
    public void T65_ARowWithAStatusThatIsNotKnownBlocksNoneFoundAndIsCountedOnItsOwn()
    {
        foreach (var odd in new[] { Sec.Assessment("k9", "Example odd", "SomethingNew"), $$"""{"id":"/x/assessments/k9","resourceId":"{{Sec.Vm.ToLowerInvariant()}}","key":"k9","displayName":"Example odd"}""" })
        {
            var r = Eval(assessments: Sec.Rows(Sec.Assessment("k1", "Example A", "Healthy"), Sec.Assessment("k2", "Example B", "NotApplicable"), odd));
            Assert.False(NoneFound(r, CheckedNoneKind.DefenderNoUnhealthy));
            Assert.DoesNotContain("none is unhealthy", Sec.Text(r));
            Assert.Equal(1, Sec.NotChecked(r, NotCheckedWhat.DefenderAssessments, NotCheckedWhy.Unrecognized)!.Count);
            var c = r.Assessments!;
            Assert.Equal(c.Total, c.Healthy + c.Unhealthy + c.NotApplicable + c.Unrecognized);
            Assert.Equal(new AssessmentCounts(3, 1, 0, 1, 1), c);
            Assert.Contains("- Defender assessments: Unrecognized, 1 row. Rows came back with a status that is missing or that azops does not know; they are counted and not judged.", Sec.Text(r));

            var withUnhealthy = Eval(assessments: Sec.Rows(Sec.Assessment("k1", "Example A", "Healthy"), odd, Sec.Assessment("k3", "Example C")));
            Assert.Equal("Example C", Assert.Single(withUnhealthy.Findings).Name!.Value);
        }
        var policy = Eval(policy: Sec.Rows(Sec.Policy("Compliant", "/assignments/a1"), Sec.Policy("", "/assignments/a2")));
        Assert.False(NoneFound(policy, CheckedNoneKind.PolicyAllCompliant));
        Assert.Equal(1, Sec.NotChecked(policy, NotCheckedWhat.PolicyStates, NotCheckedWhy.Unrecognized)!.Count);
        Assert.Equal(policy.Policy!.Total, policy.Policy.Compliant + policy.Policy.Unrecognized);
    }

    private const string Token = "Bearer abcDEF0123456789abcDEF0123456789";
    private const string Key = "AccountKey=Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMTIzNDU2Nzg5MA==";
    private const string Id = "11111111-2222-3333-4444-555555555555";

    [Fact]
    public void T66_AValueOutsideAClosedSetIsNeverPrinted()
    {
        foreach (var bad in new[] { Token, Key, Id, "Unhealthy; " + Token, "3", "x".PadRight(200, 'x') })
        {
            var r = Eval(
                Sec.Rows(Sec.Plan(bad, bad), Sec.Plan("VirtualMachines", bad)),
                Sec.Rows(Sec.Assessment("k1", "Example A", bad, bad, bad, bad, bad), Sec.Assessment("k2", "Example B", "Unhealthy", bad, bad, bad, bad)),
                Sec.Rows(Sec.Alert("/alerts/1", "Example alert", bad, bad, bad)),
                Sec.Rows(Sec.Policy(bad, at: bad), Sec.Policy("Compliant", "/assignments/a2")),
                Sec.Rows(Sec.Role(1, bad, bad, bad), Sec.Role(2, $"/subscriptions/{Azops.Sub}", bad)) with { HttpStatus = 200 });
            var all = Sec.Everything(r);
            Assert.DoesNotContain("abcDEF0123456789", all);
            Assert.DoesNotContain("Zm9vYmFy", all);
            Assert.DoesNotContain(Id, all);
            Assert.DoesNotContain("xxxxxxxx", all);
            Assert.Contains("Unrecognized", all);
            // Each is counted, and the row with a real Unhealthy status is still an item with a severity that is not known.
            Assert.Equal(1, r.Assessments!.Unrecognized);
            var item = r.Findings.Single(f => f.Kind == FindingKind.Defender);
            Assert.Equal((Severity.Unrecognized, FindingClass.NeedsConfirmation, RiskLevel.Unrecognized), (item.Severity, item.Class, item.Risk));
            Assert.Null(item.Evidence[0].StatusChanged);
            Assert.Contains("status last changed Unrecognized", Sec.Text(r));
            Assert.Equal(1, r.Policy!.Unrecognized);
            Assert.Equal((AlertState.Unrecognized, Severity.Unrecognized), (r.Alerts[0].State, r.Alerts[0].Severity));
            Assert.Equal((2, 0), (r.Plans!.Unrecognized, r.Plans.Standard));
            // The row with a scope that is not recognized is in no other number, so its principal type is not counted.
            Assert.Equal((1, 1, 1), (r.RoleAssignments!.ScopeUnrecognized, r.RoleAssignments.PrincipalUnrecognized, r.RoleAssignments.Total));
        }
        // A number is not a name of a set, and a name of the program is not a value of Azure.
        Assert.Equal(AssessmentState.Unrecognized, TextSafety.Closed<AssessmentState>("1"));
        Assert.Equal(AssessmentState.Unhealthy, TextSafety.Closed<AssessmentState>("unhealthy"));
        Assert.Equal(ErrorCode.Unrecognized, TextSafety.Closed<ErrorCode>("AuthorizationFailed " + Token));
        Assert.Null(TextSafety.Time("not a time " + Token));
        var rated = Eval(assessments: Sec.Rows(Sec.Assessment("k1", "Example A", severity: "NotRated", risk: "NotGiven")));
        Assert.Equal((Severity.Unrecognized, RiskLevel.Unrecognized), (rated.Findings[0].Severity, rated.Findings[0].Risk));
    }

    [Fact]
    public void T67_NoOutputFunctionOfTheSecurityPartTakesAPlainString()
    {
        // A hole of a report line takes these types only. A string, an object or any other type does not compile.
        var holes = typeof(SafeLine).GetMethods().Where(m => m.Name == "AppendFormatted").Select(m => m.GetParameters()[0].ParameterType)
            .Select(t => t.IsGenericParameter ? "enum" : (Nullable.GetUnderlyingType(t) ?? t).Name).Order(StringComparer.Ordinal).ToArray();
        Assert.Equal(["DateTimeOffset", "DateTimeOffset", "Fixed", "Int32", "Int64", "Piece", "SafeText", "TimeSpan", "enum"], holes);
        var generic = typeof(SafeLine).GetMethods().Single(m => m.IsGenericMethodDefinition).GetGenericArguments()[0];
        Assert.Contains(typeof(Enum), generic.GetGenericParameterConstraints());
        Assert.True(generic.GenericParameterAttributes.HasFlag(GenericParameterAttributes.NotNullableValueTypeConstraint));
        // SafeText and Fixed are made in one place each.
        Assert.Empty(typeof(SafeText).GetConstructors());
        Assert.Empty(typeof(Fixed).GetConstructors());
        Assert.Contains(typeof(Fixed).GetMethod("Of")!.GetParameters()[0].CustomAttributes, a => a.AttributeType.Name == "ConstantExpectedAttribute");

        // The report holds no string. Text is a SafeText, a closed set, or the rule table of the program.
        var seen = new HashSet<Type>();
        void Walk(Type type)
        {
            type = Nullable.GetUnderlyingType(type) ?? type;
            if (type.IsGenericType && type.GetGenericArguments() is [var item])
                type = item;
            if (type == typeof(SettingRule) || type == typeof(SettingField) || type == typeof(SafeText) || type.IsEnum || type.IsPrimitive ||
                type == typeof(DateTimeOffset) || type == typeof(TimeSpan) || !seen.Add(type))
                return;
            Assert.True(type.Namespace == "AzOps" && type.IsClass, $"{type} is not a type the security report may hold.");
            foreach (var p in type.GetProperties(BindingFlags.Public | BindingFlags.Instance).Where(p => p.Name != "EqualityContract"))
                Walk(p.PropertyType);
        }
        Walk(typeof(SecurityReport));
        // A field of a setting check is made by its own functions only. Its name is a constant of the program, and its
        // value is a boolean, a number, a constant, or words of a list of the program: none takes a text that was read.
        Assert.Empty(typeof(SettingField).GetConstructors());
        var makers = typeof(SettingField).GetMethods(BindingFlags.Public | BindingFlags.Static);
        Assert.Equal(["Built", "Count", "Flag", "Known", "Listed", "Missing", "Unknown", "Unread"], makers.Select(m => m.Name).Order(StringComparer.Ordinal));
        // "Built" takes two lines that the compiler builds from constants of the program and from values that are already safe to print.
        var built = Assert.Single(makers, m => m.Name == "Built");
        Assert.All(built.GetParameters(), p => Assert.Equal(typeof(SafeLine), p.ParameterType));
        Assert.All(makers.Where(m => m != built), m => Assert.Equal(typeof(Fixed), m.GetParameters()[0].ParameterType));
        Assert.All(makers, m => Assert.DoesNotContain(m.GetParameters(), p => p.ParameterType == typeof(string) || p.ParameterType == typeof(object) || p.ParameterType == typeof(JsonElement)));
        Assert.Contains(typeof(Finding), seen);
        Assert.Contains(typeof(SourceReport), seen);
        Assert.DoesNotContain(typeof(string), seen);
    }

    [Fact]
    public void T70_AnAlertIsCountedOnceAndAMissingStartTimeIsSaid()
    {
        var r = Eval(alerts: Sec.Rows(
            Sec.Alert("/alerts/1", "Example twice"), Sec.Alert("/ALERTS/1", "Example twice"),       // two identifiers, or two pages
            Sec.Alert("/alerts/2", "Example no time", start: null), Sec.Alert("/alerts/3", "Example bad time", start: "soon"),
            Sec.Alert("/alerts/4", "Example at the end", start: "2026-01-15T02:00:00Z"), Sec.Alert("/alerts/5", "Example at the start", start: "2026-01-08T02:00:00Z"),
            Sec.Alert("/alerts/6", "Example after", start: "2026-01-15T02:00:01Z"), Sec.Alert("/alerts/7", "Example before", start: "2026-01-08T01:59:59Z")));
        Assert.Equal(["Example at the end", "Example twice", "Example at the start", "Example no time", "Example bad time"], r.Alerts.Select(a => a.Name.Value));
        Assert.Equal(2, r.AlertsWithoutTime);
        var text = Sec.Text(r);
        Assert.Contains("- 5 alerts matched this resource by Azure resource ID and started in the period (7d), or have no start time azops can read (2).", text);
        Assert.Contains("\"Example no time\" [High] status Active, started Unrecognized", text);
        Assert.DoesNotContain("soon", Sec.Everything(r));
    }

    [Fact]
    public void T75_APolicyRowWithoutAWholeKeyIsNeverMergedWithAnother()
    {
        // Single definitions have no reference ID. Two such rows are two observations.
        var noReference = Eval(policy: Sec.Rows(Sec.Policy(reference: ""), Sec.Policy(reference: "")));
        Assert.Equal(2, noReference.Findings.Count);
        var noAssignment = Eval(policy: Sec.Rows(Sec.Policy(assignment: ""), Sec.Policy(assignment: "")));
        Assert.Equal(2, noAssignment.Findings.Count);
        var missing = Eval(policy: Sec.Rows(Enumerable.Repeat($$"""{"id":"/p","resourceId":"{{Sec.Vm.ToLowerInvariant()}}","complianceState":"NonCompliant"}""", 2).ToArray()));
        Assert.Equal(2, missing.Findings.Count);
        Assert.Equal(2, missing.Policy!.NonCompliant);
        // The same whole key at the same time is one row read twice.
        var same = Eval(policy: Sec.Rows(Sec.Policy(), Sec.Policy()));
        Assert.Single(same.Findings);
        // The row ID of a policy state is not unique, so it never merges two keys.
        var two = Eval(policy: Sec.Rows(Sec.Policy(assignment: "/assignments/a1"), Sec.Policy(assignment: "/assignments/a2")));
        Assert.Equal(2, two.Findings.Count);
    }
}
