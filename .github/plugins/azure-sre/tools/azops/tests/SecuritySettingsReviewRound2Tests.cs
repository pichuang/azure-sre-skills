using System.Text.Json;

namespace AzOps.Tests;

// Round 2 of the review of the setting checks. Two things: a statement that lowers, removes or clears something needs
// every source it rests on to be whole, and each kind of row has its own rule for "the same row twice". All data is synthetic.
public class SecuritySettingsReviewRound2Tests
{
    private static readonly SettingRule S1 = SecurityRules.For(Cfg.StorageType)[0];

    private static SourceReport SourceOf(SecurityReport r, SourceKind kind) => r.Sources.Single(s => s.Source == kind);

    private static SecurityRead Read(string problem, params string[] rows) => problem == "RowsRejected"
        ? Sec.Rows(rows) with { Problem = ReadProblem.RowsRejected, BadRows = 1 }
        : Sec.Rows(Enum.Parse<ReadProblem>(problem), rows);

    // ---- 1. Defender's verdict is lowered only when both sides are whole ----

    [Theory]
    [InlineData("PagingIncomplete")]
    [InlineData("ScopePartial")]
    [InlineData("RowsRejected")]
    public void C1_AHighVerdictIsNotLoweredByASettingWhenTheAssessmentsWereNotReadToTheEnd(string problem)
    {
        var settings = Sec.Rows(Cfg.Row(Cfg.Storage, Cfg.StorageType, ("supportsHttpsTrafficOnly", true)));
        var assessment = Sec.Assessment(S1.AssessmentKey!, S1.Name, severity: "High", resource: Cfg.Storage);
        var report = Cfg.Report(Cfg.Storage, settings, Read(problem, assessment));
        var item = Assert.Single(report.Findings, f => f.Kind == FindingKind.Defender);
        Assert.Equal((FindingClass.ConfirmedRisk, Severity.High, false), (item.Class, item.Severity, item.Contradiction));
        Assert.Equal(1, report.Counts.ConfirmedRisk);
        Assert.DoesNotContain("The two lines disagree", Sec.Text(report));
        // With the same rows and a read that is whole, it is the contradiction it was.
        var whole = Cfg.Report(Cfg.Storage, settings, Sec.Rows(assessment));
        Assert.True(Assert.Single(whole.Findings, f => f.Kind == FindingKind.Defender).Contradiction);
    }

    // ---- 2. One role assignment is one row, whatever came back twice ----

    private static string Assignment(string scope, string role, string principal = "00000000-0000-0000-0000-00000000beef", string extra = "") =>
        "{\"id\":\"" + scope.TrimEnd('/') + "/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-000000000001\",\"type\":\"Microsoft.Authorization/roleAssignments\"," +
        "\"properties\":{\"scope\":\"" + scope + "\",\"principalType\":\"User\",\"principalId\":\"" + principal + "\"," +
        "\"roleDefinitionId\":\"/subscriptions/" + Azops.Sub + "/providers/Microsoft.Authorization/roleDefinitions/" + role + "\"" + extra + "}}";

    [Fact]
    public void C2_OneAssignmentIdWithTwoRolesIsAConflictAndIsInNoNumber()
    {
        var report = SecurityCheck.Evaluate(Sec.Ev(roles: Sec.Rows(Assignment(Sec.Vm, Sec.Owner), Assignment(Sec.Vm, Sec.Contributor))));
        Assert.NotEqual(SourceState.Complete, SourceOf(report, SourceKind.RoleAssignments).State);
        Assert.Equal(SecurityStatus.Partial, report.Status);
        Assert.Equal((0, 0, 0), (report.RoleAssignments?.Total ?? 0, report.RoleAssignments?.Owner ?? 0, report.RoleAssignments?.Contributor ?? 0));
    }

    [Fact]
    public void C2_OneAssignmentThatCameBackTwiceWithAnotherDescriptionOrTimeIsOneAssignment()
    {
        var report = SecurityCheck.Evaluate(Sec.Ev(roles: Sec.Rows(Assignment(Sec.Vm, Sec.Owner, extra: ",\"description\":\"first\",\"updatedOn\":\"2026-01-01T00:00:00Z\""),
            Assignment(Sec.Vm, Sec.Owner, extra: ",\"updatedOn\":\"2026-01-02T00:00:00Z\",\"description\":\"second\"").Replace("roleAssignments/0000", "ROLEASSIGNMENTS/0000"))));
        Assert.Equal(SourceState.Complete, SourceOf(report, SourceKind.RoleAssignments).State);
        Assert.Equal((1, 1), (report.RoleAssignments!.Total, report.RoleAssignments.Owner));
    }

    // ---- 3. Two copies of a setting row are compared by what the rules read ----

    [Fact]
    public void C3_TwoCopiesOfTheSettingRowThatDifferOnlyInTheCaseOfTheIdAreOneRow()
    {
        var row = Cfg.Row(Cfg.Storage, Cfg.StorageType, ("supportsHttpsTrafficOnly", false));
        var report = Cfg.Report(Cfg.Storage, Sec.Rows(row, row.Replace(Cfg.Storage, Cfg.Storage.ToUpperInvariant())));
        Assert.Equal("Hit", Cfg.Where(report, "S1"));
        Assert.Null(Cfg.Found(report, "S1")!.Evidence[0].Gap);
        Assert.Equal(SourceState.Complete, SourceOf(report, SourceKind.ResourceSettings).State);
    }

    // ---- 4. An audit log that was found beside a log that could not be judged ----

    [Fact]
    public void C4_AnEnabledAuditLogBesideALogThatCantBeJudgedIsFoundButNotFullyJudged()
    {
        var report = Cfg.Report(Cfg.Vault, null, null, (SourceKind.DiagnosticSettings, Sec.Rows(Cfg.Diagnostic("d1", ("AuditEvent", null, true), ("AuditEvent", null, null)))));
        Assert.NotEqual("NoHit", Cfg.Where(report, "K5"));
        Assert.DoesNotContain(report.CheckedNoneFound, n => n.Rule?.Id == "K5");
    }

    // The same row with its fields in the opposite order.
    private static string Reordered(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return "{" + string.Join(",", doc.RootElement.EnumerateObject().Reverse().Select(p => JsonSerializer.Serialize(p.Name) + ":" + p.Value.GetRawText())) + "}";
    }

    // ---- 1 (more). Every rule that may disagree with Defender, and what the item then says ----

    [Theory]
    [InlineData("storage", "S1")]
    [InlineData("storage", "S2")]
    [InlineData("storage", "S5")]
    [InlineData("vault", "K1")]
    [InlineData("vault", "K2")]
    [InlineData("vault", "K4")]
    [InlineData("server", "Q1")]
    public void C1_EveryRuleThatMayDisagreeKeepsDefendersSeverityWhileTheAssessmentsAreNotWhole(string resource, string ruleId)
    {
        var id = resource switch { "storage" => Cfg.Storage, "vault" => Cfg.Vault, _ => Cfg.Server };
        var rule = SecurityRules.For(Cfg.Type(id)).Single(r => r.Id == ruleId);
        Assert.True(rule.CanContradict);
        var assessment = Sec.Assessment(rule.AssessmentKey!, rule.Name, severity: "High", resource: id);
        var foreign = Sec.Assessment("k-elsewhere", "Example elsewhere", resource: Sec.Vm);
        foreach (var assessments in new[] { Read("PagingIncomplete", assessment), Read("ScopePartial", assessment), Read("RowsRejected", assessment), Sec.Rows(assessment, foreign), Sec.Rows(assessment, """{"id":"/x"}""") })
        {
            // The good row of the type has the opposite value for every rule.
            var report = Cfg.Report(id, null, assessments);
            var item = Assert.Single(report.Findings, f => f.Kind == FindingKind.Defender);
            Assert.Equal((FindingClass.ConfirmedRisk, Severity.High, false), (item.Class, item.Severity, item.Contradiction));
            Assert.Equal([EvidenceKind.DefenderVerdict, EvidenceKind.SettingNotCompared], item.Evidence.Select(e => e.Kind));
            Assert.Equal(rule.Id, item.Evidence[1].Rule!.Id);
            Assert.NotNull(item.Evidence[1].DefenderGap);
            // The value is beside the verdict and nowhere else: not a "no hit" of its own.
            Assert.Null(Cfg.None(report, ruleId));
            var text = Sec.Text(report);
            Assert.Contains("so azops can't tell that this is the only assessment of the check and does not set the value against the verdict. The severity stays Defender's.", text);
            Assert.DoesNotContain("The two disagree", text);
            Assert.Contains("\"kind\":\"SettingNotCompared\"", SecurityOutput.Json(report));
        }
    }

    [Fact]
    public void C1_AHitMergedWithAVerdictNeverGetsALowerSeverityWhateverTheStateOfTheAssessments()
    {
        var settings = Sec.Rows(Cfg.Row(Cfg.Storage, Cfg.StorageType, ("allowBlobPublicAccess", true)));
        var s2 = SecurityRules.For(Cfg.StorageType).Single(r => r.Id == "S2");
        var assessment = Sec.Assessment(s2.AssessmentKey!, s2.Name, severity: "High", resource: Cfg.Storage);
        foreach (var assessments in new[] { Sec.Rows(assessment), Read("PagingIncomplete", assessment), Read("ScopePartial", assessment), Read("RowsRejected", assessment) })
        {
            var item = Cfg.Found(Cfg.Report(Cfg.Storage, settings, assessments), "S2")!;
            // S2 is Medium in the table; the verdict is High; the item has the higher of the two.
            Assert.Equal((FindingClass.ConfirmedRisk, Severity.High), (item.Class, item.Severity));
        }
    }

    // ---- What says "none", "all" or a number needs its own source whole ----

    [Theory]
    [InlineData("PagingIncomplete")]
    [InlineData("ScopePartial")]
    [InlineData("RowsRejected")]
    [InlineData("Timeout")]
    public void W_NoneUnhealthyAndAllCompliantAreSaidOnlyOfASourceThatIsWhole(string problem)
    {
        var healthy = Sec.Assessment("k1", "Example healthy", "Healthy");
        var compliant = Sec.Policy("Compliant");
        var whole = SecurityCheck.Evaluate(Sec.Ev(assessments: Sec.Rows(healthy), policy: Sec.Rows(compliant)));
        Assert.Equal([CheckedNoneKind.DefenderNoUnhealthy, CheckedNoneKind.PolicyAllCompliant], whole.CheckedNoneFound.Select(n => n.Kind));
        var cut = SecurityCheck.Evaluate(Sec.Ev(assessments: Read(problem, healthy), policy: Read(problem, compliant)));
        Assert.Empty(cut.CheckedNoneFound);
        Assert.Equal(SecurityStatus.Partial, cut.Status);
        Assert.DoesNotContain("none is unhealthy", Sec.Text(cut));
        Assert.DoesNotContain("are Compliant", Sec.Text(cut));
    }

    [Theory]
    [InlineData("storage", "ResourceSettings", "S1")]
    [InlineData("site", "ResourceSettings", "A1")]
    [InlineData("site", "SiteConfig", "A2")]
    [InlineData("vault", "DiagnosticSettings", "K5")]
    [InlineData("server", "ResourceSettings", "Q4")]
    public void W_ASettingIsANoHitOnlyWhenTheSourceItIsReadFromIsWhole(string resource, string sourceName, string ruleId)
    {
        var id = resource switch { "storage" => Cfg.Storage, "vault" => Cfg.Vault, "site" => Cfg.Site, _ => Cfg.Server };
        var source = Enum.Parse<SourceKind>(sourceName);
        var plan = SecurityRules.Plan(id, Cfg.Type(id))!;
        var good = source switch
        {
            SourceKind.SiteConfig => Cfg.Config(Cfg.Site), SourceKind.DiagnosticSettings => Cfg.Diagnostic("d1", ("AuditEvent", null, true)), _ => Cfg.Row(plan.TargetId, plan.TargetType)
        };
        Assert.Equal("NoHit", Cfg.Where(Cfg.Report(id, null, null, (source, Sec.Rows(good))), ruleId));
        foreach (var problem in new[] { "PagingIncomplete", "ScopePartial", "RowsRejected" })
        {
            var report = Cfg.Report(id, null, null, (source, Read(problem, good)));
            Assert.Equal("NotRead", Cfg.Where(report, ruleId));
            Assert.Null(Cfg.None(report, ruleId));
            Assert.Equal(SecurityStatus.Partial, report.Status);
        }
    }

    [Theory]
    [InlineData("PagingIncomplete")]
    [InlineData("Denied")]
    [InlineData("Timeout")]
    [InlineData("Failed")]
    public void W_NoRoleNumberIsGivenForAListThatWasNotReadToTheEnd(string problem)
    {
        var report = SecurityCheck.Evaluate(Sec.Ev(roles: Read(problem, Sec.Role(1, Sec.Vm, role: Sec.Owner))));
        Assert.Null(report.RoleAssignments);
        Assert.Contains("- Not read; see Not checked. No number is given, because none is known.", Sec.Text(report));
        Assert.DoesNotContain("Owner 0", Sec.Text(report));
    }

    [Fact]
    public void W_TheFirewallCountsOfAListThatIsNotWholeAreNotGivenAsNumbers()
    {
        var open = Sec.Rows(Cfg.Row(Cfg.Server, Cfg.ServerType, ("publicNetworkAccess", "Enabled")));
        foreach (var problem in new[] { "Denied", "Timeout", "Failed" })
        {
            var text = Sec.Text(Cfg.Report(Cfg.Server, open, null, (SourceKind.SqlFirewallRules, Read(problem))));
            Assert.Contains("firewall rules = NotChecked", text);
            Assert.DoesNotContain("(count) = 0", text.Split('\n').Single(l => l.Contains("firewall rules = NotChecked")));
        }
    }

    [Theory]
    [InlineData("PagingIncomplete")]
    [InlineData("ScopePartial")]
    [InlineData("RowsRejected")]
    public void W_ThePlanOfTheResourceTypeIsNamedOnlyFromAListThatIsWhole(string problem)
    {
        var plan = Sec.Plan("VirtualMachines", "Free");
        var whole = SecurityCheck.Evaluate(Sec.Ev(plans: Sec.Rows(plan)));
        Assert.Equal(PlanTier.Free, whole.Plans!.ResourcePlanTier);
        Assert.Contains("The plan for this resource type (VirtualMachines) is Free.", Sec.Text(whole));
        var cut = SecurityCheck.Evaluate(Sec.Ev(plans: Read(problem, plan)));
        Assert.Equal((1, null), (cut.Plans!.Free, cut.Plans.ResourcePlanTier));
        Assert.DoesNotContain("The plan for this resource type", Sec.Text(cut));
    }

    // ---- 2 (more). Role assignments ----

    [Theory]
    [InlineData("scope")]
    [InlineData("role")]
    [InlineData("principal")]
    [InlineData("principalType")]
    public void C2_TwoRowsOfOneAssignmentThatDifferInWhatIsCountedAreSetApartInEitherOrder(string what)
    {
        var first = Assignment(Sec.Vm, Sec.Owner);
        var second = what switch
        {
            // The ID stays the one of the first row, so the second row no longer agrees with its own scope: it is not used at all.
            "scope" => first.Replace("\"scope\":\"" + Sec.Vm + "\"", "\"scope\":\"/subscriptions/" + Azops.Sub + "\""),
            "role" => Assignment(Sec.Vm, Sec.Contributor),
            "principal" => Assignment(Sec.Vm, Sec.Owner, principal: "00000000-0000-0000-0000-00000000f00d"),
            _ => first.Replace("\"principalType\":\"User\"", "\"principalType\":\"Group\"")
        };
        var other = Sec.Role(2, Sec.Vm, role: Sec.Contributor);
        string? printed = null;
        foreach (var rows in new[] { new[] { first, second, other }, [second, other, first] })
        {
            var report = SecurityCheck.Evaluate(Sec.Ev(roles: Sec.Rows(rows)));
            var source = SourceOf(report, SourceKind.RoleAssignments);
            var roles = report.RoleAssignments!;
            Assert.Equal(SourceState.RowsNotUsed, source.State);
            Assert.Equal(SecurityStatus.Partial, report.Status);
            if (what == "scope")
                // One row disagrees with its ID; the other is then the only row of the assignment.
                Assert.Equal((2, 1, 1, 0, 1, 1), (roles.Total, roles.Owner, roles.Contributor, roles.Conflicting, roles.IdMismatch, source.NotUsed));
            else
                Assert.Equal((1, 0, 1, 2, 0, 2), (roles.Total, roles.Owner, roles.Contributor, roles.Conflicting, roles.IdMismatch, source.NotUsed));
            Assert.Contains("While any of the three is above 0, no number here is known to be whole, a 0 included.", Sec.Text(report));
            Assert.NotNull(Sec.NotChecked(report, NotCheckedWhat.RoleAssignments, NotCheckedWhy.NotThisResource));
            Assert.Equal(printed ??= Sec.Text(report), Sec.Text(report));
            // The principal is compared and never kept.
            Assert.DoesNotContain("beef", Sec.Everything(report));
            Assert.DoesNotContain("f00d", Sec.Everything(report));
        }
    }

    [Fact]
    public void C2_ARowWhoseIdOrTypeIsNotThatOfAnAssignmentAtItsScopeIsNotUsed()
    {
        var good = Assignment(Sec.Vm, Sec.Owner);
        var rg = Sec.Vm[..Sec.Vm.IndexOf("/providers/", StringComparison.Ordinal)];
        var wrong = new[]
        {
            good.Replace("\"type\":\"Microsoft.Authorization/roleAssignments\"", "\"type\":\"Microsoft.Authorization/roleDefinitions\""),
            good.Replace("\"type\":\"Microsoft.Authorization/roleAssignments\",", ""),
            good.Replace("\"scope\":\"" + Sec.Vm + "\"", "\"scope\":\"" + rg + "\""),
            good.Replace("roleAssignments/00000000-0000-0000-0000-000000000001", "roleAssignments/00000000-0000-0000-0000-000000000001/extra"),
            good.Replace("\"id\":\"" + Sec.Vm, "\"id\":\"" + Sec.Vm + "0"),
            good.Replace("\"id\":\"", "\"name\":\"")
        };
        foreach (var row in wrong)
        {
            var report = SecurityCheck.Evaluate(Sec.Ev(roles: Sec.Rows(row, Sec.Role(2, rg))));
            var roles = report.RoleAssignments!;
            Assert.Equal((1, 0, 1, SourceState.RowsNotUsed), (roles.Total, roles.Owner, roles.IdMismatch, SourceOf(report, SourceKind.RoleAssignments).State));
        }
        // The case of the ID and of the type, and a scope that ends in a slash, change nothing.
        var same = SecurityCheck.Evaluate(Sec.Ev(roles: Sec.Rows(good.Replace("Microsoft.Authorization/roleAssignments", "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS"), Sec.Role(2, "/"))));
        Assert.Equal((2, 1, 1, 0, SourceState.Complete), (same.RoleAssignments!.Total, same.RoleAssignments.Owner, same.RoleAssignments.Root, same.RoleAssignments.IdMismatch,
            SourceOf(same, SourceKind.RoleAssignments).State));
    }

    // ---- 2 (more). Alerts, assessments, policy states, plans ----

    [Fact]
    public void C2_OneAlertIdIsOneAlertAndRecordsThatDifferAreSaidAndShownByTheActiveAndMostSevereOne()
    {
        var resolvedHigh = Sec.Alert("/alerts/1", "Example alert", "High", "Resolved");
        var activeLow = Sec.Alert("/ALERTS/1", "Example alert", "Low", "Active");
        var activeMedium = Sec.Alert("/alerts/1", "Example alert", "Medium", "InProgress");
        string? printed = null;
        foreach (var rows in new[] { new[] { resolvedHigh, activeLow, activeMedium }, [activeMedium, activeLow, resolvedHigh], [activeLow, resolvedHigh, activeMedium, Reordered(activeLow)] })
        {
            var report = SecurityCheck.Evaluate(Sec.Ev(alerts: Sec.Rows(rows)));
            var alert = Assert.Single(report.Alerts);
            // Still active comes first; among those, the most severe.
            Assert.Equal((Severity.Medium, AlertState.InProgress, 3), (alert.Severity, alert.State, alert.ConflictingRecords));
            var text = Sec.Text(report);
            Assert.Contains("- 1 alert matched this resource", text);
            Assert.Contains("The reply held 3 different records with this alert's ID. It is counted once, and the record shown is the one that is still active and most severe.", text);
            // The same line whatever the order of the rows.
            var line = text.Split('\n').Single(l => l.Contains("different records"));
            Assert.Equal(printed ??= line, line);
        }
        // The same record twice is one alert with nothing to say.
        var twice = SecurityCheck.Evaluate(Sec.Ev(alerts: Sec.Rows(activeLow, Reordered(activeLow).Replace("/ALERTS/1", "/alerts/1"))));
        Assert.Equal(0, Assert.Single(twice.Alerts).ConflictingRecords);
        Assert.DoesNotContain("different records", Sec.Text(twice));
        // A record that is outside the period does not take the alert away when another record of it is inside.
        var mixed = SecurityCheck.Evaluate(Sec.Ev(alerts: Sec.Rows(Sec.Alert("/alerts/2", "Example old and new", start: "2025-01-01T00:00:00Z"), Sec.Alert("/alerts/2", "Example old and new"))));
        Assert.Equal(2, Assert.Single(mixed.Alerts).ConflictingRecords);
    }

    [Fact]
    public void C2_AssessmentsWithOneIdThatDisagreeAreBothKeptAndTheSameOneTwiceIsOne()
    {
        var unhealthy = Sec.Assessment("k1", "Example check", severity: "High");
        var healthy = Sec.Assessment("k1", "Example check", "Healthy", "High");
        foreach (var rows in new[] { new[] { unhealthy, healthy }, [healthy, unhealthy] })
        {
            var report = SecurityCheck.Evaluate(Sec.Ev(assessments: Sec.Rows(rows)));
            Assert.Equal((2, 1, 1), (report.Assessments!.Total, report.Assessments.Healthy, report.Assessments.Unhealthy));
            Assert.Single(report.Findings);
            Assert.DoesNotContain(report.CheckedNoneFound, n => n.Kind == CheckedNoneKind.DefenderNoUnhealthy);
        }
        // The same observation in another field order and another case of the ID is one row.
        var once = SecurityCheck.Evaluate(Sec.Ev(assessments: Sec.Rows(healthy, Reordered(healthy).Replace("/providers/Microsoft.Security/assessments/", "/PROVIDERS/MICROSOFT.SECURITY/ASSESSMENTS/"))));
        Assert.Equal(1, once.Assessments!.Total);
        Assert.Single(once.CheckedNoneFound, n => n.Kind == CheckedNoneKind.DefenderNoUnhealthy);
    }

    [Fact]
    public void C2_PolicyStatesWithOneKeyThatDisagreeAreBothKeptAndNeverCalledAllCompliant()
    {
        var both = SecurityCheck.Evaluate(Sec.Ev(policy: Sec.Rows(Sec.Policy("Compliant"), Sec.Policy("NonCompliant"))));
        Assert.Equal((2, 1, 1), (both.Policy!.Total, both.Policy.Compliant, both.Policy.NonCompliant));
        Assert.DoesNotContain(both.CheckedNoneFound, n => n.Kind == CheckedNoneKind.PolicyAllCompliant);
        Assert.Single(both.Findings);
        var once = SecurityCheck.Evaluate(Sec.Ev(policy: Sec.Rows(Sec.Policy("Compliant"), Reordered(Sec.Policy("Compliant", assignment: "/ASSIGNMENTS/A1")))));
        Assert.Equal(1, once.Policy!.Total);
        Assert.Single(once.CheckedNoneFound, n => n.Kind == CheckedNoneKind.PolicyAllCompliant);
    }

    [Fact]
    public void C2_APlanThatCameBackWithTwoTiersIsInNoNumberAndTheSourceIsNotComplete()
    {
        var report = SecurityCheck.Evaluate(Sec.Ev(plans: Sec.Rows(Sec.Plan("VirtualMachines", "Standard"), Sec.Plan("VirtualMachines", "Free"), Sec.Plan("StorageAccounts", "Free"))));
        Assert.Equal((0, 1, null), (report.Plans!.Standard, report.Plans.Free, report.Plans.ResourcePlanTier));
        Assert.Equal((SourceState.RowsNotUsed, 2), (SourceOf(report, SourceKind.DefenderPlans).State, SourceOf(report, SourceKind.DefenderPlans).NotUsed));
        var once = SecurityCheck.Evaluate(Sec.Ev(plans: Sec.Rows(Sec.Plan("VirtualMachines", "Standard"), Reordered(Sec.Plan("VirtualMachines", "standard")).Replace("/pricings/", "/PRICINGS/"))));
        Assert.Equal((1, PlanTier.Standard, SourceState.Complete), (once.Plans!.Standard, once.Plans.ResourcePlanTier, SourceOf(once, SourceKind.DefenderPlans).State));
    }

    // ---- 3 (more). Rows of the setting checks are compared by what the rules read ----

    [Fact]
    public void C3_TheOrderOfTheFieldsAndTheCaseOfAWordChangeNothingAndAMissingValueIsNotAFalseOne()
    {
        var row = Cfg.Row(Cfg.Storage, Cfg.StorageType, ("supportsHttpsTrafficOnly", false), ("minimumTlsVersion", "TLS1_2"));
        var copy = Reordered(row).Replace("TLS1_2", "tls1_2").Replace(Cfg.StorageType, Cfg.StorageType.ToUpperInvariant());
        var one = Cfg.Report(Cfg.Storage, Sec.Rows(row, copy));
        Assert.Equal(("Hit", "NoHit", SourceState.Complete), (Cfg.Where(one, "S1"), Cfg.Where(one, "S4"), SourceOf(one, SourceKind.ResourceSettings).State));
        // A boolean, null and a missing field are three things: copies that differ in them are a conflict.
        foreach (var other in new object?[] { true, null, Cfg.Absent })
            foreach (var rows in new[] { new[] { row, Cfg.Row(Cfg.Storage, Cfg.StorageType, ("supportsHttpsTrafficOnly", other), ("minimumTlsVersion", "TLS1_2")) } })
            {
                var report = Cfg.Report(Cfg.Storage, Sec.Rows(rows));
                Assert.All(SecurityRules.For(Cfg.StorageType), r => Assert.Equal(NotCheckedWhy.ConflictingRows, Cfg.Unchecked(report, r.Id)!.Why));
                Assert.Equal(Sec.Text(report), Sec.Text(Cfg.Report(Cfg.Storage, Sec.Rows(rows.Reverse().ToArray()))));
            }
    }

    [Fact]
    public void C3_ADiagnosticSettingTwiceIsOneSettingAndTwoThatDifferAreNotUsed()
    {
        var setting = Cfg.Diagnostic("d1", ("AuditEvent", null, true), ("AzurePolicyEvaluationDetails", null, false));
        var copy = Cfg.Diagnostic("d1", ("AzurePolicyEvaluationDetails", null, false), ("auditevent", null, true)).Replace("diagnosticsettings/d1", "DIAGNOSTICSETTINGS/d1")
            .Replace("Microsoft.Insights/diagnosticSettings", "microsoft.insights/diagnosticsettings");
        var one = Cfg.Report(Cfg.Vault, null, null, (SourceKind.DiagnosticSettings, Sec.Rows(setting, Reordered(copy))));
        Assert.Equal(("NoHit", SourceState.Complete, 0), (Cfg.Where(one, "K5"), SourceOf(one, SourceKind.DiagnosticSettings).State, SourceOf(one, SourceKind.DiagnosticSettings).NotUsed));
        var differ = Cfg.Diagnostic("d1", ("AuditEvent", null, false));
        foreach (var rows in new[] { new[] { setting, differ }, [differ, setting] })
        {
            var report = Cfg.Report(Cfg.Vault, null, null, (SourceKind.DiagnosticSettings, Sec.Rows(rows)));
            Assert.Equal(("NotRead", SourceState.RowsNotUsed, 2), (Cfg.Where(report, "K5"), SourceOf(report, SourceKind.DiagnosticSettings).State, SourceOf(report, SourceKind.DiagnosticSettings).NotUsed));
        }
    }

    [Fact]
    public void C3_AFirewallRuleTwiceIsOneRuleWhateverTheOrderOfItsFields()
    {
        var open = Sec.Rows(Cfg.Row(Cfg.Server, Cfg.ServerType, ("publicNetworkAccess", "Enabled")));
        var rule = Cfg.Firewall("all", "0.0.0.0", "255.255.255.255");
        var one = Cfg.Report(Cfg.Server, open, null, (SourceKind.SqlFirewallRules, Sec.Rows(rule, Reordered(rule).Replace("firewallRules/all", "FIREWALLRULES/all"))));
        Assert.Contains("firewall rules that cover every IPv4 address (count) = 1", Sec.Text(one));
        Assert.Equal((SourceState.Complete, 0), (SourceOf(one, SourceKind.SqlFirewallRules).State, SourceOf(one, SourceKind.SqlFirewallRules).NotUsed));
        var two = Cfg.Report(Cfg.Server, open, null, (SourceKind.SqlFirewallRules, Sec.Rows(rule, Cfg.Firewall("all", "0.0.0.0", "0.0.0.0"))));
        Assert.Equal((SourceState.RowsNotUsed, 2), (SourceOf(two, SourceKind.SqlFirewallRules).State, SourceOf(two, SourceKind.SqlFirewallRules).NotUsed));
        Assert.DoesNotContain("firewall rules that cover every IPv4 address (count) = 1", Sec.Text(two));
    }

    // ---- 4 (more). K5 says what it found and what it could not judge ----

    [Theory]
    [InlineData("missing enabled", 1)]
    [InlineData("unknown category", 1)]
    [InlineData("both", 2)]
    public void C4_TheNumberOfLogsThatCouldNotBeJudgedIsGivenBesideTheAuditLogThatWasFound(string what, int unknown)
    {
        var logs = new List<(string?, string?, object?)> { ("AuditEvent", null, true) };
        if (what != "unknown category")
            logs.Add(("AuditEvent", null, null));
        if (what != "missing enabled")
            logs.Add(("SomethingNew", null, true));
        var report = Cfg.Report(Cfg.Vault, null, null, (SourceKind.DiagnosticSettings, Sec.Rows(Cfg.Diagnostic("d1", logs.ToArray()))));
        Assert.Equal("FieldUnknown", Cfg.Where(report, "K5"));
        Assert.Contains($"- Setting K5 \"Diagnostic logs in Key Vault should be enabled\": FieldUnknown (enabled audit log = found; diagnostic settings (count) = 1; logs that could not be judged (count) = {unknown}).", Sec.Text(report));
        Assert.DoesNotContain("SomethingNew", Sec.Everything(report));
        // With every log judged it is the plain "no hit" it was.
        Assert.Equal("NoHit", Cfg.Where(Cfg.Report(Cfg.Vault, null, null, (SourceKind.DiagnosticSettings, Sec.Rows(Cfg.Diagnostic("d1", ("AuditEvent", null, true), ("AzurePolicyEvaluationDetails", null, false))))), "K5"));
    }

    // ---- 5. The first line says how many setting checks were not made ----

    [Fact]
    public async Task C5_TheFirstLineGivesTheNumberOfSettingChecksThatWereNotChecked()
    {
        var server = Cfg.Report(Cfg.Server);
        Assert.Equal((SecurityStatus.Complete, 1), (server.Status, server.SettingsNotChecked));
        Assert.EndsWith("; 1 setting check not checked)", SecurityOutput.Headline(server));
        Assert.Contains("\"settingsNotChecked\":1", SecurityOutput.Json(server));
        // The examples of the skill show such a first line, in the words azops prints, and the skill says how to pass it on.
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "global.json")))
            root = Path.GetDirectoryName(root) ?? throw new InvalidOperationException("The repository root was not found.");
        var skill = Path.Combine(root, ".github", "plugins", "azure-sre", "skills", "az-check");
        Assert.Contains("`Security: Complete (reads finished; 1 source returned no data; 1 setting check not checked)`", File.ReadAllText(Path.Combine(skill, "security-examples.md")));
        Assert.Contains("(`1 setting check not checked`, for example)", File.ReadAllText(Path.Combine(skill, "SKILL.md")));
        Assert.Contains("`settingsNotChecked`", File.ReadAllText(Path.Combine(root, ".github", "plugins", "azure-sre", "tools", "azops", "README.md")));
        // Nothing unchecked: the line is as it was.
        var storage = Cfg.Report(Cfg.Storage);
        Assert.Equal(0, storage.SettingsNotChecked);
        Assert.DoesNotContain("not checked", SecurityOutput.Headline(storage));
        // A row that was not read leaves every rule of the type unchecked.
        var unread = Cfg.Report(Cfg.Storage, Sec.Rows(ReadProblem.Denied));
        Assert.Contains("5 setting checks not checked", SecurityOutput.Headline(unread));
        // A fault of the setting checks as a whole counts every rule of the type.
        var general = Sec.Ev(type: Cfg.VaultType) with { Id = Cfg.Vault };
        var faulted = SecurityCheck.Evaluate(await SecurityRules.FinishAsync(general, new SettingsRun(null, [], true)));
        Assert.Contains("5 setting checks not checked", SecurityOutput.Headline(faulted));
    }
}
