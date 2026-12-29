// Regression tests from the fourth cross-vendor review. The nine VerifyR3* tests are the reviewer's
// counterexamples, kept as written; five failed against the code that was reviewed.
namespace AzOps.Tests;

public partial class TriageTests
{
    [Theory]
    [InlineData("2026-11-29T04:00:00Z")]
    [InlineData("2026-12-06T04:00:00Z")]
    public void VerifyR3StatelessPeriodIncludesBothBoundaries(string at)
    {
        var report = ResourceCheck.Evaluate(Check(alerts: $"[{StatelessAlert(at)}]"), false);
        Assert.Equal("AvailableWithFindings", report.Verdict);
        Assert.Equal("InPeriod", Assert.Single(((CheckDetails)report.Details!).Alerts).Timing);
    }

    [Fact]
    public void VerifyR3StatefulnessIsNotImpliedByMetricSignal()
    {
        // A metric rule with autoMitigate=false emits these same projected fields.
        var report = ResourceCheck.Evaluate(Check(alerts: """
          [{"name":"metric","monitorCondition":"Fired","signalType":"Metric","monitorService":"Platform","startedAt":"2026-11-10T03:00:00Z"}]
          """), false);
        Assert.NotEqual("Degraded", report.Verdict);
    }

    [Fact]
    public void VerifyR3AlertAfterSnapshotCannotShowSnapshotState()
    {
        var report = ResourceCheck.Evaluate(Check(alerts: """
          [{"name":"later","monitorCondition":"Fired","signalType":"Metric","monitorService":"Platform","startedAt":"2026-12-06T04:00:01Z"}]
          """), false);
        Assert.NotEqual("Degraded", report.Verdict);
    }

    [Fact]
    public void VerifyR3UnknownResolvedStartDoesNotProveEmptyPeriod()
    {
        var report = ResourceCheck.Evaluate(Check(alerts: """[{"name":"resolved","monitorCondition":"Resolved"}]"""), false);
        Assert.Equal("Healthy", report.Verdict);
        Assert.DoesNotContain(report.Conclusion, c => c.Contains("none started in the last"));
    }

    [Fact]
    public async Task VerifyR3TrailingSlashResourceGroupConflictPrecedesLookup()
    {
        var reader = new FakeReader { Page = PageOf(Candidate("exact", "vm-app-01")) };
        var (report, _) = await Run(reader, "run", $"vm-app-01,{OtherRg}/", "--sub", Sub, "--script", "hostname");
        Assert.Equal("SubscriptionConflict", report.Issue!.Reason);
        Assert.Empty(reader.Calls);
    }

    [Fact]
    public void VerifyR3DenyAsideRemainsFindableAfterBasisCap()
    {
        var denied = FwRow("Deny", 1, "reverse");
        denied["lastSeen"] = "2026-12-05T03:01:00Z";
        var rows = Enumerable.Range(0, 20).Select(_ => FwRow("Allow", 1)).Append(denied).ToArray();
        var report = ConnEvaluator.Evaluate(Evidence([Leg("conn-fw-network", rows)]), false);
        Assert.Contains("1 Deny row group(s) were also returned", report.Answer);
        Assert.DoesNotContain(report.Basis, b => b.Contains(": Deny (reverse)"));
        Assert.DoesNotContain("They are listed under Basis", report.Answer);
    }

    [Fact]
    public void VerifyR3ReverseOnlyIsNotDescribedAsUnattributed()
    {
        var report = ConnEvaluator.Evaluate(Evidence([Leg("conn-fw-network", FwRow("Deny", 1, "reverse"))]), false);
        Assert.Equal("Inconclusive", report.Verdict);
        Assert.DoesNotContain("returned no Allow or Deny record that can be tied", report.Answer);
    }

    [Fact]
    public void VerifyR3SameSecondEventsRemainSeparateInJson()
    {
        var a = Activity("Started");
        var b = Activity("Succeeded");
        var report = ResourceCheck.Evaluate(Check(activity: a[..^1] + "," + b[1..]), false);
        var details = (CheckDetails)report.Details!;
        Assert.Equal(0, details.ActivityOperations);
        Assert.Equal(2, details.ActivityEventsWithoutOperationId);
        Assert.All(details.Operations, o => Assert.Equal("event", o.Unit));
    }

    // ---- Added with the fixes ----

    // Every alert kind x state x start time. Each row locks the verdict, the start of the first sentence, a phrase
    // of the answer, and where the alert lands in the JSON. Nothing but Resource Health can make the verdict Degraded.
    [Theory]
    [InlineData("ActivityLog", "Fired", "InPeriod", "AvailableWithFindings", "FiredWithoutState", "vm-app-01 is Available when read, but: 1 alert(s) fired in the last 7d from a rule that keeps no state, the latest al-1 at 2026-12-05 11:00:00", "it does not show that the condition still holds")]
    [InlineData("ActivityLog", "Fired", "BeforePeriod", "Healthy", "excluded", "No availability or operations problem found with vm-app-01: it exists", "Left out of these counts: 1 from a rule that keeps no state started before the period and is still marked Fired.")]
    [InlineData("ActivityLog", "Fired", "AfterSnapshot", "Healthy", "excluded", "No availability or operations problem found with vm-app-01: it exists", "Left out of these counts: 1 started after the time of this check (2026-12-06 12:00:00).")]
    [InlineData("ActivityLog", "Fired", "TimeUnknown", "NoIssueFound (partial coverage)", "Uncertain", "Can't yet tell whether vm-app-01 is healthy: 1 alert(s) could not be classified", "the alert is from a rule that keeps no state and has no start time")]
    [InlineData("ActivityLog", "Resolved", "InPeriod", "Healthy", "Resolved", "No availability or operations problem found with vm-app-01: it exists", "1 alert(s) started in the last 7d and are resolved.")]
    [InlineData("ActivityLog", "Resolved", "BeforePeriod", "Healthy", "excluded", "No availability or operations problem found with vm-app-01: it exists", "Left out of these counts: 1 resolved that started before the period.")]
    [InlineData("ActivityLog", "Resolved", "AfterSnapshot", "Healthy", "excluded", "No availability or operations problem found with vm-app-01: it exists", "Left out of these counts: 1 started after the time of this check (2026-12-06 12:00:00).")]
    [InlineData("ActivityLog", "Resolved", "TimeUnknown", "Healthy", "excluded", "No availability or operations problem found with vm-app-01: it exists", "Left out of these counts: 1 resolved with no start time, so whether it started in the period is not known.")]
    [InlineData("ActivityLog", "Other", "InPeriod", "NoIssueFound (partial coverage)", "Uncertain", "Can't yet tell whether vm-app-01 is healthy: 1 alert(s) could not be classified", "the state is neither Fired nor Resolved")]
    [InlineData("ActivityLog", "Other", "BeforePeriod", "NoIssueFound (partial coverage)", "Uncertain", "Can't yet tell whether vm-app-01 is healthy: 1 alert(s) could not be classified", "the state is neither Fired nor Resolved")]
    [InlineData("ActivityLog", "Other", "AfterSnapshot", "Healthy", "excluded", "No availability or operations problem found with vm-app-01: it exists", "Left out of these counts: 1 started after the time of this check (2026-12-06 12:00:00).")]
    [InlineData("ActivityLog", "Other", "TimeUnknown", "NoIssueFound (partial coverage)", "Uncertain", "Can't yet tell whether vm-app-01 is healthy: 1 alert(s) could not be classified", "the state is neither Fired nor Resolved")]
    [InlineData("Other", "Fired", "InPeriod", "AvailableWithFindings", "FiredUnconfirmed", "vm-app-01 is Available when read, but: 1 alert(s) are marked Fired, the latest al-1 (severity Sev3) started at 2026-12-05 11:00:00; whether the condition still holds is not confirmed", "Check the alert under Alerts in the Azure portal")]
    [InlineData("Other", "Fired", "BeforePeriod", "AvailableWithFindings", "FiredUnconfirmed", "vm-app-01 is Available when read, but: 1 alert(s) are marked Fired, the latest al-1 (severity Sev3) started at 2026-11-10 11:00:00; whether the condition still holds is not confirmed", "Check the alert under Alerts in the Azure portal")]
    [InlineData("Other", "Fired", "AfterSnapshot", "Healthy", "excluded", "No availability or operations problem found with vm-app-01: it exists", "Left out of these counts: 1 started after the time of this check (2026-12-06 12:00:00).")]
    [InlineData("Other", "Fired", "TimeUnknown", "AvailableWithFindings", "FiredUnconfirmed", "vm-app-01 is Available when read, but: 1 alert(s) are marked Fired, none with a start time, so which one is the latest is not known; whether the condition still holds is not confirmed", "Check the alert under Alerts in the Azure portal")]
    [InlineData("Other", "Resolved", "InPeriod", "Healthy", "Resolved", "No availability or operations problem found with vm-app-01: it exists", "1 alert(s) started in the last 7d and are resolved.")]
    [InlineData("Other", "Resolved", "BeforePeriod", "Healthy", "excluded", "No availability or operations problem found with vm-app-01: it exists", "Left out of these counts: 1 resolved that started before the period.")]
    [InlineData("Other", "Resolved", "AfterSnapshot", "Healthy", "excluded", "No availability or operations problem found with vm-app-01: it exists", "Left out of these counts: 1 started after the time of this check (2026-12-06 12:00:00).")]
    [InlineData("Other", "Resolved", "TimeUnknown", "Healthy", "excluded", "No availability or operations problem found with vm-app-01: it exists", "Left out of these counts: 1 resolved with no start time, so whether it started in the period is not known.")]
    [InlineData("Other", "Other", "InPeriod", "NoIssueFound (partial coverage)", "Uncertain", "Can't yet tell whether vm-app-01 is healthy: 1 alert(s) could not be classified", "the state is neither Fired nor Resolved")]
    [InlineData("Other", "Other", "BeforePeriod", "NoIssueFound (partial coverage)", "Uncertain", "Can't yet tell whether vm-app-01 is healthy: 1 alert(s) could not be classified", "the state is neither Fired nor Resolved")]
    [InlineData("Other", "Other", "AfterSnapshot", "Healthy", "excluded", "No availability or operations problem found with vm-app-01: it exists", "Left out of these counts: 1 started after the time of this check (2026-12-06 12:00:00).")]
    [InlineData("Other", "Other", "TimeUnknown", "NoIssueFound (partial coverage)", "Uncertain", "Can't yet tell whether vm-app-01 is healthy: 1 alert(s) could not be classified", "the state is neither Fired nor Resolved")]
    [InlineData("Unknown", "Fired", "InPeriod", "AvailableWithFindings", "FiredUnconfirmed", "vm-app-01 is Available when read, but: 1 alert(s) are marked Fired, the latest al-1 (severity Sev3) started at 2026-12-05 11:00:00; whether the condition still holds is not confirmed", "Check the alert under Alerts in the Azure portal")]
    [InlineData("Unknown", "Fired", "BeforePeriod", "AvailableWithFindings", "FiredUnconfirmed", "vm-app-01 is Available when read, but: 1 alert(s) are marked Fired, the latest al-1 (severity Sev3) started at 2026-11-10 11:00:00; whether the condition still holds is not confirmed", "Check the alert under Alerts in the Azure portal")]
    [InlineData("Unknown", "Fired", "AfterSnapshot", "Healthy", "excluded", "No availability or operations problem found with vm-app-01: it exists", "Left out of these counts: 1 started after the time of this check (2026-12-06 12:00:00).")]
    [InlineData("Unknown", "Fired", "TimeUnknown", "AvailableWithFindings", "FiredUnconfirmed", "vm-app-01 is Available when read, but: 1 alert(s) are marked Fired, none with a start time, so which one is the latest is not known; whether the condition still holds is not confirmed", "Check the alert under Alerts in the Azure portal")]
    [InlineData("Unknown", "Resolved", "InPeriod", "Healthy", "Resolved", "No availability or operations problem found with vm-app-01: it exists", "1 alert(s) started in the last 7d and are resolved.")]
    [InlineData("Unknown", "Resolved", "BeforePeriod", "Healthy", "excluded", "No availability or operations problem found with vm-app-01: it exists", "Left out of these counts: 1 resolved that started before the period.")]
    [InlineData("Unknown", "Resolved", "AfterSnapshot", "Healthy", "excluded", "No availability or operations problem found with vm-app-01: it exists", "Left out of these counts: 1 started after the time of this check (2026-12-06 12:00:00).")]
    [InlineData("Unknown", "Resolved", "TimeUnknown", "Healthy", "excluded", "No availability or operations problem found with vm-app-01: it exists", "Left out of these counts: 1 resolved with no start time, so whether it started in the period is not known.")]
    [InlineData("Unknown", "Other", "InPeriod", "NoIssueFound (partial coverage)", "Uncertain", "Can't yet tell whether vm-app-01 is healthy: 1 alert(s) could not be classified", "the state is neither Fired nor Resolved")]
    [InlineData("Unknown", "Other", "BeforePeriod", "NoIssueFound (partial coverage)", "Uncertain", "Can't yet tell whether vm-app-01 is healthy: 1 alert(s) could not be classified", "the state is neither Fired nor Resolved")]
    [InlineData("Unknown", "Other", "AfterSnapshot", "Healthy", "excluded", "No availability or operations problem found with vm-app-01: it exists", "Left out of these counts: 1 started after the time of this check (2026-12-06 12:00:00).")]
    [InlineData("Unknown", "Other", "TimeUnknown", "NoIssueFound (partial coverage)", "Uncertain", "Can't yet tell whether vm-app-01 is healthy: 1 alert(s) could not be classified", "the state is neither Fired nor Resolved")]
    public void AlertKindStateAndTimeDecideTheVerdictTheFirstSentenceAndTheJson(string kind, string state, string timing,
        string verdict, string placed, string answerStart, string answerHas)
    {
        var fields = kind switch
        {
            "ActivityLog" => "\"monitorService\":\"Activity Log - Administrative\",\"signalType\":\"Activity Log\"",
            "Other" => "\"monitorService\":\"Platform\",\"signalType\":\"Metric\"",
            "Unknown" => "",
            _ => throw new ArgumentException(kind)
        };
        var started = timing switch
        {
            "InPeriod" => "2026-12-05T03:00:00Z",
            "BeforePeriod" => "2026-11-10T03:00:00Z",
            "AfterSnapshot" => "2026-12-06T04:00:01Z",
            "TimeUnknown" => null,
            _ => throw new ArgumentException(timing)
        };
        var condition = state == "Other" ? "Acknowledged" : state;
        var alert = "{\"name\":\"al-1\",\"severity\":\"Sev3\",\"monitorCondition\":\"" + condition + "\"" +
            (fields.Length == 0 ? "" : "," + fields) + (started is null ? "" : $",\"startedAt\":\"{started}\"") + "}";
        var report = ResourceCheck.Evaluate(Check(alerts: $"[{alert}]"), false);
        var details = (CheckDetails)report.Details!;

        Assert.Equal(verdict, report.Verdict);
        Assert.NotEqual("Degraded", report.Verdict);
        Assert.StartsWith(answerStart, report.Answer);
        Assert.Contains(answerHas, report.Answer);

        var excluded = placed == "excluded";
        var record = Assert.Single(excluded ? details.AlertsExcluded : details.Alerts);
        Assert.Empty(excluded ? details.Alerts : details.AlertsExcluded);
        Assert.Equal(timing, record.Timing);
        if (!excluded)
            Assert.Equal(placed, record.Class);
        Assert.Equal((placed == "FiredUnconfirmed" ? 1 : 0, placed == "Resolved" ? 1 : 0, placed == "Uncertain" ? 1 : 0, placed == "FiredWithoutState" ? 1 : 0),
            (details.AlertsFiredUnconfirmed, details.AlertsResolved, details.AlertsUncertain, details.AlertsFiredWithoutState));

        var json = Render(report, json: true);
        Assert.Contains($"\"verdict\":\"{verdict}\"", json);
        Assert.Contains($"\"class\":\"{record.Class}\",\"timing\":\"{timing}\"", json);
        Assert.Contains(excluded ? "\"alerts\":[]" : "\"alertsExcluded\":[]", json);
        Assert.Contains($"\"alertsFiredUnconfirmed\":{(placed == "FiredUnconfirmed" ? 1 : 0)}", json);

        // The same alert with a source that could not be read: a Fired alert stays a finding and the verdict never
        // starts with NoIssueFound; a row with nothing found becomes "partial coverage" and is never Healthy.
        var gap = ResourceCheck.Evaluate(Check(activity: null, alerts: $"[{alert}]"), false);
        Assert.Equal(verdict == "AvailableWithFindings" ? "FindingsFound (partial coverage)" : "NoIssueFound (partial coverage)", gap.Verdict);
        if (placed == "FiredUnconfirmed")
        {
            Assert.StartsWith("Can't yet tell whether vm-app-01 is healthy: findings were recorded, and not everything is known. Findings: 1 alert(s) are marked Fired, " + (timing == "TimeUnknown" ? "none with a start time" : "the latest al-1 (severity Sev3) started at"), gap.Answer);
            Assert.DoesNotContain("NoIssueFound", verdict + gap.Verdict);
            Assert.Contains("\"verdict\":\"FindingsFound (partial coverage)\"", Render(gap, json: true));
        }

        // The sentence a skill may repeat is printed only when nothing counted contradicts it.
        var text = Render(report);
        Assert.Equal(placed is not ("FiredUnconfirmed" or "Uncertain"), report.Conclusion.Any(c => c.Contains("No alert marked Fired can be read as the current state.")));
        Assert.Equal(placed == "FiredUnconfirmed", report.Conclusion.Any(c => c.Contains("Whether the 1 alert(s) marked Fired still hold is not confirmed; check Alerts in the Azure portal.")));
        Assert.DoesNotContain("keeps state", text);
        Assert.DoesNotContain("still marked Fired by", text);
        Assert.DoesNotContain("none started in the last", text);
    }

    [Fact]
    public async Task EverySourceOfCheckUsesTheOneSnapshotTimeTakenBeforeTheFirstRead()
    {
        var azure = new FakeReader();
        azure.Graph["resource-by-id"] = VmRow;
        await Run(azure, "check", VmId);
        // Now is 2026-12-06T04:00:00Z. The Activity Log and the change records end there, and alerts start 7d before it.
        Assert.Contains(azure.ArmRequests, r => Uri.UnescapeDataString(r.Path).Contains("eventTimestamp le '2026-12-06T04:00:00"));
        Assert.Contains("2026-12-06T04:00:00", azure.Queries.Single(q => q.Name == "check-changes").Text);
        Assert.Contains("2026-11-29T04:00:00", azure.Queries.Single(q => q.Name == "check-alerts").Text);
    }

    [Fact]
    public void AnAlertLeftOutDoesNotHideAFiredAlertThatIsCounted()
    {
        string Metric(string name, string started) => $$"""{"name":"{{name}}","severity":"Sev1","monitorCondition":"Fired","signalType":"Metric","monitorService":"Platform","startedAt":"{{started}}"}""";
        var report = ResourceCheck.Evaluate(Check(alerts: $"[{Metric("older", "2026-11-10T03:00:00Z")},{Metric("newer", "2026-12-05T03:00:00Z")},{Metric("later", "2026-12-06T04:00:01Z")}]"), false);
        Assert.Equal("AvailableWithFindings", report.Verdict);
        // The first sentence gives the count, and the severity and start time of the latest one that is counted.
        Assert.StartsWith("vm-app-01 is Available when read, but: 2 alert(s) are marked Fired, the latest newer (severity Sev1) started at 2026-12-05 11:00:00; whether the condition still holds is not confirmed", report.Answer);
        Assert.Contains("Left out of these counts: 1 started after the time of this check", report.Answer);
        Assert.DoesNotContain(report.Conclusion, c => c.Contains("No alert marked Fired can be read as the current state."));
        Assert.Equal("later", Assert.Single(((CheckDetails)report.Details!).AlertsExcluded).Name);
    }

    [Fact]
    public void AFiredAlertNeverChangesAVerdictThatComesFromTheCurrentState()
    {
        const string metric = """[{"name":"cpu","severity":"Sev2","monitorCondition":"Fired","signalType":"Metric","monitorService":"Platform","startedAt":"2026-12-05T03:00:00Z"}]""";
        // Degraded comes from Resource Health alone; the alert is added to the same sentence as a finding.
        var degraded = ResourceCheck.Evaluate(Check(health: Health("Degraded"), alerts: metric), false);
        Assert.Equal("Degraded", degraded.Verdict);
        Assert.StartsWith("vm-app-01 is degraded: Resource Health reported Degraded since 2026-12-06 09:00:00 when it was read", degraded.Answer);
        Assert.Contains("1 alert(s) are marked Fired", degraded.Answer);
        // With a gap as well, the alert is still named first and the resource is not called available.
        var partial = ResourceCheck.Evaluate(Check(activity: null, alerts: metric), false);
        Assert.Equal("FindingsFound (partial coverage)", partial.Verdict);
        Assert.StartsWith("Can't yet tell whether vm-app-01 is healthy: findings were recorded, and not everything is known. Findings: 1 alert(s) are marked Fired", partial.Answer);
    }

    [Fact]
    public void ConnInconclusiveUsesTheSameScopeWordsAsAllowAndPointsToTheJson()
    {
        var reverse = ConnEvaluator.Evaluate(Evidence([Leg("conn-fw-network", FwRow("Deny", 1, "reverse"))]) with { Protocol = "TCP" }, false);
        Assert.Contains("returned no Allow or Deny record that matches this question's direction, protocol (TCP), time range and scope in the last", reverse.Answer);
        Assert.Contains("1 Deny row group(s) were also returned", reverse.Answer);
        Assert.Contains("See Basis or the full JSON output (--json).", reverse.Answer);
        Assert.DoesNotContain("listed under Basis", Render(reverse));
        var none = ConnEvaluator.Evaluate(Evidence([Leg("conn-fw-network")]), false);
        Assert.Contains("returned no Allow or Deny record that matches this question's direction, time range and scope in the last", none.Answer);
    }
}
