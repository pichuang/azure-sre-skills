// Regression tests from the fifth cross-vendor review. The VerifyR4* tests are the reviewer's counterexamples;
// three failed against the code that was reviewed. One is adapted, as its comment says.
using System.Text.Json;

namespace AzOps.Tests;

public partial class TriageTests
{
    private const string R4Mixed = """
        [
          {"name":"fired1","severity":"Sev1","monitorCondition":"Fired","signalType":"Metric","startedAt":"2026-12-05T03:00:00Z"},
          {"name":"excluded1","monitorCondition":"Fired","signalType":"Activity Log","startedAt":"2026-11-10T03:00:00Z"},
          {"name":"excluded2","monitorCondition":"Fired","signalType":"Metric","startedAt":"2026-12-06T04:00:01Z"},
          {"name":"resolved1","monitorCondition":"Resolved","signalType":"Metric","startedAt":"2026-12-05T05:00:00Z"}
        ]
        """;

    [Theory]
    [InlineData(false, false, "AvailableWithFindings")]
    [InlineData(true, false, "AvailableWithFindings")]
    [InlineData(false, true, "FindingsFound (partial coverage)")]
    [InlineData(true, true, "FindingsFound (partial coverage)")]
    public void VerifyR4MixedOutput(bool failed, bool gap, string verdict)
    {
        var report = ResourceCheck.Evaluate(Check(alerts: R4Mixed,
            activity: failed ? WithOperationId(Activity("Failed"), "op-1") : "[]",
            healthOutcome: gap ? new(SourceWords.QueryFailed, null, "HTTP 409") : null), false);
        using var doc = JsonDocument.Parse(Render(report, json: true));
        var root = doc.RootElement;
        var d = root.GetProperty("details");
        Assert.Equal(verdict, report.Verdict);
        Assert.Equal(verdict, root.GetProperty("verdict").GetString());
        Assert.Contains("1 alert(s) are marked Fired, the latest fired1", report.Answer);
        Assert.Contains("whether the condition still holds is not confirmed", report.Answer);
        Assert.DoesNotContain("No alert marked Fired can be read as the current state.", Render(report));
        Assert.Contains(report.Conclusion, c => c.Contains("1 resolved") && c.Contains("Left out of these counts"));
        Assert.Equal(1, d.GetProperty("alertsFiredUnconfirmed").GetInt32());
        Assert.Equal(1, d.GetProperty("alertsResolved").GetInt32());
        Assert.Equal(2, d.GetProperty("alertsExcluded").GetArrayLength());
        Assert.Equal(failed ? 1 : 0, d.GetProperty("failedOperations").GetInt32());
        Assert.Equal(failed, report.Answer.Contains("operation(s) failed"));
        Assert.Equal(gap, report.Answer.Contains("Resource Health could not be read"));
        Assert.False(d.TryGetProperty("alertsStillFired", out _));
    }

    [Theory]
    [InlineData("reverse", "TCP", true)]
    [InlineData("forward", "UDP", true)]
    [InlineData(null, null, false)]
    public void VerifyR4InconclusiveText(string? direction, string? protocol, bool extra)
    {
        var row = FwRow("Deny", 1, direction ?? "forward");
        row["Protocol"] = protocol;
        var report = ConnEvaluator.Evaluate(Evidence([Leg("conn-fw-network", extra ? [row] : [])]) with { Protocol = "TCP" }, false);
        Assert.Equal("Inconclusive", report.Verdict);
        Assert.Contains("returned no Allow or Deny record that matches this question's direction, protocol (TCP), time range and scope", report.Answer);
        Assert.Equal(extra, report.Answer.Contains("1 Deny row group(s) were also returned"));
    }

    [Fact]
    public void VerifyR4CurrentHealthThatStartedAfterTheCutOffStillDecidesTheVerdict()
    {
        var report = ResourceCheck.Evaluate(Check(health: Health("Degraded", "2026-12-06T04:00:01Z"), alerts: R4Mixed), false);
        var details = (CheckDetails)report.Details!;
        // Adapted by the coordinator's ruling: the current status is the state when it was read, so it still decides
        // the verdict. It is period data only for the count of status records, which stops at the cut-off time.
        Assert.Equal("Degraded", report.Verdict);
        Assert.Empty(details.HealthEvents);
        // Changed after the lab retest: a time at or after the read is the time of the read, so it is not given as "since".
        Assert.StartsWith("vm-app-01 is degraded: Resource Health reported Degraded when it was read (read at 2026-12-06 12:00:01)", report.Answer);
        Assert.Contains(report.Conclusion, c => c.StartsWith("Resource Health when read: Degraded, reason type Unplanned.", StringComparison.Ordinal) &&
            c.Contains("The time Resource Health gives, 2026-12-06 12:00:01, is the time of the read (the cut-off time of this check is 2026-12-06 12:00:00), so it is not a start time") &&
            c.Contains("0 status record(s) started in the last 24h, up to 2026-12-06 12:00:00."));
        Assert.Equal("2026-12-06 12:00:01", details.HealthNow!.OccurredAt);
    }

    [Fact]
    public void VerifyR4UnconfirmedAlertAloneWithGapIsNotARecordedProblem()
    {
        var report = ResourceCheck.Evaluate(Check(activity: null, alerts: R4Mixed), false);
        Assert.Equal("FindingsFound (partial coverage)", report.Verdict);
        Assert.DoesNotContain("Problems were recorded", report.Answer);
    }

    [Fact]
    public void VerifyR4UntimedFiredPreventsClaimingWhichAlertWasLatest()
    {
        const string alerts = """
            [
              {"name":"untimed","monitorCondition":"Fired","signalType":"Metric"},
              {"name":"timed","monitorCondition":"Fired","signalType":"Metric","startedAt":"2026-12-05T03:00:00Z"}
            ]
            """;
        var report = ResourceCheck.Evaluate(Check(alerts: alerts), false);
        Assert.Equal("AvailableWithFindings", report.Verdict);
        Assert.DoesNotContain("the latest timed", report.Answer);
    }

    // ---- Added with the fixes ----

    [Fact]
    public void HealthHistoryStopsAtTheCutOffAndAnEarlierCurrentStatusSaysNothingExtra()
    {
        var report = ResourceCheck.Evaluate(Check(health: Health("Available")), false);
        Assert.Single(((CheckDetails)report.Details!).HealthEvents);
        Assert.DoesNotContain("cut-off time", Render(report));
        Assert.Contains(report.Conclusion, c => c.StartsWith("State when read: type", StringComparison.Ordinal));
        Assert.Contains(report.Sources, s => s.Source == "Resource Health" && s.Detail == "State when read Available; 1 status record(s) started in the last 24h, up to 2026-12-06 12:00:00.");
    }

    [Theory]
    [InlineData(2, 0, "2 alert(s) are marked Fired, the latest b (severity Sev1) started at 2026-12-05 11:00:00; whether")]
    [InlineData(2, 1, "3 alert(s) are marked Fired; among the 2 with a start time, the latest is b (severity Sev1), started at 2026-12-05 11:00:00, and 1 have no start time and can't be ordered; whether")]
    [InlineData(0, 2, "2 alert(s) are marked Fired, none with a start time, so which one is the latest is not known; whether")]
    public void TheLatestFiredAlertIsNamedOnlyAmongThoseWithAStartTime(int timed, int untimed, string expected)
    {
        string Alert(string name, string? at) => $$"""{"name":"{{name}}","severity":"Sev1","monitorCondition":"Fired","signalType":"Metric"{{(at is null ? "" : $",\"startedAt\":\"{at}\"")}}}""";
        var alerts = new[] { Alert("a", "2026-12-04T03:00:00Z"), Alert("b", "2026-12-05T03:00:00Z") }.Take(timed)
            .Concat(Enumerable.Range(0, untimed).Select(i => Alert($"u{i}", null)));
        var report = ResourceCheck.Evaluate(Check(alerts: $"[{string.Join(',', alerts)}]"), false);
        Assert.StartsWith("vm-app-01 is Available when read, but: " + expected, report.Answer);
        Assert.Equal(timed + untimed, ((CheckDetails)report.Details!).AlertsFiredUnconfirmed);
        if (untimed > 0)
            Assert.DoesNotContain("the latest u", report.Answer);
    }

    [Fact]
    public void TheFirstSentenceListsFailedOperationsThenAlerts()
    {
        var report = ResourceCheck.Evaluate(Check(activity: WithOperationId(Activity("Failed"), "op-1"), alerts: R4Mixed), false);
        Assert.StartsWith("vm-app-01 is Available when read, but: 1 operation(s) failed in the last 7d", report.Answer);
        Assert.True(report.Answer.IndexOf("operation(s) failed", StringComparison.Ordinal) < report.Answer.IndexOf("alert(s) are marked Fired", StringComparison.Ordinal));
        var gap = ResourceCheck.Evaluate(Check(activity: WithOperationId(Activity("Failed"), "op-1"), alerts: R4Mixed,
            healthOutcome: new(SourceWords.QueryFailed, null, "HTTP 409")), false);
        Assert.StartsWith("Can't yet tell whether vm-app-01 is healthy: findings were recorded, and not everything is known. Findings: 1 operation(s) failed in the last 7d", gap.Answer);
        Assert.True(gap.Answer.IndexOf("alert(s) are marked Fired", StringComparison.Ordinal) < gap.Answer.IndexOf("Resource Health could not be read", StringComparison.Ordinal));
    }
}
