using System.Text.Json;

namespace AzOps.Tests;

// Regression tests from the second cross-vendor review. The thirteen R2* tests are the reviewer's
// counterexamples; each failed against the code that was reviewed. Two are adapted, as their comments say.
public partial class TriageTests
{
    private const string OtherSub = "00000000-0000-0000-0000-000000000002";
    private const string FlowLog = $"{Rg}/providers/Microsoft.Network/networkWatchers/nw/flowLogs/fl-nic-a";
    private static FlowLogInfo[] FlowLogForNicA => [new(FlowLog, true, NicA, true, Workspace)];

    private static Dictionary<string, object?> FlowRow(long denied = 1, long allowed = 0, string protocol = "T") => new()
    {
        ["Direction"] = "forward", ["DestPort"] = 443, ["L4Protocol"] = protocol, ["CapturedAt"] = NicA.ToLowerInvariant(),
        ["FlowLogResourceId"] = FlowLog.ToLowerInvariant(), ["InWindow"] = true, ["allowed"] = allowed, ["denied"] = denied,
        ["firstSeen"] = Now.AddHours(-2), ["lastSeen"] = Now.AddHours(-1)
    };

    // ---- The reviewer's counterexamples ----

    [Fact]
    public void R2PartialCoverage()
    {
        var coverage = new LogLeg(Workspace, "conn-table-coverage", new(SourceWords.Queried, new LogRows([], true), null));
        var report = ConnEvaluator.Evaluate(Evidence([coverage, Leg("conn-fw-network")]), false);
        Assert.Equal((TriageReport.Partial, 1), (report.Status, report.ExitCode));
        Assert.Contains(report.Sources, s => s.Status == SourceWords.QueryFailed && s.Source.EndsWith("(which tables have rows)", StringComparison.Ordinal));
        // Its empty result is not used to say anything about the table.
        Assert.DoesNotContain(report.Sources, s => s.Detail.Contains("holds no rows"));
        Assert.Contains(report.Sources, s => s.Detail.Contains("Whether the table receives rows could not be checked."));
    }

    [Fact]
    public void R2ForeignNat()
    {
        var row = FwRow("Deny", 3);
        row["ResourceId"] = Firewall + "-unrelated";
        Assert.Equal("RoutesMatch", Details(ConnEvaluator.Evaluate(Evidence([Leg("conn-fw-nat", row)]), false)).Routes);
    }

    [Fact]
    public void R2ReturnNat()
    {
        var report = ConnEvaluator.Evaluate(Evidence(srcRoute: RouteJson("10.0.0.0/16", "VirtualAppliance", "10.0.0.4"),
            dstRoute: RouteJson("10.0.0.0/16", "None")), false);
        Assert.DoesNotContain("replies would be dropped now", report.Answer);
        Assert.Contains("if replies go back to the original address 10.0.1.4, they would be dropped now", report.Answer);
        Assert.Contains("this is not a finding that replies are dropped", report.Answer);
    }

    [Fact]
    public void R2MissingOp()
    {
        var failed = Activity("Failed");
        var succeeded = Activity("Succeeded").Replace("03:00", "04:00");
        var report = ResourceCheck.Evaluate(Check(activity: failed[..^1] + "," + succeeded[1..]), false);
        var details = (CheckDetails)report.Details!;
        // Neither event has an operation ID, so both are counted as events and none as an operation.
        Assert.Equal((0, 0, 2, 1), (details.ActivityOperations, details.FailedOperations, details.ActivityEventsWithoutOperationId, details.FailedEventsWithoutOperationId));
        // The success is not swallowed, and its time and caller are those of that one event.
        Assert.Contains(report.Basis, c => c.Contains("1 succeeded, 1 failed"));
        Assert.Contains(report.Conclusion, c =>
            c.Contains("Latest write or delete with an Activity Log record: Microsoft.Compute/virtualMachines/write by 00000000-0000-0000-0000-0000000000bb at 2026-12-05 12:00:00, status Succeeded."));
    }

    [Fact]
    public void R2FailureAndGap()
    {
        var report = ResourceCheck.Evaluate(Check(activity: Activity("Failed"), healthOutcome: new(SourceWords.QueryFailed, null, "HTTP 409")), false);
        Assert.DoesNotContain("No availability or operations problem found", report.Answer);
        Assert.Equal("FindingsFound (partial coverage)", report.Verdict);
        Assert.True(report.Answer.IndexOf("1 operation(s) failed", StringComparison.Ordinal) < report.Answer.IndexOf("Resource Health could not be read", StringComparison.Ordinal));
        Assert.DoesNotContain("Available", report.Answer);
    }

    [Fact]
    public void R2StaleAlert()
    {
        var report = ResourceCheck.Evaluate(Check(alerts: """[{"monitorCondition":"Fired","monitorService":"Activity Log","startedAt":"2026-11-10T03:00:00Z"}]"""), false);
        Assert.NotEqual("Degraded", report.Verdict);
        Assert.Equal(0, ((CheckDetails)report.Details!).AlertsFiredUnconfirmed);
        Assert.Contains(report.Unknown, u => u.StartsWith("1 alert(s) from a rule that keeps no state fired before the period", StringComparison.Ordinal));
    }

    [Fact]
    public void R2UnknownScope()
    {
        var (_, issue) = NameResolver.Decide("vm", new GraphFirstPage([], 0, false, true), 10001);
        Assert.Contains("incomplete", issue!.Message);
        Assert.DoesNotContain("10001", issue.Message);
        Assert.Equal((NameResolver.NotFound, "ScopeIncomplete"), (issue.Code, issue.Reason));
    }

    [Fact]
    public async Task R2WrongSub()
    {
        var azure = new FakeReader();
        azure.Graph["conn-endpoint-ips"] = $$"""[{"nic":"{{NicA}}","ip":"10.0.1.4"}]""";
        var (report, _) = await Run(azure, "conn", NicA, "10.0.2.5", "--sub", OtherSub);
        Assert.Empty(azure.ArmRequests);
        // Refused before anything is read at all.
        Assert.Empty(azure.Calls);
        Assert.Equal((TriageReport.NeedsInput, 2, "SubscriptionConflict"), (report.Status, report.ExitCode, report.Issue!.Reason));
    }

    [Fact]
    public void R2ForeignFlow()
    {
        var row = FlowRow();
        row["CapturedAt"] = NicA;
        row["FlowLogResourceId"] = $"/subscriptions/{OtherSub}/resourceGroups/other/providers/Microsoft.Network/networkWatchers/w/flowLogs/f";
        var report = ConnEvaluator.Evaluate(Evidence([Leg("conn-nta-flows", row)]) with { SelectedSubscription = Sub }, false);
        Assert.Equal("Inconclusive", report.Verdict);
        Assert.Contains(report.Basis, b => b.StartsWith("[does not decide: not tied to a firewall or NIC in scope]", StringComparison.Ordinal));
    }

    // Adapted. The probe called ArmRead.Get on a Run Command child path and expected no exception. The guard in
    // ArmRead stays, because it is what keeps the read surface away from Run Command; the fix is that check
    // refuses such an ID with a usage error before it reads anything, so the guard is never reached.
    [Fact]
    public async Task R2ResourceIdAction()
    {
        var azure = new FakeReader();
        var error = await Assert.ThrowsAsync<UsageException>(() => Run(azure, "check", VmId + "/runCommands/example"));
        Assert.Contains("does not read Run Command child resources", error.Message);
        Assert.Empty(azure.Calls);
        Assert.Throws<InvalidOperationException>(() => ArmRead.Get(VmId + "/runCommands/example/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview"));
    }

    [Fact]
    public void R2Skipped()
    {
        var report = ConnEvaluator.Evaluate(Evidence() with { Skipped = [new SourceStatus("Workspace", SourceWords.NotEvaluated, "More than five")] }, false);
        Assert.Equal((TriageReport.Partial, 1), (report.Status, report.ExitCode));
    }

    // Adapted. The probe expected Partial when Resource Health returns no current status. The request did finish,
    // so the status stays Complete (the reviewer accepts this when the meaning is spelled out). The output now
    // says what Complete means, and the verdict and first sentence carry the gap.
    [Fact]
    public void R2MissingCurrentStatus()
    {
        var report = ResourceCheck.Evaluate(Check(health: "[]"), false);
        Assert.Equal((TriageReport.Complete, "NoIssueFound (partial coverage)"), (report.Status, report.Verdict));
        Assert.StartsWith("Can't yet tell whether vm-app-01 is healthy: Resource Health returned no current status", report.Answer);
        Assert.Contains("COMPLETE: every planned read finished. That describes the run, not the result; read the conclusion.", Render(report));
        Assert.Contains("Complete means every planned read finished. It does not mean healthy or not blocked.", TriageArgs.Help);
    }

    [Fact]
    public void R2EqualRoute()
    {
        var a = RouteJson("10.0.0.0/16", "VirtualAppliance", "10.0.0.4");
        var b = RouteJson("10.0.0.0/16", "VirtualAppliance", "10.0.0.5");
        var report = ConnEvaluator.Evaluate(Evidence(srcRoute: a + "," + b, dstRoute: a), false);
        Assert.Equal(("Unknown", "ambiguous"), (Details(report).Routes, Details(report).ForwardRoute.Hop));
        // The same route listed twice is not a conflict.
        Assert.Equal("SuspectedMatch", Details(ConnEvaluator.Evaluate(Evidence(srcRoute: a + "," + a, dstRoute: a), false)).Routes);
    }

    // ---- Added with the fixes ----

    [Theory]
    [InlineData("check")]
    [InlineData("run")]
    public async Task ASubThatDisagreesWithTheResourceIdIsRefusedBeforeAnyReadInEveryCommand(string command)
    {
        var azure = new FakeReader();
        var target = command == "run" ? Rg : VmId;
        var (report, _) = await Run(azure, [.. ArgsFor(command, target), "--sub", OtherSub]);
        Assert.Empty(azure.Calls);
        Assert.Equal((2, "SubscriptionConflict"), (report.ExitCode, report.Issue!.Reason));
        Assert.DoesNotContain(OtherSub, Render(report));
    }

    [Fact]
    public async Task ConnWithSubAsksResourceGraphForThatSubscriptionOnlyAndIgnoresANicFromAnother()
    {
        // A name with --sub: the name search and the address lookup both go to that subscription only.
        var azure = new FakeReader { Page = PageOf(Candidate("exact", "vm-app-01")) };
        // The lookup answers with a NIC from another subscription: it is not used.
        azure.Graph["conn-endpoint-ips"] = $$"""[{"ip":"10.0.1.4","nic":"{{NicA.Replace(Sub, OtherSub)}}","vm":"{{VmId}}","subnet":""}]""";
        var error = await Assert.ThrowsAsync<UsageException>(() => Run(azure, "conn", "vm-app-01", "10.0.2.5", "443", "--sub", Sub));
        Assert.Contains("No private IPv4 address was found", error.Message);
        Assert.Equal([Sub], azure.ScopeOf("resolve-name"));
        Assert.Equal([Sub], azure.ScopeOf("conn-endpoint-ips"));
        Assert.Empty(azure.ArmRequests);

        // Two addresses with --sub: the NIC lookup goes to that subscription, and a NIC from another one is not used.
        var byAddress = new FakeReader();
        byAddress.Graph["conn-endpoints"] = $$"""[{"entry":"nic","ip":"10.0.1.4","id":"{{NicA.Replace(Sub, OtherSub)}}","subscriptionId":"{{OtherSub}}"}]""";
        var (report, _) = await Run(byAddress, "conn", "10.0.1.4", "10.0.2.5", "443", "--sub", Sub);
        Assert.Equal([Sub], byAddress.ScopeOf("conn-endpoints"));
        Assert.Null(((ConnDetails)report.Details!).Source.NicId);
        Assert.Empty(byAddress.ArmRequests);
    }

    [Fact]
    public async Task ConnWithoutSubAsksForAnEndpointIdInItsOwnSubscriptionOnly()
    {
        // No --sub: the subscription comes from the resource ID, and the name search is not run at all.
        var azure = new FakeReader();
        azure.Graph["conn-endpoint-ips"] = $$"""[{"ip":"10.0.1.4","nic":"{{NicA.Replace(Sub, OtherSub)}}","vm":"","subnet":""}]""";
        await Assert.ThrowsAsync<UsageException>(() => Run(azure, "conn", NicA, "10.0.2.5", "443"));
        Assert.Equal([Sub], azure.ScopeOf("conn-endpoint-ips"));
        Assert.DoesNotContain(azure.Scopes, s => s.Query == "resolve-name");
        // Without --sub the address lookup covers every subscription the sign-in can read.
        var byAddress = new FakeReader();
        await Run(byAddress, "conn", "10.0.1.4", "10.0.2.5", "443");
        Assert.Empty(byAddress.ScopeOf("conn-endpoints"));
    }

    [Fact]
    public void ConnFlowRecordDecidesOnlyWithAFlowLogThatTargetsTheNic()
    {
        var decided = ConnEvaluator.Evaluate(Evidence([Leg("conn-nta-flows", FlowRow())], flowLogs: FlowLogForNicA), false);
        Assert.Equal("DenyObserved", decided.Verdict);
        // The same flow log aimed at another resource: the record is listed for reference.
        var elsewhere = ConnEvaluator.Evaluate(Evidence([Leg("conn-nta-flows", FlowRow())],
            flowLogs: [new(FlowLog, true, NicB + "-other", true, Workspace)]), false);
        Assert.Equal("Inconclusive", elsewhere.Verdict);
        // A flow log in another subscription than --sub.
        var foreign = ConnEvaluator.Evaluate(Evidence([Leg("conn-nta-flows", FlowRow())], flowLogs: FlowLogForNicA) with { SelectedSubscription = OtherSub }, false);
        Assert.Equal("Inconclusive", foreign.Verdict);
    }

    [Fact]
    public void ConnFirewallRecordIsTiedToTheFirewallAndNotToANicOrPath()
    {
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network", FwRow("Deny", 4))]), false);
        Assert.Contains("A firewall record shows that this firewall saw this pair of addresses. Without topology evidence it does not show that the traffic came from this NIC or took this path", report.Answer);
        Assert.DoesNotContain("this path in the last", report.Answer);
    }

    [Fact]
    public void ConnWithANamedProtocolAnswersOnlyFromRecordsOfThatProtocol()
    {
        var udp = FwRow("Deny", 2);
        udp["Protocol"] = "UDP";
        var onlyUdp = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network", udp)]) with { Protocol = "TCP" }, false);
        Assert.Equal("Inconclusive", onlyUdp.Verdict);
        Assert.StartsWith("Can't tell whether 10.0.1.4 -> 10.0.2.5, destination port 443, protocol TCP was blocked", onlyUdp.Answer);
        Assert.Contains("returned no Allow or Deny record that matches this question's direction, protocol (TCP), time range and scope in the last", onlyUdp.Answer);
        Assert.DoesNotContain("Yes", onlyUdp.Answer);
        Assert.Contains(onlyUdp.Basis, b => b.StartsWith("[does not decide: another protocol than the one asked, or none recorded]", StringComparison.Ordinal));

        var both = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network", udp, FwRow("Allow", 5))]) with { Protocol = "TCP" }, false);
        Assert.Equal("AllowObserved", both.Verdict);
        var asked = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network", udp)]) with { Protocol = "UDP" }, false);
        Assert.Equal("DenyObserved", asked.Verdict);
        // The NSG check is TCP only, so it says nothing about another protocol.
        Assert.Equal(("NotEvaluated", "Unknown"), (Details(asked).SourceOutboundNsg.Result, Details(asked).Current));
        // A flow record uses T and U.
        var flow = ConnEvaluator.Evaluate(Evidence([Leg("conn-nta-flows", FlowRow(protocol: "U"))], flowLogs: FlowLogForNicA) with { Protocol = "TCP" }, false);
        Assert.Equal("Inconclusive", flow.Verdict);
    }

    [Fact]
    public async Task ConnTakesTheProtocolAsAnOptionAndRefusesAnyOther()
    {
        var (report, _) = await Run(new FakeReader(), "conn", "10.0.1.4", "10.0.2.5", "443", "--proto", "udp");
        Assert.Contains("protocol UDP", report.Answer);
        await Assert.ThrowsAsync<UsageException>(() => Run(new FakeReader(), "conn", "10.0.1.4", "10.0.2.5", "--proto", "gre"));
        await Assert.ThrowsAsync<UsageException>(() => Run(new FakeReader(), "check", VmId, "--proto", "tcp"));
    }

    [Fact]
    public void ConnReturnDropIsAFactOnlyWhenTranslationIsRuledOut()
    {
        var direct = ConnEvaluator.Evaluate(Evidence(dstRoute: RouteJson("10.0.0.0/16", "None")), false);
        Assert.Contains("Separately, replies would be dropped now", direct.Answer);
        var nat = FwRow("DNAT", 2);
        nat["TranslatedIp"] = "10.0.3.9";
        var translated = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-nat", nat)], dstRoute: RouteJson("10.0.0.0/16", "None")), false);
        Assert.DoesNotContain("replies would be dropped now", translated.Answer);
        Assert.Contains("if replies go back to the original address", translated.Answer);
    }

    [Fact]
    public void ConnLegacyLogsChangeTheRoutesOnlyWhenAHopFirewallWritesThem()
    {
        var via = RouteJson("0.0.0.0/0", "VirtualAppliance", "10.0.0.4");
        var legacy = Leg("conn-fw-legacy");
        // The hop firewall logs in the resource-specific format; the legacy rows come from another firewall's setting.
        Assert.Equal("SuspectedMatch", Details(ConnEvaluator.Evaluate(Evidence([legacy], srcRoute: via, dstRoute: via), false)).Routes);
        var legacyFirewall = new FirewallInfo(Firewall, ["10.0.0.4"], new(SourceWords.Queried, [new("to-law", Workspace, false, ["AzureFirewallNetworkRule"])], null));
        Assert.Equal("Unknown", Details(ConnEvaluator.Evaluate(Evidence([legacy], srcRoute: via, dstRoute: via, firewalls: [legacyFirewall]), false)).Routes);
    }

    [Fact]
    public void ConnOtherRowsInATrafficAnalyticsTableDoNotShowThatTheseNicsAreLogged()
    {
        var coverage = Leg("conn-table-coverage", new Dictionary<string, object?> { ["TableName"] = "NTANetAnalytics", ["ResourceId"] = "", ["hits"] = 900L });
        var report = ConnEvaluator.Evaluate(Evidence([coverage, Leg("conn-nta-flows")], flowLogs: FlowLogForNicA), false);
        Assert.Contains(report.Sources, s => s.Detail.Contains("900 other rows") && s.Detail.Contains("do not show that these NICs are being logged"));
        Assert.DoesNotContain(report.Sources, s => s.Detail.Contains("log is arriving"));
        Assert.Contains(report.Unknown, u => u.Contains("Traffic Analytics flow log") && u.Contains("is not shown to record these addresses"));
    }

    [Fact]
    public void ConnNoteAboutAPublicAddressIsNotAGapButASkippedSourceIs()
    {
        var note = new SourceStatus("Traffic Analytics", SourceWords.NotEvaluated, "One address is public.");
        var report = ConnEvaluator.Evaluate(Evidence() with { Notes = [note] }, false);
        Assert.Equal((TriageReport.Complete, 0), (report.Status, report.ExitCode));
        Assert.Contains(note, report.Sources);
    }

    [Fact]
    public async Task ConnSaysWhenResourceGraphCouldNotCoverEverySubscription()
    {
        var azure = new FakeReader { GraphScopeLimited = true };
        var (report, _) = await Run(azure, "conn", "10.0.1.4", "10.0.2.5", "443");
        Assert.Equal((TriageReport.Partial, 1), (report.Status, report.ExitCode));
        Assert.Contains(report.Sources, s => s.Source == "Resource Graph (NICs, firewalls, flow logs)" && s.Detail.Contains("some subscriptions were not found"));
    }

    [Fact]
    public void A403IsReportedWithTheServiceCodeAndNoGuessAtTheCause()
    {
        var text = Triage.Describe(new Azure.RequestFailedException(403, "MOCK_ONLY body", "InsufficientAccessError", null));
        Assert.Equal("Azure request failed (HTTP 403, InsufficientAccessError).", text);
        var denied = new LogLeg(Workspace, "conn-table-coverage", new(SourceWords.PermissionDenied, null, text));
        var report = ConnEvaluator.Evaluate(Evidence([denied]), false);
        Assert.Contains(report.NextSteps, s => s.Contains("a missing role or a network rule such as Private Link"));
        Assert.DoesNotContain(report.NextSteps, s => s.StartsWith("Ask for the Log Analytics Reader role", StringComparison.Ordinal));
    }

    [Fact]
    public void CheckAlertOlderThanTheRetentionIsAStatedGap()
    {
        var report = ResourceCheck.Evaluate(Check() with { AlertWindow = TimeSpan.FromDays(90) }, false);
        Assert.Equal("NoIssueFound (partial coverage)", report.Verdict);
        Assert.Contains("alerts are kept for 30d", report.Answer);
        Assert.Contains(report.Conclusion, c => c.StartsWith("Alerts: none is confirmed to have started in the last 30d.", StringComparison.Ordinal) && c.Contains("nothing is known about alerts before that"));
        Assert.DoesNotContain(report.Conclusion, c => c.Contains("in the last 90d"));
    }

    [Fact]
    public void CheckAlertFromARuleWithoutStateInsideThePeriodIsHistoryAndNotDegraded()
    {
        var report = ResourceCheck.Evaluate(Check(alerts: """[{"name":"vm-deleted","severity":"Sev3","monitorCondition":"Fired","monitorService":"ActivityLog Administrative","startedAt":"2026-12-05T03:00:00Z"}]"""), false);
        Assert.Equal("AvailableWithFindings", report.Verdict);
        Assert.Contains("does not show that the condition still holds", report.Answer);
        Assert.Equal((0, 1), (((CheckDetails)report.Details!).AlertsFiredUnconfirmed, ((CheckDetails)report.Details!).AlertsFiredWithoutState));
    }

    [Fact]
    public void CheckUnhealthyStillNamesWhatWasNotRead()
    {
        var report = ResourceCheck.Evaluate(Check(resource: VmRow.Replace("Succeeded", "Failed"), activity: null), false);
        Assert.Equal("Unhealthy", report.Verdict);
        Assert.True(report.Answer.IndexOf("provisioningState is Failed", StringComparison.Ordinal) < report.Answer.IndexOf("Not everything was read: the Activity Log could not be read", StringComparison.Ordinal));
    }

    [Fact]
    public void NameSearchThatWasIncompleteSaysSoBeforeAPartialMatchToo()
    {
        var page = new GraphFirstPage(FakeReader.Rows($"[{Candidate("partial", "vm-app-01-old")}]"), 1, false, true);
        var (_, issue) = NameResolver.Decide("vm-app", page, 3);
        Assert.Equal("ScopeIncomplete", issue!.Reason);
        Assert.StartsWith("The search was incomplete", issue.Message);
        Assert.Contains("in the part that was searched", issue.Message);
    }

    [Theory]
    [InlineData("--Bearer MOCK_ONLY")]
    [InlineData("-Bearer MOCK_ONLY")]
    [InlineData("--mock=MOCK_ONLY")]
    public void UnknownOptionIsNeverRepeatedInTheError(string option)
    {
        foreach (var command in new[] { "conn", "check", "run" })
        {
            var error = Assert.Throws<UsageException>(() => TriageArgs.Parse([command, "vm", option]));
            Assert.DoesNotContain("MOCK_ONLY", error.Message);
            Assert.DoesNotContain("Bearer", error.Message);
        }
    }

    [Theory]
    [InlineData("-vm")]
    [InlineData("--vm")]
    [InlineData("vm/-child")]
    public void ANameThatLooksLikeAnOptionIsRefused(string name) =>
        Assert.Equal(NameResolver.Invalid, NameResolver.Validate(name, new NameFilter())!.Code);

    [Fact]
    public async Task CapabilityIdIsFixedAndPrintedByItsOwnCommand()
    {
        Assert.Equal("azure-sre-preview-7", TriageArgs.Capability);
        Assert.True(TriageArgs.Handles([TriageArgs.CapabilityCommand]));
        using var writer = new StringWriter();
        Assert.Equal(0, await Triage.RunAsync(["preview-capability"], writer, CancellationToken.None));
        Assert.Equal("azure-sre-preview-7", writer.ToString().Trim());
        await Assert.ThrowsAsync<UsageException>(() => Triage.RunAsync(["preview-capability", "x"], writer, CancellationToken.None));
    }

    [Fact]
    public void RunExitCodeIsTwoOnlyWhenEveryNamedVmIsMissingAndNoResourceGroupWasGiven()
    {
        var named = new Dictionary<string, string> { [VmId] = "resource ID" };
        Assert.Equal(2, RunPreview.Build("hostname", [], named, []).ExitCode);
        Assert.Equal(0, RunPreview.Build("hostname", [], new Dictionary<string, string>(), [Rg]).ExitCode);
        Assert.Equal(0, RunPreview.Build("hostname", FakeReader.Rows("[" + VmTarget("vm-app-01") + "]"), named, []).ExitCode);
    }
}
