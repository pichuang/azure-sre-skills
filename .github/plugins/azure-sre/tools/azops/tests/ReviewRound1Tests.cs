using System.Text.Json;

namespace AzOps.Tests;

// Regression tests from the first cross-vendor review of conn, check and run.
// Each one failed against the code that was reviewed unless its comment says otherwise.
public partial class TriageTests
{
    // ---- check ----

    [Fact]
    public void CheckIsNotHealthyWhenTheCurrentHealthStateIsMissing() =>
        Assert.NotEqual("Healthy", ResourceCheck.Evaluate(Check(health: """[{"name":"current","properties":{}}]"""), false).Verdict);

    [Fact]
    public void CheckIsNotHealthyWhenASourceWasNotReadOrTheTimeLimitPassed() =>
        Assert.NotEqual("Healthy", ResourceCheck.Evaluate(Check() with { Diagnostics = NoNic }, true).Verdict);

    [Fact]
    public void CheckDoesNotSayNoAlertFiredWhenAnAlertResolvedInTheWindow() =>
        Assert.DoesNotContain("no alert fired", ResourceCheck.Evaluate(
            Check(alerts: """[{"name":"cpu-high","monitorCondition":"Resolved","startedAt":"2026-12-06T03:00:00Z"}]"""), false).Answer);

    [Fact]
    public void CheckOutputNeverCarriesTheTextOfAnActivityLogError()
    {
        var report = ResourceCheck.Evaluate(Check(activity: Activity("Failed").Replace("example failure", "Bearer MOCK_ONLY")), false);
        Assert.DoesNotContain("Bearer MOCK_ONLY", Render(report, json: true));
        Assert.DoesNotContain("Bearer MOCK_ONLY", Render(report));
        Assert.Contains("Conflict", Render(report));
    }

    [Fact]
    public void CheckKeepsAFailedOperationBesideASuccessWithTheSameCorrelationId()
    {
        var failed = Activity("Failed").Replace("\"c1\"", "\"c1\",\"operationId\":\"a\"");
        var succeeded = Activity("Succeeded").Replace("\"c1\"", "\"c1\",\"operationId\":\"b\"").Replace("03:00", "04:00");
        var report = ResourceCheck.Evaluate(Check(activity: failed[..^1] + "," + succeeded[1..]), false);
        var details = (CheckDetails)report.Details!;
        Assert.Equal((2, 1), (details.ActivityOperations, details.FailedOperations));
        Assert.Contains(report.Basis, b => b.Contains("status Failed") && b.Contains("2026-12-05 11:00:00"));
    }

    [Fact]
    public void CheckAtTheTimeLimitPrintsNoCommandBuiltFromTheInput()
    {
        var report = ResourceCheck.Evaluate(Check() with { HealthWindow = TimeSpan.FromDays(7) }, true);
        Assert.Contains("--timeout 10m", report.NextSteps[0]);
        Assert.Contains("same arguments", report.NextSteps[0]);
        Assert.DoesNotContain(report.NextSteps, s => s.Contains("vm-app-01") || s.Contains("/subscriptions/"));
    }

    // ---- conn ----

    [Fact]
    public void ConnPartialLogResultNeverSaysThatNoBlockWasRecorded()
    {
        var partial = new LogLeg(Workspace, "conn-fw-network", new(SourceWords.Queried, new LogRows([FwRow("Allow", 1)], true), null));
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(), partial]), false);
        Assert.DoesNotContain("No block was recorded", report.Answer);
        Assert.NotEqual(TriageReport.Complete, report.Status);
    }

    [Fact]
    public void ConnSaysInTheFirstBlockThatRepliesWouldBeDropped()
    {
        var report = ConnEvaluator.Evaluate(Evidence(dstRoute: RouteJson("10.0.0.0/16", "None")), false);
        Assert.Contains("next hop None", report.Answer);
        Assert.Contains("replies", report.Answer, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ConnPrintsNoCommandBuiltFromTheInput()
    {
        var evidence = Evidence();
        var hostile = NicA + "$(echo MOCK_ONLY)";
        foreach (var deadline in new[] { true, false })
        {
            var report = ConnEvaluator.Evaluate(evidence with { Source = evidence.Source with { Input = hostile }, Port = -1 }, deadline);
            Assert.DoesNotContain("MOCK_ONLY", Render(report));
            Assert.DoesNotContain(report.NextSteps, s => s.Contains("azops conn /") || s.Contains("azops conn 10."));
        }
    }

    [Fact]
    public void ReadSurfaceAcceptsAVmWhoseNameContainsRuncommand()
    {
        var read = ArmRead.Get(VmId + "-runcommand/providers/Microsoft.ResourceHealth/availabilityStatuses?api-version=2024-02-01");
        Assert.Equal("GET", read.Method);
    }

    [Fact]
    public void ConnDoesNotCountATrafficAnalyticsIntervalThatOnlyTouchesTheWindow()
    {
        var row = new Dictionary<string, object?>
        {
            ["Direction"] = "forward", ["denied"] = 1L, ["CapturedAt"] = NicA.ToLowerInvariant(),
            ["firstSeen"] = Now.AddHours(-25), ["lastSeen"] = Now.AddHours(-24)
        };
        Assert.Equal("Inconclusive", ConnEvaluator.Evaluate(Evidence([Leg("conn-nta-flows", row)]), false).Verdict);
    }

    [Fact]
    public void ConnDoesNotLetAFlowCapturedAtAnotherNicDecideTheAnswer()
    {
        var row = new Dictionary<string, object?>
        {
            ["Direction"] = "forward", ["denied"] = 1L, ["CapturedAt"] = NicA.ToLowerInvariant() + "-other",
            ["firstSeen"] = Now.AddHours(-2), ["lastSeen"] = Now.AddHours(-1)
        };
        var report = ConnEvaluator.Evaluate(Evidence([Leg("conn-nta-flows", row)]), false);
        Assert.Equal("Inconclusive", report.Verdict);
        Assert.Single(Details(report).Observations);
    }

    [Fact]
    public void ConnRoutesAreUnknownWhenARouteHasSeveralNextHops()
    {
        var two = RouteJson("10.0.0.0/16", "VirtualAppliance", "10.0.0.4").Replace("[\"10.0.0.4\"]", "[\"10.0.0.4\",\"10.0.0.5\"]");
        var report = ConnEvaluator.Evaluate(Evidence(srcRoute: two, dstRoute: RouteJson("10.0.0.0/16", "VirtualAppliance", "10.0.0.4")), false);
        Assert.Equal("Unknown", Details(report).Routes);
    }

    [Theory]
    [InlineData("010.0.1.4")]
    [InlineData("10.00.1.4")]
    [InlineData("10.0.1.04")]
    public async Task ConnRejectsAnAddressWithALeadingZero(string source)
    {
        var error = await Assert.ThrowsAsync<UsageException>(() => Run(new FakeReader(), "conn", source, "10.0.2.5"));
        Assert.Contains("leading zero", error.Message);
    }

    // These three passed against the reviewed code and stay as guards.
    [Fact]
    public void NsgDenyAtOneLevelWinsOverAllowAtTheOther()
    {
        var nic = NsgJson("Outbound", "Allow");
        var subnet = NsgJson("Outbound", "Deny", "400-500");
        Assert.Equal("Deny", Details(ConnEvaluator.Evaluate(Evidence(srcNsg: nic[..^1] + "," + subnet[1..]), false)).SourceOutboundNsg.Result);
    }

    [Fact]
    public void NsgRuleWithAnUnexpandedApplicationSecurityGroupIsUnknown()
    {
        var asg = NsgJson("Outbound", "Allow").Replace("\"sourceAddressPrefix\":\"*\"", "\"sourceApplicationSecurityGroups\":[{\"id\":\"asg\"}]");
        Assert.Equal("Unknown", Details(ConnEvaluator.Evaluate(Evidence(srcNsg: asg), false)).SourceOutboundNsg.Result);
    }

    [Fact]
    public void NsgDefaultDenyAllInboundBlocks()
    {
        var deny = NsgJson("Inbound", "Deny", "0-65535", "DenyAllInBound").Replace("Tcp", "All").Replace("200", "65500");
        Assert.Equal("WouldBlock", Details(ConnEvaluator.Evaluate(Evidence(dstNsg: deny), false)).Current);
    }

    // ---- run ----

    [Fact]
    public void RunPreviewDoesNotGuessTheScriptKindWhenAnOsIsNotReported()
    {
        var report = RunPreview.Build("hostname", FakeReader.Rows("[" + VmTarget("a") + "," + VmTarget("b", "") + "]"), new Dictionary<string, string>(), []);
        Assert.Equal("undetermined", ((RunDetails)report.Details!).Script.Kind);
    }

    [Fact]
    public void RunPreviewNeverShowsTheScriptText()
    {
        var report = RunPreview.Build("echo Bearer MOCK_ONLY", FakeReader.Rows("[" + VmTarget("a") + "]"), new Dictionary<string, string>(), []);
        Assert.DoesNotContain("MOCK_ONLY", Render(report));
        Assert.DoesNotContain("MOCK_ONLY", Render(report, json: true));
        Assert.Contains("SHA-256", Render(report));
    }

    [Fact]
    public void RunPreviewDoesNotClaimFailureOrReadinessForAnUnknownPowerState()
    {
        var report = RunPreview.Build("hostname", FakeReader.Rows("[" + VmTarget("a", "Linux", "") + "," + VmTarget("b", "Linux", "PowerState/deallocated") + "]"),
            new Dictionary<string, string>(), []);
        Assert.DoesNotContain(report.Unknown, u => u.Contains("would fail"));
        Assert.DoesNotContain("would run on", report.Answer);
        Assert.Contains("2 VM(s) selected", report.Answer);
    }

    [Fact]
    public async Task RunPreviewOfAnEmptyResourceGroupIsAReportAndExitsZero()
    {
        var (report, _) = await Run(new FakeReader(), "run", Rg, "--script", "hostname");
        Assert.Equal("PreviewOnly", report.Verdict);
        Assert.Equal(0, report.ExitCode);
    }

    // ---- Added with the fixes: attribution, protocol, exit codes, name scope ----

    private const string OtherFirewall = $"{Rg}/providers/Microsoft.Network/azureFirewalls/fw-other";

    private static Dictionary<string, object?> FwRowFrom(string firewall, string action, long hits)
    {
        var row = FwRow(action, hits);
        row["ResourceId"] = firewall.ToLowerInvariant();
        return row;
    }

    [Fact]
    public void ConnRecordFromAFirewallOutsideTheScopeIsListedAndDecidesNothing()
    {
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network", FwRowFrom(OtherFirewall, "Deny", 9))]), false);
        Assert.Equal("Inconclusive", report.Verdict);
        Assert.Contains("do not decide this answer", report.Answer);
        Assert.Contains(report.Basis, b => b.StartsWith("[does not decide: not tied to a firewall or NIC in scope]", StringComparison.Ordinal));
        Assert.DoesNotContain(report.NextSteps, s => s.Contains("fw-other"));
    }

    [Fact]
    public void ConnInScopeDenyIsNotOverriddenByAnAllowFromOutsideTheScope()
    {
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(),
            Leg("conn-fw-network", FwRow("Deny", 3), FwRowFrom(OtherFirewall, "Allow", 500))]), false);
        Assert.Equal("DenyObserved", report.Verdict);
        Assert.StartsWith("Yes, a block was recorded.", report.Answer);
    }

    [Fact]
    public void ConnStatesTheProtocolAndPortOfTheRecordAndThatTheSearchIsNotLimitedToOne()
    {
        var udp = FwRow("Deny", 2);
        udp["Protocol"] = "UDP";
        udp["DestinationPort"] = 53;
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network", udp)], port: -1), false);
        Assert.Contains("protocol UDP, destination port 53", report.Answer);
        Assert.Contains(report.Conclusion, c => c.StartsWith("Asked: 10.0.1.4 -> 10.0.2.5, any destination port, any protocol.", StringComparison.Ordinal));
        Assert.DoesNotContain("TCP", report.Answer);
    }

    [Fact]
    public void ConnTrafficAnalyticsRowsAreIntervalBoundsAndACrossingIntervalIsListedApart()
    {
        Dictionary<string, object?> Flow(bool inWindow, long denied) => new()
        {
            ["Direction"] = "forward", ["DestPort"] = 443, ["L4Protocol"] = "T", ["CapturedAt"] = NicA.ToLowerInvariant(), ["InWindow"] = inWindow,
            ["FlowLogResourceId"] = FlowLog.ToLowerInvariant(),
            ["allowed"] = 0L, ["denied"] = denied, ["firstSeen"] = inWindow ? Now.AddHours(-5) : Now.AddHours(-25), ["lastSeen"] = inWindow ? Now.AddHours(-4) : Now.AddHours(-23)
        };
        var report = ConnEvaluator.Evaluate(Evidence([Leg("conn-nta-flows", Flow(true, 12), Flow(false, 7))], flowLogs: FlowLogForNicA), false);
        Assert.Equal("DenyObserved", report.Verdict);
        Assert.Contains("Deny 12 flow(s)", report.Answer);
        Assert.Contains("(interval bounds, not event times)", report.Answer);
        Assert.Contains(report.Basis, b => b.StartsWith("[does not decide: the interval crosses the edge of the window]", StringComparison.Ordinal) && b.Contains("Deny (forward) 7 flow(s)"));
    }

    [Fact]
    public void ConnRoutesAreUnknownWhenTwoFirewallsUseTheNextHopAddress()
    {
        var via = RouteJson("0.0.0.0/0", "VirtualAppliance", "10.0.0.4");
        var settings = new Outcome<DiagSetting[]>(SourceWords.Queried, [new("to-law", Workspace, true, ["allLogs"])], null);
        var report = ConnEvaluator.Evaluate(Evidence(srcRoute: via, dstRoute: via,
            firewalls: [new(Firewall, ["10.0.0.4"], settings), new(OtherFirewall, ["10.0.0.4"], settings)]), false);
        Assert.Equal(("Unknown", "ambiguous"), (Details(report).Routes, Details(report).ForwardRoute.Hop));
        Assert.Contains(report.Conclusion, c => c.Contains("2 readable firewalls use the address 10.0.0.4"));
    }

    [Fact]
    public void ConnNeverReportsAnAllowAsNoBlockAndSaysWhenSourcesAreMissing()
    {
        var failed = new LogLeg(Workspace, "conn-fw-threat", new(SourceWords.QueryFailed, null, "HTTP 500"));
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network", FwRow("Allow", 7)), failed]), false);
        Assert.Equal("AllowObserved", report.Verdict);
        Assert.DoesNotContain("No block", report.Answer);
        Assert.Contains("Whether the traffic was blocked at another layer is not known.", report.Answer);
        Assert.Contains("a Deny may be missing from this answer", report.Answer);
        Assert.Equal((TriageReport.Partial, (int)ExitCode.Failure), (report.Status, report.ExitCode));
    }

    [Fact]
    public void ExitCodeIsZeroOnlyWhenEverySourceFinished()
    {
        Assert.Equal(0, ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network")]), false).ExitCode);
        Assert.Equal(1, ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network")]), true).ExitCode);
        Assert.Equal(0, ResourceCheck.Evaluate(Check(), false).ExitCode);
        Assert.Equal(1, ResourceCheck.Evaluate(Check(), true).ExitCode);
        Assert.Equal(1, ResourceCheck.Evaluate(Check(activity: null), false).ExitCode);
        // No result at all: the resource was not found, or it could not be read for lack of permission.
        Assert.Equal(2, ResourceCheck.Evaluate(Check(resource: "[]"), false).ExitCode);
        Assert.Equal(2, ResourceCheck.Evaluate(Check() with { Resource = new(SourceWords.PermissionDenied, null, "HTTP 403") }, false).ExitCode);
    }

    [Fact]
    public async Task ConnWithSubUsesOnlyNicsAndFirewallsInThatSubscription()
    {
        var azure = new FakeReader();
        azure.Graph["conn-endpoints"] = $$"""[{"entry":"nic","id":"{{NicA}}","ip":"10.0.1.4","subscriptionId":"{{Sub}}","location":"japaneast","vm":"","subnet":""}]""";
        azure.Graph["conn-infra"] = $$"""[{"entry":"firewall","id":"{{Firewall}}","privateIps":["10.0.0.4"]}]""";
        var (report, _) = await Run(azure, "conn", "10.0.1.4", "10.0.2.5", "443", "--sub", "00000000-0000-0000-0000-000000000002");
        Assert.Equal("notFoundInAzure", Details(report).Source.Kind);
        Assert.DoesNotContain(azure.Calls, c => c.StartsWith("arm:", StringComparison.Ordinal));
        Assert.Contains(report.Unknown, u => u.StartsWith("Only NICs, firewalls and flow logs in subscription 00000000-0000-0000-0000-000000000002 were used.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ConnStillQueriesTheLogsWhenTheTableCoverageQueryFails()
    {
        var azure = new FakeReader();
        azure.Graph["conn-infra"] = $$"""[{"entry":"firewall","id":"{{Firewall}}","privateIps":["10.0.0.4"]},{"entry":"workspace","id":"{{Workspace}}","customerId":"00000000-0000-0000-0000-0000000000aa"}]""";
        azure.Arm = request => request.Path.Contains("diagnosticSettings", StringComparison.Ordinal)
            ? FakeReader.Items($$"""[{"name":"to-law","properties":{"workspaceId":"{{Workspace}}","logAnalyticsDestinationType":"Dedicated","logs":[{"categoryGroup":"allLogs","enabled":true}]} }]""") : [];
        azure.Logs["conn-table-coverage"] = () => throw new Azure.RequestFailedException(500, "MOCK_ONLY body");
        azure.Logs["conn-fw-network"] = () => [FwRow("Deny", 4)];
        var (report, _) = await Run(azure, "conn", "10.0.1.4", "10.0.2.5", "443");
        Assert.Equal("DenyObserved", report.Verdict);
        Assert.Equal((TriageReport.Partial, 1), (report.Status, report.ExitCode));
        Assert.DoesNotContain("MOCK_ONLY", Render(report, json: true));
    }

    [Fact]
    public async Task ASignInFailureFailsTheCommandAndIsNotReportedAsOneUnreadSource()
    {
        var azure = new FakeReader();
        azure.Graph["resource-by-id"] = VmRow;
        azure.Arm = _ => throw new Azure.Identity.AuthenticationFailedException("MOCK_ONLY");
        await Assert.ThrowsAsync<Azure.Identity.AuthenticationFailedException>(() => Run(azure, "check", VmId));
    }

    [Fact]
    public void NameIsNotChosenWhenTheSearchScopeWasLimitedAndTheSameIdIsCountedOnce()
    {
        var twice = new GraphFirstPage(FakeReader.Rows($"[{Candidate("exact", "vm-app-01")},{Candidate("exact", "vm-app-01").Replace("rg-example", "RG-EXAMPLE")}]"), 2, false);
        var (resolution, issue) = NameResolver.Decide("vm-app-01", twice, 3);
        Assert.Null(issue);
        Assert.EndsWith("/vm-app-01", resolution!.ResourceId);

        var limited = new GraphFirstPage(FakeReader.Rows($"[{Candidate("exact", "vm-app-01")}]"), 1, false, ScopeLimited: true);
        (resolution, issue) = NameResolver.Decide("vm-app-01", limited, 3);
        Assert.Null(resolution);
        Assert.Equal("ScopeIncomplete", issue!.Reason);
    }

    [Fact]
    public void NameWithMoreThanTwoPartsIsRefusedWithTheReason()
    {
        var issue = NameResolver.Validate("vnet-hub/snet-app/extra", new NameFilter());
        Assert.Equal(NameResolver.Invalid, issue!.Code);
        Assert.Contains("<a>/<b>/<c>", issue.Message);
    }

    [Fact]
    public async Task CheckWithChildrenKeepsAShorterPeriodAndNeverALongerOne()
    {
        var azure = new FakeReader();
        azure.Graph["resource-by-id"] = VmRow;
        var (report, _) = await Run(azure, "check", VmId, "2h", "--children");
        Assert.Equal("2h", ((CheckQuery)report.Query!).ChangeWindow);
        (report, _) = await Run(azure, "check", VmId, "7d", "--children");
        Assert.Equal("24h", ((CheckQuery)report.Query!).ChangeWindow);
    }
}
