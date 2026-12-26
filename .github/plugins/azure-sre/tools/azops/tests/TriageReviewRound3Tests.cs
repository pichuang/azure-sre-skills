using System.Text.Json;

namespace AzOps.Tests;

// Regression tests from the third cross-vendor review. The ten R3* tests are the reviewer's
// counterexamples, kept as written; nine failed against the code that was reviewed (R3WrongNic already passed).
public partial class TriageTests
{
    // ---- The reviewer's counterexamples ----

    [Fact] public void R3StaleWords(){
    var r=ResourceCheck.Evaluate(Check(alerts:"""[{"monitorCondition":"Fired","monitorService":"Activity Log","startedAt":"2026-11-10T03:00:00Z"}]"""),false);
    Assert.DoesNotContain("no alert is marked Fired",r.Answer);}
    [Fact] public void R3UnknownTime(){
    var r=ResourceCheck.Evaluate(Check(alerts:"""[{"monitorCondition":"Fired","monitorService":"Activity Log"}]"""),false);
    Assert.NotEqual("Healthy",r.Verdict);}
    [Fact] public void R3Signal(){
    var r=ResourceCheck.Evaluate(Check(alerts:"""[{"monitorCondition":"Fired","signalType":"Activity Log","startedAt":"2026-11-10T03:00:00Z"}]"""),false);
    Assert.NotEqual("Degraded",r.Verdict);}
    [Fact] public void R3ProtocolWords(){
    var other=FwRow("Deny",3);other["Protocol"]="UDP";var r=ConnEvaluator.Evaluate(Evidence([Leg("conn-fw-network",FwRow("Allow",2),other)]) with {Protocol="TCP"},false);
    Assert.DoesNotContain("and no Deny:",r.Answer);}
    [Fact] public async Task R3Preflight(){
    var f=new FakeReader();f.Graph["conn-endpoint-ips"]=$$"""[{"nic":"{{NicA}}","ip":"10.0.1.4"}]""";var (r,_)=await Run(f,"conn",NicA,NicB.Replace(Sub,OtherSub),"--sub",Sub);Assert.Empty(f.Calls);}
    [Fact] public async Task R3RunPreflight(){
    var f=new FakeReader{Page=PageOf(Candidate("exact","vm-app-01"))};var (r,_)=await Run(f,"run","vm-app-01,"+Rg.Replace(Sub,OtherSub),"--sub",Sub,"--script","hostname");Assert.Empty(f.Calls);}
    [Fact] public void R3UdpNext(){
    var r=ConnEvaluator.Evaluate(Evidence(port:-1) with {Protocol="UDP"},false); Assert.DoesNotContain(r.NextSteps,x=>x.Contains("Give the port"));}
    [Fact] public void R3OperationCount(){
    var a=Activity("Started");var b=Activity("Succeeded").Replace("03:00","04:00");var r=ResourceCheck.Evaluate(Check(activity:a[..^1]+","+b[1..]),false);Assert.DoesNotContain(r.Conclusion,x=>x.Contains("2 Activity Log operation(s)"));}
    [Fact] public void R3AlertAfterWindow(){
    var r=ResourceCheck.Evaluate(Check(alerts:"""[{"monitorCondition":"Fired","monitorService":"Activity Log","startedAt":"2026-12-06T04:00:01Z"}]"""),false);Assert.Equal("Healthy",r.Verdict);}
    [Fact] public void R3WrongNic(){
    var r=ConnEvaluator.Evaluate(Evidence([Leg("conn-nta-flows",FlowRow())],flowLogs:FlowLogForNicA) with {Protocol="UDP"},false);Assert.Equal("Inconclusive",r.Verdict);}

    // ---- Added with the fixes ----

    // 1. Alerts: four time classes, and no sentence says that nothing is marked Fired.

    private static string StatelessAlert(string? started, string kind = "\"monitorService\":\"Activity Log - Administrative\"") =>
        $$"""{"name":"al-1","severity":"Sev3","monitorCondition":"Fired",{{kind}}{{(started is null ? "" : $",\"startedAt\":\"{started}\"")}} }""";

    [Theory]
    [InlineData("2026-12-05T03:00:00Z", "InPeriod", "AvailableWithFindings")]
    [InlineData("2026-11-10T03:00:00Z", "BeforePeriod", "Healthy")]
    [InlineData("2026-12-06T04:00:01Z", "AfterSnapshot", "Healthy")]
    [InlineData(null, "TimeUnknown", "NoIssueFound (partial coverage)")]
    public void AStatelessAlertIsPlacedInOneOfFourTimeClasses(string? started, string timing, string verdict)
    {
        var report = ResourceCheck.Evaluate(Check(alerts: $"[{StatelessAlert(started)}]"), false);
        var details = (CheckDetails)report.Details!;
        Assert.Equal(verdict, report.Verdict);
        Assert.Equal(timing, Assert.Single(details.Alerts.Concat(details.AlertsExcluded)).Timing);
        // Only the alert inside the period, and the one that can't be placed, stay in the counts.
        Assert.Equal(timing is "BeforePeriod" or "AfterSnapshot" ? 1 : 0, details.AlertsExcluded.Length);
        Assert.Equal((timing == "InPeriod" ? 1 : 0, timing == "TimeUnknown" ? 1 : 0), (details.AlertsFiredWithoutState, details.AlertsUncertain));
        var text = Render(report);
        Assert.DoesNotContain("no alert is marked Fired", text);
        Assert.DoesNotContain("none is marked Fired", text);
    }

    [Fact]
    public void AnOlderStatelessAlertIsReportedAsLeftOutNextToTheAnswer()
    {
        var report = ResourceCheck.Evaluate(Check(alerts: $"[{StatelessAlert("2026-11-10T03:00:00Z")}]"), false);
        Assert.Contains("no alert marked Fired can be read as the current state. Left out of these counts: 1 from a rule that keeps no state started before the period and is still marked Fired.", report.Answer);
        Assert.Contains(report.Conclusion, c => c.StartsWith("Alerts: none is confirmed to have started in the last 7d. No alert marked Fired can be read as the current state. Left out of these counts: 1 from", StringComparison.Ordinal));
        Assert.Contains(report.Sources, s => s.Source == "Azure Monitor alerts" && s.Detail.Contains("Left out of these counts: 1 from"));
        Assert.Contains(report.Basis, b => b.StartsWith("Alert left out of the counts (BeforePeriod): al-1", StringComparison.Ordinal));
    }

    [Fact]
    public void AStatelessAlertWithoutAStartTimeIsUncertainAndSaidSo()
    {
        var report = ResourceCheck.Evaluate(Check(alerts: $"[{StatelessAlert(null)}]"), false);
        Assert.Contains("or the alert is from a rule that keeps no state and has no start time", report.Answer);
        Assert.Equal("Uncertain", Assert.Single(((CheckDetails)report.Details!).Alerts).Class);
    }

    [Theory]
    [InlineData("\"signalType\":\"Activity Log\"")]
    [InlineData("\"signalType\":\"Activity Log\",\"monitorService\":\"\"")]
    [InlineData("\"monitorService\":\"ServiceHealth\"")]
    [InlineData("\"monitorService\":\"Resource Health\",\"signalType\":\"Activity Log\"")]
    public void EitherFieldCanNameARuleThatKeepsNoState(string kind)
    {
        var report = ResourceCheck.Evaluate(Check(alerts: $"[{StatelessAlert("2026-12-05T03:00:00Z", kind)}]"), false);
        Assert.Equal("AvailableWithFindings", report.Verdict);
        Assert.Equal("FiredWithoutState", Assert.Single(((CheckDetails)report.Details!).Alerts).Class);
    }

    // The round-3 test that stood here locked a wrong rule (a Fired metric alert is Degraded whenever it started).
    // The full kind x state x time table is in ReviewRound4Tests.cs.

    // 2. Every ID is checked before the first read, in any position.

    private static readonly string OtherNic = NicB.Replace(Sub, OtherSub);
    private static readonly string OtherVm = VmId.Replace(Sub, OtherSub);
    private static readonly string OtherRg = Rg.Replace(Sub, OtherSub);

    public static TheoryData<string[]> ConflictsInEveryPosition => new()
    {
        new[] { "conn", NicA, OtherNic }, new[] { "conn", OtherNic, NicA },
        new[] { "conn", "vm-app-01", OtherNic }, new[] { "conn", OtherNic, "vm-app-01" },
        new[] { "conn", "10.0.1.4", OtherNic }, new[] { "conn", OtherVm, "10.0.2.5" },
        new[] { "run", $"vm-app-01,{OtherRg}" }, new[] { "run", $"{OtherRg},vm-app-01" },
        new[] { "run", $"{VmId},{OtherVm}" }, new[] { "run", $"{OtherVm},{VmId}" },
        new[] { "run", $"vm-app-01,{Rg},{OtherVm}" }, new[] { "run", $"{Rg},vm-app-01,{OtherRg}" }
    };

    [Theory]
    [MemberData(nameof(ConflictsInEveryPosition))]
    public async Task ASubConflictAnywhereInTheTargetsStopsTheCommandBeforeAnyRead(string[] args)
    {
        var azure = new FakeReader { Page = PageOf(Candidate("exact", "vm-app-01")) };
        azure.Graph["conn-endpoint-ips"] = $$"""[{"nic":"{{NicA}}","ip":"10.0.1.4"}]""";
        string[] rest = args[0] == "run" ? ["--script", "hostname"] : [];
        var (report, _) = await Run(azure, [.. args, .. rest, "--sub", Sub]);
        Assert.Empty(azure.Calls);
        Assert.Empty(azure.Scopes);
        Assert.Equal((2, "SubscriptionConflict"), (report.ExitCode, report.Issue!.Reason));
        Assert.Contains("Nothing was read.", report.Issue.Message);
        Assert.Empty(report.Resolved);
    }

    [Theory]
    [InlineData("conn", "vm-app-01", "/subscriptions/not-an-id")]
    [InlineData("run", "vm-app-01,/subscriptions/not-an-id", null)]
    public async Task AMalformedIdAfterANameStopsTheCommandBeforeTheNameIsLookedUp(string command, string first, string? second)
    {
        var azure = new FakeReader { Page = PageOf(Candidate("exact", "vm-app-01")) };
        string[] args = second is null ? [command, first, "--script", "hostname"] : [command, first, second];
        var (report, _) = await Run(azure, args);
        Assert.Empty(azure.Calls);
        Assert.Equal(NameResolver.IdInvalid, report.Verdict);
    }

    [Fact]
    public async Task RunAsksResourceGraphOnlyForTheSubscriptionsOfItsTargets()
    {
        var azure = new FakeReader { Page = PageOf(Candidate("exact", "vm-app-01")) };
        await Run(azure, "run", $"vm-app-01,{Rg}", "--sub", Sub, "--script", "hostname");
        Assert.Equal([Sub], azure.ScopeOf("resolve-name"));
        Assert.Equal([Sub], azure.ScopeOf("run-targets"));
        // Without --sub, two IDs in two subscriptions are both asked for, and nothing else.
        var two = new FakeReader();
        await Run(two, "run", $"{VmId},{OtherRg}", "--script", "hostname");
        Assert.Equal(new[] { Sub, OtherSub }, two.ScopeOf("run-targets"));
        Assert.Single(two.Calls);
    }

    // 3. Protocol: the first sentence speaks only for the matching evidence.

    [Fact]
    public void TheAllowSentenceSpeaksOnlyForMatchingEvidenceAndNamesDeniesThatDoNotDecide()
    {
        var udp = FwRow("Deny", 3);
        udp["Protocol"] = "UDP";
        var mixed = ConnEvaluator.Evaluate(Evidence([Leg("conn-fw-network", FwRow("Allow", 2), udp)]) with { Protocol = "TCP" }, false);
        Assert.Equal("AllowObserved", mixed.Verdict);
        Assert.StartsWith("Evidence that matches this question's direction, protocol (TCP), time range and scope shows Allow at one layer:", mixed.Answer);
        Assert.Contains("1 Deny row group(s) were also returned that do not match this question's direction, protocol, time range or scope.", mixed.Answer);
        Assert.Contains("this answer does not say that no Deny was recorded", mixed.Answer);
        Assert.DoesNotContain("no Deny:", mixed.Answer);

        // The same for a Deny in the other direction, from a firewall out of scope, and with no protocol named.
        var reverse = ConnEvaluator.Evaluate(Evidence([Leg("conn-fw-network", FwRow("Allow", 2), FwRow("Deny", 3, "reverse"))]), false);
        Assert.StartsWith("Evidence that matches this question's direction, time range and scope shows Allow at one layer:", reverse.Answer);
        Assert.Contains("1 Deny row group(s) were also returned", reverse.Answer);
        var foreign = FwRow("Deny", 3);
        foreign["ResourceId"] = Firewall + "-unrelated";
        var elsewhere = ConnEvaluator.Evaluate(Evidence([Leg("conn-fw-network", FwRow("Allow", 2), foreign)]), false);
        Assert.Contains("1 Deny row group(s) were also returned", elsewhere.Answer);
        var crossing = FlowRow();
        crossing["InWindow"] = false;
        var edge = ConnEvaluator.Evaluate(Evidence([Leg("conn-fw-network", FwRow("Allow", 2)), Leg("conn-nta-flows", crossing)], flowLogs: FlowLogForNicA), false);
        Assert.Contains("1 Deny row group(s) were also returned", edge.Answer);

        // With nothing but matching Allow records there is no such note, and still no claim that there was no Deny.
        var clean = ConnEvaluator.Evaluate(Evidence([Leg("conn-fw-network", FwRow("Allow", 2))]), false);
        Assert.DoesNotContain("Deny row group(s) were also returned", clean.Answer);
        Assert.DoesNotContain("no Deny", clean.Answer);

        // A Deny that does not decide is also named when nothing matches at all.
        var none = ConnEvaluator.Evaluate(Evidence([Leg("conn-fw-network", udp)]) with { Protocol = "TCP" }, false);
        Assert.Equal("Inconclusive", none.Verdict);
        Assert.Contains("1 Deny row group(s) were also returned", none.Answer);
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("TCP", true)]
    [InlineData("UDP", false)]
    [InlineData("ICMP", false)]
    public void ThePortIsAskedForOnlyWhenItWouldLetNsgRulesBeEvaluated(string? protocol, bool asked)
    {
        var report = ConnEvaluator.Evaluate(Evidence(port: -1) with { Protocol = protocol }, false);
        Assert.Equal(asked, report.NextSteps.Any(s => s.Contains("Give the port")));
        Assert.Equal("NotEvaluated", Details(report).SourceOutboundNsg.Result);
        if (!asked)
            Assert.Contains($"NSG rules are evaluated for TCP only, and the question is about {protocol}.", Details(report).SourceOutboundNsg.Reason);
    }

    [Theory]
    [InlineData("T", "TCP")]
    [InlineData("tcp", "TCP")]
    [InlineData("U", "UDP")]
    [InlineData("UDP", "UDP")]
    [InlineData("ICMP", "ICMP")]
    [InlineData("ICMP Type=8", "ICMP")]
    [InlineData("TCPX", null)]
    [InlineData("ICMPv6", null)]
    [InlineData("UDPLite", null)]
    [InlineData("", null)]
    public void AProtocolValueIsMatchedFromAFixedListAndNeverByPrefix(string recorded, string? expected)
    {
        Assert.Equal(expected, ConnEvaluator.ProtocolName(recorded));
        var row = FwRow("Deny", 1);
        row["Protocol"] = recorded;
        foreach (var asked in new[] { "TCP", "UDP", "ICMP" })
            Assert.Equal(asked == expected ? "DenyObserved" : "Inconclusive",
                ConnEvaluator.Evaluate(Evidence([Leg("conn-fw-network", row)]) with { Protocol = asked }, false).Verdict);
    }

    // 4. Counts say what they count.

    private static string WithOperationId(string activity, string id) => activity.Replace("\"correlationId\"", $"\"operationId\":\"{id}\",\"correlationId\"");

    [Fact]
    public void OperationsAndEventsWithoutAnOperationIdAreCountedApartInTextAndJson()
    {
        var started = WithOperationId(Activity("Started"), "op-1");
        var finished = WithOperationId(Activity("Succeeded").Replace("03:00", "04:00"), "op-1");
        var looseFailed = Activity("Failed").Replace("03:00", "05:00");
        var looseDone = Activity("Succeeded").Replace("03:00", "06:00");
        var report = ResourceCheck.Evaluate(Check(activity: $"[{started[1..^1]},{finished[1..^1]},{looseFailed[1..^1]},{looseDone[1..^1]}]"), false);
        var details = (CheckDetails)report.Details!;
        // Started and Succeeded with one operation ID are one operation. The two events without one stay two events.
        Assert.Equal((1, 0, 2, 1), (details.ActivityOperations, details.FailedOperations, details.ActivityEventsWithoutOperationId, details.FailedEventsWithoutOperationId));
        Assert.Equal(["event", "event", "operation"], details.Operations.Select(o => o.Unit).ToArray());
        Assert.Contains(report.Conclusion, c => c.Contains("1 Activity Log operation(s) with an operation ID (1 succeeded, 0 failed, 0 not finished or with another status); " +
            "2 Activity Log event(s) without an operation ID (1 succeeded, 1 failed, 0 not finished or with another status), which are single log events and not a number of operations"));
        Assert.Contains("1 event(s) without an operation ID have the status Failed in the last 7d", report.Answer);
        Assert.DoesNotContain("operation(s) failed", report.Answer);
        Assert.Contains(report.Sources, s => s.Source == "Activity Log" && s.Detail.StartsWith("1 operation(s) with an operation ID and 2 event(s) without one", StringComparison.Ordinal));
        Assert.Contains(report.Unknown, u => u.StartsWith("2 Activity Log event(s) have no operation ID.", StringComparison.Ordinal));
        var json = Render(report, json: true);
        Assert.Contains("\"activityEventsWithoutOperationId\":2", json);
        Assert.Contains("\"activityCountUnits\"", json);
        Assert.Contains("\"unit\":\"event\"", json);

        // With operation IDs only, nothing is said about events.
        var clean = ResourceCheck.Evaluate(Check(activity: WithOperationId(Activity("Failed"), "op-2")), false);
        Assert.Contains("1 operation(s) failed in the last 7d", clean.Answer);
        Assert.DoesNotContain(clean.Conclusion, c => c.Contains("without an operation ID"));
        Assert.DoesNotContain(clean.Unknown, u => u.Contains("no operation ID"));
    }

    [Fact]
    public void HelpPutsTheProtocolOptionUnderConnAndDescribesTheExistenceCheckAsAResourceGraphRead()
    {
        var help = TriageArgs.Help;
        var proto = help.IndexOf("--proto", StringComparison.Ordinal);
        Assert.InRange(proto, help.IndexOf("conn <src>", StringComparison.Ordinal), help.IndexOf("check <resource", StringComparison.Ordinal));
        Assert.Equal(proto, help.LastIndexOf("--proto", StringComparison.Ordinal));
        Assert.Contains("whether Resource Graph has a row for it", help);
    }
}
