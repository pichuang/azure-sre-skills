using System.Text.Json;
using Azure;

namespace AzOps.Tests;

// Regression tests for what a run against a real lab showed. The rows have the shape of the real responses with
// made-up values: Resource Graph gives the flow log's bool columns as 1 and 0, Traffic Analytics leaves
// FlowCapturedAtResourceId empty and writes the flow log ID in a short form, and the Resource Health list has an
// entry named "current" without a state.
public partial class TriageTests
{
    private const string SubnetA = $"{Rg}/providers/Microsoft.Network/virtualNetworks/vnet-example/subnets/snet-a";
    private const string SubnetB = $"{Rg}/providers/Microsoft.Network/virtualNetworks/vnet-example/subnets/snet-b";
    private const string VnetFlowLog = $"{Rg}/providers/Microsoft.Network/networkWatchers/nw-example/flowLogs/fl-vnet";
    private const string ShortFlowLog = $"{Sub}/rg-example/nw-example/fl-vnet";

    private static Dictionary<string, JsonElement> GraphRow(string json) => FakeReader.Rows($"[{json}]")[0];

    [Theory]
    [InlineData("true", true)]
    [InlineData("false", false)]
    [InlineData("1", true)]
    [InlineData("0", false)]
    [InlineData("1.0", true)]
    [InlineData("\"True\"", true)]
    [InlineData("\"0\"", false)]
    [InlineData("null", null)]
    [InlineData("2", null)]
    [InlineData("\"yes\"", null)]
    [InlineData("{}", null)]
    public void L1ABoolColumnReadsTrueFalseOneAndZeroAndAnythingElseIsNotKnown(string json, bool? expected) =>
        Assert.Equal(expected, Connectivity.Bool(GraphRow($$"""{"enabled":{{json}}}"""), "enabled"));

    [Fact]
    public void L1AMissingBoolColumnIsNotKnown() => Assert.Null(Connectivity.Bool(GraphRow("{}"), "enabled"));

    [Theory]
    [InlineData($"/subscriptions/{Sub}/resourceGroups/RG-Example/providers/Microsoft.Network/networkWatchers/NW-Example/flowLogs/FL-Vnet", Sub, "rg-example", "nw-example", "fl-vnet")]
    [InlineData($"{Sub}/RG-Example/nw-example/fl-vnet", Sub, "rg-example", "nw-example", "fl-vnet")]
    [InlineData("rg-example/nw-example/fl-vnet", null, "rg-example", "nw-example", "fl-vnet")]
    public void L1FlowLogIdsInEveryFormReadAsTheSameKey(string id, string? subscription, string group, string watcher, string name) =>
        Assert.Equal((subscription, group, watcher, name), ConnEvaluator.FlowLogKey(id));

    [Theory]
    [InlineData("")]
    [InlineData("fl-vnet")]
    [InlineData("a/b/c/d/e")]
    [InlineData("rg-example//nw-example/fl-vnet")]
    [InlineData("/rg-example/nw-example/fl-vnet")]
    [InlineData("rg-example/nw-example/fl-vnet/")]
    [InlineData("rg-example/ /fl-vnet")]
    [InlineData("not-a-guid/rg-example/nw-example/fl-vnet")]
    [InlineData($"other/subscriptions/{Sub}/resourceGroups/rg-example/providers/Microsoft.Network/networkWatchers/nw-example/flowLogs/fl-vnet")]
    [InlineData($"x/{Sub}/rg-example/nw-example/fl-vnet")]
    [InlineData($"/{Sub}/rg-example/nw-example/fl-vnet")]
    [InlineData("/subscriptions/not-a-guid/resourceGroups/rg-example/providers/Microsoft.Network/networkWatchers/nw-example/flowLogs/fl-vnet")]
    [InlineData($"/subscriptions/{Sub}/resourceGroups/rg-example/providers/Microsoft.Network/networkWatchers/nw-example/flowLogs/fl-vnet/extra")]
    [InlineData($"/subscriptions/{Sub}/resourceGroups/rg-example/providers/Microsoft.Compute/networkWatchers/nw-example/flowLogs/fl-vnet")]
    [InlineData($"/subscriptions/{Sub}/resourceGroups//providers/Microsoft.Network/networkWatchers/nw-example/flowLogs/fl-vnet")]
    [InlineData($"/subscriptions/{Sub}/resourceGroups/rg-example/providers/Microsoft.Network/networkSecurityGroups/nsg-a")]
    public void L1AFlowLogIdInNoKnownFormHasNoKey(string id) => Assert.Null(ConnEvaluator.FlowLogKey(id));

    /// <summary>One Traffic Analytics row group as conn-nta-flows returns it from a VNet flow log: no capture resource ID.</summary>
    private static Dictionary<string, object?> NtaRow(string flowDirection, long denied, long allowed, string rule, string flowLog = ShortFlowLog,
        string srcNic = "rg-example/nic-a", string destNic = "rg-example/nic-b", string srcSub = Sub, string destSub = Sub) => new()
    {
        ["Direction"] = "forward", ["InWindow"] = true, ["DestPort"] = 443L, ["L4Protocol"] = "T",
        ["AclGroup"] = $"{Sub}/rg-example/nsg-example", ["AclRule"] = rule, ["CapturedAt"] = "", ["FlowLogResourceId"] = flowLog,
        ["FlowDirection"] = flowDirection, ["SrcSubscription"] = srcSub, ["SrcNic"] = srcNic, ["DestSubscription"] = destSub, ["DestNic"] = destNic,
        ["allowed"] = allowed, ["denied"] = denied, ["intervals"] = 2L, ["firstSeen"] = Now.AddMinutes(-90), ["lastSeen"] = Now.AddMinutes(-30)
    };

    /// <summary>A reader that answers as the lab did: two NICs in two subnets of one VNet, one VNet flow log, one workspace.</summary>
    private static FakeReader LabReader(string flowLogBools, params Dictionary<string, object?>[] flows)
    {
        var azure = new FakeReader();
        azure.Graph["conn-endpoints"] = $$"""[{"entry":"nic","id":"{{NicA}}","ip":"10.0.1.4","subscriptionId":"{{Sub}}","location":"japaneast","vm":"","subnet":"{{SubnetA}}"},{"entry":"nic","id":"{{NicB}}","ip":"10.0.2.5","subscriptionId":"{{Sub}}","location":"japaneast","vm":"","subnet":"{{SubnetB}}"}]""";
        azure.Graph["conn-infra"] = $$"""[{"entry":"flowLog","id":"{{VnetFlowLog}}","subscriptionId":"{{Sub}}","location":"japaneast",{{flowLogBools}},"target":"{{Rg}}/providers/Microsoft.Network/virtualNetworks/vnet-example","taWorkspaceResourceId":"{{Workspace}}"},{"entry":"workspace","id":"{{Workspace}}","subscriptionId":"{{Sub}}","customerId":"00000000-0000-0000-0000-0000000000aa"}]""";
        azure.Arm = request => request.Path.Contains("effectiveRouteTable", StringComparison.Ordinal) ? FakeReader.Items($"[{RouteJson("10.0.0.0/16", "VnetLocal")}]")
            : request.Path.Contains("effectiveNetworkSecurityGroups", StringComparison.Ordinal)
                ? FakeReader.Items(NsgJson(request.Path.StartsWith(NicA, StringComparison.Ordinal) ? "Outbound" : "Inbound", "Allow"))
            : [];
        azure.Logs["conn-table-coverage"] = () => [new() { ["TableName"] = "NTANetAnalytics", ["hits"] = 10L }];
        azure.Logs["conn-nta-flows"] = () => flows;
        return azure;
    }

    [Theory]
    [InlineData("\"enabled\":1,\"taEnabled\":1")]
    [InlineData("\"enabled\":true,\"taEnabled\":true")]
    public async Task L1AnNsgDenyInAVnetFlowLogIsReportedAsBlockedWithItsRule(string bools)
    {
        // Inbound at the destination NIC: the NSG there denied the flow. No capture resource ID, short flow log ID.
        var azure = LabReader(bools, NtaRow("Inbound", denied: 7, allowed: 0, rule: "deny-inbound-443"));
        var (report, _) = await Run(azure, "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.Contains("logs:conn-nta-flows", azure.Calls);
        Assert.Equal("DenyObserved", report.Verdict);
        Assert.StartsWith("Yes, a block was recorded.", report.Answer);
        Assert.Contains("(rule nsg-example / deny-inbound-443)", report.Answer);
        var seen = Assert.Single(Details(report).Observations);
        Assert.Equal(("Deny", 7L, "nic-b", "nsg-example / deny-inbound-443", "flow log fl-vnet"), (seen.Action, seen.Count, seen.Resource, seen.Rule, seen.Detail));
        Assert.DoesNotContain(report.Sources, s => s.Detail.Contains("is disabled", StringComparison.Ordinal));
    }

    [Fact]
    public async Task L1ADenyAtOneNicAndAnAllowAtTheOtherAreBothReported()
    {
        // The source NIC let the flow out, and the destination NIC's NSG denied it. Neither hides the other.
        var azure = LabReader("\"enabled\":1,\"taEnabled\":1",
            NtaRow("Outbound", denied: 0, allowed: 7, rule: "allow-outbound"), NtaRow("Inbound", denied: 7, allowed: 0, rule: "deny-inbound-443"));
        var (report, _) = await Run(azure, "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.Equal("DenyAndAllowObserved", report.Verdict);
        var seen = Details(report).Observations;
        Assert.Contains(seen, o => (o.Action, o.Resource, o.Rule) == ("Deny", "nic-b", "nsg-example / deny-inbound-443"));
        Assert.Contains(seen, o => (o.Action, o.Resource, o.Rule) == ("Allow", "nic-a", "nsg-example / allow-outbound"));
        Assert.Contains("deny-inbound-443", report.Answer);
        Assert.Contains("allow-outbound", report.Answer);
    }

    public static TheoryData<string, Dictionary<string, object?>> RowsThatNameNoObservationPoint => new()
    {
        { "no flow direction", NtaRow("", 7, 0, "deny-inbound-443") },
        { "a NIC that is neither end", NtaRow("Inbound", 7, 0, "deny-inbound-443", destNic: "rg-example/nic-other") },
        { "the NIC name in another subscription", NtaRow("Inbound", 7, 0, "deny-inbound-443", destSub: "00000000-0000-0000-0000-000000000002") },
        { "no subscription for the NIC", NtaRow("Inbound", 7, 0, "deny-inbound-443", destSub: "") },
        { "a NIC value that is not group/name", NtaRow("Inbound", 7, 0, "deny-inbound-443", destNic: "nic-b") },
        { "a flow log azops did not find", NtaRow("Inbound", 7, 0, "deny-inbound-443", flowLog: $"{Sub}/rg-example/nw-example/fl-other") },
        { "a flow log ID in no known form", NtaRow("Inbound", 7, 0, "deny-inbound-443", flowLog: "fl-vnet") },
        // From the first review of this batch: the row's two ends must agree with the two ends that were asked about.
        { "inbound, with the two NIC columns swapped", NtaRow("Inbound", 7, 0, "deny-inbound-443", srcNic: "rg-example/nic-b", destNic: "rg-example/nic-a") },
        { "outbound, with the two NIC columns swapped", NtaRow("Outbound", 7, 0, "deny-inbound-443", srcNic: "rg-example/nic-b", destNic: "rg-example/nic-a") },
        { "inbound, with the source NIC name in another subscription", NtaRow("Inbound", 7, 0, "deny-inbound-443", srcSub: "00000000-0000-0000-0000-000000000002") },
        { "inbound, with a source NIC that is another NIC", NtaRow("Inbound", 7, 0, "deny-inbound-443", srcNic: "rg-example/nic-other") },
        { "inbound, with a capture resource ID that is the source NIC", With(NtaRow("Inbound", 7, 0, "deny-inbound-443"), "CapturedAt", NicA.ToLowerInvariant()) },
        { "outbound, with a capture resource ID that is the destination NIC", With(NtaRow("Outbound", 7, 0, "deny-inbound-443"), "CapturedAt", NicB.ToLowerInvariant()) },
        { "a flow direction that is neither I nor O", With(NtaRow("X", 7, 0, "deny-inbound-443"), "CapturedAt", NicB.ToLowerInvariant()) },
        { "a capture resource ID with NIC columns that name another NIC", With(NtaRow("", 7, 0, "deny-inbound-443", destNic: "rg-example/nic-other"), "CapturedAt", NicB.ToLowerInvariant()) },
        { "a short flow log ID with an empty part", NtaRow("Inbound", 7, 0, "deny-inbound-443", flowLog: "rg-example//nw-example/fl-vnet") },
        // From the second review: nothing may stand in front of an ID.
        { "a full flow log ID with something in front of it", NtaRow("Inbound", 7, 0, "deny-inbound-443", flowLog: "other" + VnetFlowLog) },
        { "a capture resource ID with something in front of it", With(NtaRow("Inbound", 7, 0, "deny-inbound-443"), "CapturedAt", "other" + NicB.ToLowerInvariant()) },
        { "a NIC column with something in front of it", NtaRow("Inbound", 7, 0, "deny-inbound-443", destNic: "other/rg-example/nic-b") },
        { "a subscription column with something in front of it", NtaRow("Inbound", 7, 0, "deny-inbound-443", destSub: "x" + Sub) }
    };

    private static Dictionary<string, object?> With(Dictionary<string, object?> row, string key, object? value)
    {
        row[key] = value;
        return row;
    }

    public static TheoryData<string, Dictionary<string, object?>> RowsWhoseOtherEndIsNotKnown => new()
    {
        { "inbound, source columns empty", NtaRow("Inbound", 7, 0, "deny-inbound-443", srcSub: "", srcNic: "") },
        { "inbound, source NIC empty", NtaRow("Inbound", 7, 0, "deny-inbound-443", srcNic: "") },
        { "inbound, source NIC in a form that can't be compared", NtaRow("Inbound", 7, 0, "deny-inbound-443", srcNic: "nic-a") },
        { "inbound, NIC columns in another letter case", NtaRow("Inbound", 7, 0, "deny-inbound-443", srcNic: "RG-Example/NIC-A", destNic: "RG-EXAMPLE/Nic-B", destSub: Sub) },
        { "inbound, with a capture resource ID that agrees", With(NtaRow("Inbound", 7, 0, "deny-inbound-443"), "CapturedAt", NicB.ToUpperInvariant()) },
        { "inbound, with a capture resource ID that agrees and empty NIC columns", With(NtaRow("Inbound", 7, 0, "deny-inbound-443", srcSub: "", srcNic: "", destSub: "", destNic: ""), "CapturedAt", NicB.ToLowerInvariant()) }
    };

    [Theory]
    [MemberData(nameof(RowsWhoseOtherEndIsNotKnown))]
    public async Task L1AnEmptyOrUnreadableOtherEndDoesNotRuleTheRowOut(string why, Dictionary<string, object?> row)
    {
        var (report, _) = await Run(LabReader("\"enabled\":1,\"taEnabled\":1", row), "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.True(report.Verdict == "DenyObserved", why);
        Assert.Equal("nic-b", Assert.Single(Details(report).Observations).Resource);
    }

    // The table writes Inbound and Outbound, which every other test here uses. The short forms and any letter case are read too.
    [Theory]
    [InlineData("I", "deny-inbound-443", "nic-b")]
    [InlineData("i", "deny-inbound-443", "nic-b")]
    [InlineData("INBOUND", "deny-inbound-443", "nic-b")]
    [InlineData(" inbound ", "deny-inbound-443", "nic-b")]
    [InlineData("O", "deny-outbound", "nic-a")]
    [InlineData("outbound", "deny-outbound", "nic-a")]
    public async Task L1TheShortAndTheLongFlowDirectionInAnyCaseBothPlaceTheRow(string flowDirection, string rule, string nic)
    {
        var (report, _) = await Run(LabReader("\"enabled\":1,\"taEnabled\":1", NtaRow(flowDirection, 7, 0, rule)), "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.Equal("DenyObserved", report.Verdict);
        Assert.Equal((nic, $"nsg-example / {rule}"), (Assert.Single(Details(report).Observations).Resource, Assert.Single(Details(report).Observations).Rule));
    }

    [Theory]
    [InlineData("In")]
    [InlineData("Inbound/Outbound")]
    [InlineData("Unknown")]
    [InlineData("0")]
    public async Task L1AnyOtherFlowDirectionDecidesNothing(string flowDirection)
    {
        var (report, _) = await Run(LabReader("\"enabled\":1,\"taEnabled\":1", NtaRow(flowDirection, 7, 0, "deny-inbound-443")), "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.Equal("Inconclusive", report.Verdict);
    }

    [Fact]
    public async Task L1AReverseRowIsPlacedByItsOwnEndsAndStillDecidesNothing()
    {
        // The answer comes back: the row's source is the destination that was asked about. Outbound, so captured at nic-b.
        var row = NtaRow("Outbound", 7, 0, "deny-outbound", srcNic: "rg-example/nic-b", destNic: "rg-example/nic-a");
        row["Direction"] = "reverse";
        var (report, _) = await Run(LabReader("\"enabled\":1,\"taEnabled\":1", row), "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.Equal("Inconclusive", report.Verdict);
        var seen = Assert.Single(Details(report).Observations);
        Assert.Equal(("reverse", "nic-b", "InScope"), (seen.Direction, seen.Resource, seen.Scope));
    }

    private const string OtherSubRg = $"/subscriptions/{OtherSub}/resourceGroups/rg-example";

    [Fact]
    public async Task L1EndsInTwoSubscriptionsAreEachComparedWithTheirOwnSubscription()
    {
        var nicB = $"{OtherSubRg}/providers/Microsoft.Network/networkInterfaces/nic-b";
        FakeReader Reader(Dictionary<string, object?> row)
        {
            var azure = LabReader("\"enabled\":1,\"taEnabled\":1", row);
            azure.Graph["conn-endpoints"] = azure.Graph["conn-endpoints"].Replace($"\"id\":\"{NicB}\",\"ip\":\"10.0.2.5\",\"subscriptionId\":\"{Sub}\"", $"\"id\":\"{nicB}\",\"ip\":\"10.0.2.5\",\"subscriptionId\":\"{OtherSub}\"", StringComparison.Ordinal)
                .Replace(SubnetB, SubnetA, StringComparison.Ordinal);
            Assert.Contains(nicB, azure.Graph["conn-endpoints"]);
            return azure;
        }
        var (right, _) = await Run(Reader(NtaRow("Inbound", 7, 0, "deny-inbound-443", destSub: OtherSub)), "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.Equal("DenyObserved", right.Verdict);
        // The destination NIC's name under the source's subscription is another NIC.
        var (wrong, _) = await Run(Reader(NtaRow("Inbound", 7, 0, "deny-inbound-443")), "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.Equal("Inconclusive", wrong.Verdict);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task L1AShortIdThatTwoVisibleFlowLogsShareDecidesNothingWithOrWithoutSub(bool selected)
    {
        // Two subscriptions each have a flow log of the same group, watcher and name, and share the workspace.
        var azure = LabReader("\"enabled\":1,\"taEnabled\":1", NtaRow("Inbound", 7, 0, "deny-inbound-443", flowLog: "rg-example/nw-example/fl-vnet"));
        var twin = $"{OtherSubRg}/providers/Microsoft.Network/networkWatchers/nw-example/flowLogs/fl-vnet";
        azure.Graph["conn-infra"] = azure.Graph["conn-infra"].Insert(1, $$"""{"entry":"flowLog","id":"{{twin}}","subscriptionId":"{{OtherSub}}","location":"japaneast","enabled":1,"taEnabled":1,"target":"{{OtherSubRg}}/providers/Microsoft.Network/virtualNetworks/vnet-other","taWorkspaceResourceId":"{{Workspace}}"},""");
        string[] args = selected ? ["conn", "10.0.1.4", "10.0.2.5", "443", "2h", "--sub", Sub] : ["conn", "10.0.1.4", "10.0.2.5", "443", "2h"];
        var (report, _) = await Run(azure, args);
        Assert.Equal("Inconclusive", report.Verdict);
        // The four-part ID names the subscription, so it still decides.
        azure.Logs["conn-nta-flows"] = () => [NtaRow("Inbound", 7, 0, "deny-inbound-443")];
        Assert.Equal("DenyObserved", (await Run(azure, args)).Report.Verdict);
    }

    [Fact]
    public async Task L1ASubnetIdInAnotherLetterCaseStillFindsItsVirtualNetwork()
    {
        var azure = LabReader("\"enabled\":1,\"taEnabled\":1", NtaRow("Inbound", 7, 0, "deny-inbound-443"));
        azure.Graph["conn-endpoints"] = azure.Graph["conn-endpoints"].Replace("/subnets/", "/Subnets/", StringComparison.Ordinal);
        var (report, _) = await Run(azure, "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.Equal("DenyObserved", report.Verdict);
        Assert.DoesNotContain(report.Sources, s => s.Detail.StartsWith("No virtual network flow log", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("\"enabled\":true,\"taEnabled\":null", "Whether Traffic Analytics is enabled on flow log fl-vnet (for 10.0.1.4)")]
    [InlineData("\"enabled\":null,\"taEnabled\":1", "Whether flow log fl-vnet is enabled (for 10.0.1.4)")]
    [InlineData("\"enabled\":\"maybe\",\"taEnabled\":null", "Whether flow log fl-vnet and its Traffic Analytics are enabled (for 10.0.1.4)")]
    public async Task L1TheUnknownStateNamesWhichOfTheTwoCouldNotBeRead(string bools, string start)
    {
        var (report, _) = await Run(LabReader(bools, NtaRow("Inbound", 7, 0, "deny-inbound-443")), "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.Equal("DenyObserved", report.Verdict);
        Assert.Contains(report.Unknown, u => u.StartsWith(start, StringComparison.Ordinal));
    }

    [Fact]
    public void L1TheFlowQueryKeepsItsSumsAndItsGroupingColumns()
    {
        // The tests above feed rows in the shape of this query's result and do not run it, so its shape is pinned here.
        var text = string.Join(' ', Kql.Load("conn-nta-flows", ("src", "\"10.0.1.4\""), ("dst", "\"10.0.2.5\""), ("port", "443"), ("start", "datetime(2026-12-06T02:00:00Z)"), ("end", "datetime(2026-12-06T04:00:00Z)")).Text
            .Split('\n').Where(l => !l.TrimStart().StartsWith("//", StringComparison.Ordinal)).SelectMany(l => l.Split(' ', StringSplitOptions.RemoveEmptyEntries)));
        Assert.Contains("extend Direction = iff(SrcIp == \"10.0.1.4\", 'forward', 'reverse'), InWindow = FlowIntervalStartTime >= datetime(2026-12-06T02:00:00Z) and FlowIntervalEndTime <= datetime(2026-12-06T04:00:00Z)", text);
        Assert.Contains("summarize intervals = count(), allowedOut = sum(coalesce(AllowedOutFlows, 0)), allowedIn = sum(coalesce(AllowedInFlows, 0)), " +
            "deniedOut = sum(coalesce(DeniedOutFlows, 0)), deniedIn = sum(coalesce(DeniedInFlows, 0)), " +
            "firstSeen = min(FlowIntervalStartTime), lastSeen = max(FlowIntervalEndTime) " +
            "by Direction, InWindow, DestPort, L4Protocol, AclGroup, AclRule, " +
            "CapturedAt = tolower(FlowCapturedAtResourceId), FlowLogResourceId = tolower(FlowLogResourceId), " +
            "FlowDirection, SrcSubscription = tolower(SrcSubscription), SrcNic = tolower(SrcNic), " +
            "DestSubscription = tolower(DestSubscription), DestNic = tolower(DestNic) " +
            "| extend allowed = allowedOut + allowedIn, denied = deniedOut + deniedIn", text);
    }

    [Theory]
    [MemberData(nameof(RowsThatNameNoObservationPoint))]
    public async Task L1ARowThatCannotBeTiedToEitherNicDecidesNothing(string why, Dictionary<string, object?> row)
    {
        var (report, _) = await Run(LabReader("\"enabled\":1,\"taEnabled\":1", row), "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.True(report.Verdict == "Inconclusive", why);
        Assert.DoesNotContain("Yes, a block was recorded", report.Answer);
        Assert.Contains(Details(report).Observations, o => o.Action == "Deny" && o.Scope != "InScope");
    }

    [Fact]
    public async Task L1TheDocumentedFlowLogIdWithoutASubscriptionMatchesWhenItNamesOneFlowLog()
    {
        var row = NtaRow("Inbound", 7, 0, "deny-inbound-443", flowLog: "rg-example/nw-example/fl-vnet");
        var (report, _) = await Run(LabReader("\"enabled\":1,\"taEnabled\":1", row), "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.Equal("DenyObserved", report.Verdict);
    }

    [Fact]
    public async Task L1TheOldRowFormatWithACaptureResourceIdAndAFullFlowLogIdStillDecides()
    {
        var row = NtaRow("", 7, 0, "deny-inbound-443", flowLog: VnetFlowLog.ToLowerInvariant());
        row["CapturedAt"] = NicB.ToLowerInvariant();
        new[] { "FlowDirection", "SrcSubscription", "SrcNic", "DestSubscription", "DestNic" }.ToList().ForEach(k => row.Remove(k));
        var (report, _) = await Run(LabReader("\"enabled\":true,\"taEnabled\":true", row), "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.Equal("DenyObserved", report.Verdict);
        Assert.Contains("deny-inbound-443", report.Answer);
    }

    [Fact]
    public async Task L1AFlowLogWhoseStateCannotBeReadIsQueriedAndSaidToBeUnknownNotDisabled()
    {
        var azure = LabReader("\"enabled\":\"maybe\",\"taEnabled\":null", NtaRow("Inbound", 7, 0, "deny-inbound-443"));
        var (report, _) = await Run(azure, "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.Contains("logs:conn-nta-flows", azure.Calls);
        Assert.Equal("DenyObserved", report.Verdict);
        Assert.Contains(report.Unknown, u => u.StartsWith("Whether flow log fl-vnet and its Traffic Analytics are enabled (for 10.0.1.4)", StringComparison.Ordinal));
        Assert.DoesNotContain(report.Sources, s => s.Detail.Contains("is disabled", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("\"enabled\":0,\"taEnabled\":1", "is visible but is disabled")]
    [InlineData("\"enabled\":false,\"taEnabled\":true", "is visible but is disabled")]
    [InlineData("\"enabled\":1,\"taEnabled\":0", "has Traffic Analytics turned off")]
    public async Task L1AFlowLogKnownToBeOffIsNotQueriedAndTheReasonIsNamed(string bools, string reason)
    {
        var azure = LabReader(bools, NtaRow("Inbound", 7, 0, "deny-inbound-443"));
        var (report, _) = await Run(azure, "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.DoesNotContain("logs:conn-nta-flows", azure.Calls);
        Assert.NotEqual("DenyObserved", report.Verdict);
        Assert.Contains(report.Sources, s => s.Detail.Contains(reason, StringComparison.Ordinal));
    }

    [Fact]
    public void L1TheFlowQueryAsksForTheColumnsThatNameTheObservationPoint()
    {
        var text = Kql.Load("conn-nta-flows", ("src", "\"10.0.1.4\""), ("dst", "\"10.0.2.5\""), ("port", "443"), ("start", "datetime(2026-12-06T02:00:00Z)"), ("end", "datetime(2026-12-06T04:00:00Z)")).Text;
        foreach (var column in new[] { "FlowDirection", "SrcSubscription", "SrcNic", "DestSubscription", "DestNic", "FlowCapturedAtResourceId", "FlowLogResourceId" })
            Assert.Contains(column, text[text.IndexOf("summarize", StringComparison.Ordinal)..]);
    }

    // Resource Health: the current state comes from the single read of availabilityStatuses/current.

    private const string HealthList = $"{VmId}/providers/Microsoft.ResourceHealth/availabilityStatuses?api-version=2024-02-01";
    private const string HealthCurrent = $"{VmId}/providers/Microsoft.ResourceHealth/availabilityStatuses/current?api-version=2024-02-01";
    // As the list came back in the lab: its "current" entry has no state, and the older entries have one.
    private const string ListWithEmptyCurrent = """[{"name":"current","properties":{"occuredTime":"2026-12-06T01:00:00Z"}},{"name":"2026-12-05","properties":{"availabilityState":"Unavailable","occuredTime":"2026-12-05T20:00:00Z","reasonType":"Unplanned"}}]""";

    private static JsonElement Json(string json) => JsonDocument.Parse(json).RootElement.Clone();

    private static FakeReader HealthReader(Func<ArmRead, JsonElement> current, Func<JsonElement[]>? list = null)
    {
        var azure = new FakeReader { Graph = { ["resource-by-id"] = VmRow }, HealthCurrent = current };
        azure.Arm = r => r.Path.Contains("/availabilityStatuses?", StringComparison.Ordinal) ? (list ?? (() => FakeReader.Items(ListWithEmptyCurrent)))() : [];
        return azure;
    }

    [Fact]
    public async Task L2TheCurrentStateIsTheSingleReadAndTheListIsHistoryOnly()
    {
        var azure = HealthReader(_ => Json("""{"name":"current","properties":{"availabilityState":"Available","occuredTime":"2026-12-06T01:00:00Z","reasonType":""}}"""));
        var (report, _) = await Run(azure, "check", VmId);
        Assert.Equal("Healthy", report.Verdict);
        Assert.Contains("Resource Health reports Available when read", report.Answer);
        Assert.Contains(report.Conclusion, c => c.Contains("Resource Health when read: Available", StringComparison.Ordinal) && c.Contains("1 status record(s) started", StringComparison.Ordinal));
        Assert.Contains(report.Basis, b => b.StartsWith("Resource Health: Unavailable", StringComparison.Ordinal));
        // One request for each: the single read is an ARM GET like the rest, sent once.
        Assert.Single(azure.Calls, c => c == "armget:" + HealthCurrent);
        Assert.Single(azure.ArmRequests, r => r.Method == "GET" && r.Path == HealthList);
    }

    [Fact]
    public async Task L2AFailedSingleReadIsSaidAsNotReadAndTheListIsNeverTheCurrentState()
    {
        // The list has a usable "current" entry here, to show that it is still not taken as the current state.
        var azure = HealthReader(_ => throw new RequestFailedException(503, "synthetic", "ServiceUnavailable", null),
            () => FakeReader.Items("""[{"name":"current","properties":{"availabilityState":"Available","occuredTime":"2026-12-06T01:00:00Z"}}]"""));
        var (report, _) = await Run(azure, "check", VmId);
        Assert.Equal("NoIssueFound (partial coverage)", report.Verdict);
        Assert.Contains("Resource Health could not be read", report.Answer);
        Assert.DoesNotContain("Resource Health reports Available", report.Answer);
        Assert.DoesNotContain(report.Conclusion, c => c.Contains("Resource Health when read", StringComparison.Ordinal));
        Assert.Contains(report.Sources, s => s.Source == "Resource Health" && s.Status != SourceWords.Queried);
    }

    [Fact]
    public async Task L2ASingleReadWithoutAStateIsNoCurrentStatusAndOlderRecordsAreNotUsed()
    {
        var azure = HealthReader(_ => Json("""{"name":"current","properties":{"occuredTime":"2026-12-06T01:00:00Z"}}"""));
        var (report, _) = await Run(azure, "check", VmId);
        Assert.Equal("NoIssueFound (partial coverage)", report.Verdict);
        Assert.Contains("Resource Health returned no current status, and older status records are not used as the current state", report.Answer);
        Assert.DoesNotContain("Unavailable when read", report.Answer);
    }

    // As the lab returned it for a VM that a user had stopped: Unavailable, reason type Customer Initiated, and a time
    // that is the time of the read (it moved with every run), not the time the VM stopped.
    private const string StoppedVmRow = $$"""[{"id":"{{VmId}}","name":"vm-app-01","type":"microsoft.compute/virtualmachines","location":"japaneast","provisioningState":"Succeeded","powerState":"PowerState/deallocated"}]""";

    private static string CurrentStatus(string state, string? reasonType, string? at) =>
        "{\"name\":\"current\",\"properties\":{\"availabilityState\":\"" + state + "\",\"title\":\"example title\",\"summary\":\"example summary\"" +
        (reasonType is null ? "" : $",\"reasonType\":\"{reasonType}\"") + (at is null ? "" : $",\"occuredTime\":\"{at}\"") + "}}";

    private static async Task<TriageReport> CheckWith(string row, string current)
    {
        var azure = HealthReader(_ => Json(current), () => []);
        azure.Graph["resource-by-id"] = row;
        return (await Run(azure, "check", VmId)).Report;
    }

    [Theory]
    [InlineData("Customer Initiated")]
    [InlineData("User Initiated")]
    [InlineData("customer initiated")]
    [InlineData("UserInitiated")]
    public async Task L3AVmStoppedByAUserIsSaidToBeStoppedAndIsNeitherAFaultNorHealthy(string reasonType)
    {
        // The time is three seconds after the cut-off: the time of the read.
        var report = await CheckWith(StoppedVmRow, CurrentStatus("Unavailable", reasonType, "2026-12-06T04:00:03Z"));
        Assert.Equal("UnavailableByUserAction", report.Verdict);
        Assert.StartsWith($"vm-app-01 is stopped, and a user's action caused it: its power state is PowerState/deallocated, and Resource Health reports Unavailable with reason type {reasonType} when read (read at 2026-12-06 12:00:03).", report.Answer);
        Assert.Contains("does not report this as a platform fault", report.Answer);
        Assert.Contains("It is not a healthy state either", report.Answer);
        Assert.DoesNotContain("has a problem now", report.Answer);
        Assert.DoesNotContain("No availability or operations problem found", report.Answer);
        Assert.DoesNotContain(" since ", report.Answer);
        Assert.Contains(report.Conclusion, c => c.StartsWith($"Resource Health when read: Unavailable, reason type {reasonType}.", StringComparison.Ordinal) &&
            c.Contains("2026-12-06 12:00:03, is the time of the read", StringComparison.Ordinal) && c.Contains("when this state began is not known", StringComparison.Ordinal));
        Assert.DoesNotContain(report.Conclusion, c => c.Contains(" since ", StringComparison.Ordinal));
        Assert.Equal((int)ExitCode.Success, report.ExitCode);
    }

    [Fact]
    public async Task L3AUserActionWithoutAStoppedPowerStateIsSaidAsUnavailableNotStopped()
    {
        var report = await CheckWith(VmRow, CurrentStatus("Unavailable", "User Initiated", "2026-12-05T20:00:00Z"));
        Assert.Equal("UnavailableByUserAction", report.Verdict);
        Assert.StartsWith("vm-app-01 is unavailable, and a user's action caused it: Resource Health reports Unavailable with reason type User Initiated when read since 2026-12-06 04:00:00; its power state when read is PowerState/running, which is not a stopped state.", report.Answer);
    }

    // From the second review: a VM that is still stopping, deallocating or starting is not "stopped".
    [Theory]
    [InlineData("PowerState/deallocating")]
    [InlineData("PowerState/stopping")]
    [InlineData("PowerState/starting")]
    [InlineData("PowerState/unknown")]
    [InlineData("PowerState/notstopped")]
    public async Task L3APowerStateThatIsStillChangingIsNotSaidAsStopped(string power)
    {
        var report = await CheckWith(StoppedVmRow.Replace("PowerState/deallocated", power), CurrentStatus("Unavailable", "Customer Initiated", "2026-12-05T20:00:00Z"));
        Assert.Equal("UnavailableByUserAction", report.Verdict);
        Assert.StartsWith("vm-app-01 is unavailable, and a user's action caused it: Resource Health reports Unavailable with reason type Customer Initiated when read since 2026-12-06 04:00:00; " +
            $"its power state when read is {power}, which is not a stopped state.", report.Answer);
        Assert.DoesNotContain("is stopped", report.Answer);
    }

    [Theory]
    [InlineData("PowerState/stopped")]
    [InlineData("powerstate/Deallocated")]
    public async Task L3BothFinalStoppedStatesAreSaidAsStopped(string power)
    {
        var report = await CheckWith(StoppedVmRow.Replace("PowerState/deallocated", power), CurrentStatus("Unavailable", "Customer Initiated", "2026-12-05T20:00:00Z"));
        Assert.StartsWith($"vm-app-01 is stopped, and a user's action caused it: its power state is {power}, and", report.Answer);
    }

    // From the second review: the single read and the list both hold the same "current" status, 30 seconds before the cut-off.
    [Theory]
    [InlineData("2026-12-06T03:59:30Z", 1)]
    [InlineData("2026-12-06T04:00:03Z", 1)]
    [InlineData("2026-12-06T03:58:00Z", 2)]
    public async Task L3ACurrentStatusWhoseTimeIsNotAStartIsNotCountedAsARecordOfThePeriod(string at, int counted)
    {
        var current = CurrentStatus("Unavailable", "Customer Initiated", at);
        // The list also holds one real earlier record, which is always counted and listed.
        var azure = HealthReader(_ => Json(current), () => FakeReader.Items("[" + current + """,{"name":"2026-12-05","properties":{"availabilityState":"Available","occuredTime":"2026-12-05T20:00:00Z"}}]"""));
        azure.Graph["resource-by-id"] = StoppedVmRow;
        var (report, _) = await Run(azure, "check", VmId);
        var line = Assert.Single(report.Conclusion, c => c.StartsWith("Resource Health when read: Unavailable", StringComparison.Ordinal));
        Assert.Contains($"{counted} status record(s) started in the last 24h", line);
        Assert.Equal(counted == 1, line.Contains("not among the status records counted", StringComparison.Ordinal));
        Assert.Equal(counted, report.Basis.Count(b => b.StartsWith("Resource Health: ", StringComparison.Ordinal)));
        Assert.Contains(report.Basis, b => b.StartsWith("Resource Health: Available at 2026-12-06 04:00:00", StringComparison.Ordinal));
        Assert.Equal(counted == 2, report.Basis.Any(b => b.StartsWith("Resource Health: Unavailable", StringComparison.Ordinal)));
        Assert.Equal(counted, ((CheckDetails)report.Details!).HealthEvents.Length);
    }

    [Theory]
    [InlineData("Unplanned", ", reason type Unplanned")]
    [InlineData("Planned", ", reason type Planned")]
    [InlineData("Platform Initiated", ", reason type Platform Initiated")]
    [InlineData("", ", reason type not reported, so it is not known whether the platform or a user's action caused it")]
    [InlineData(null, ", reason type not reported, so it is not known whether the platform or a user's action caused it")]
    public async Task L3UnavailableForAnyOtherReasonIsAProblemEvenWhenTheVmIsStopped(string? reasonType, string said)
    {
        var report = await CheckWith(StoppedVmRow, CurrentStatus("Unavailable", reasonType, "2026-12-05T20:00:00Z"));
        Assert.Equal("Unhealthy", report.Verdict);
        Assert.StartsWith("vm-app-01 is stopped (power state PowerState/deallocated when read). Yes, vm-app-01 has a problem now: Resource Health reported Unavailable since 2026-12-06 04:00:00 when it was read" + said, report.Answer);
        Assert.DoesNotContain("reason type .", string.Join('\n', report.Conclusion));
    }

    [Fact]
    public async Task L3AUserStopDoesNotHideAFailedProvisioningState()
    {
        var report = await CheckWith(StoppedVmRow.Replace("Succeeded", "Failed"), CurrentStatus("Unavailable", "Customer Initiated", "2026-12-05T20:00:00Z"));
        Assert.Equal("Unhealthy", report.Verdict);
        Assert.StartsWith("Yes, vm-app-01 has a problem now: its provisioningState is Failed. Separately, its power state is PowerState/deallocated, and Resource Health reports Unavailable with reason type Customer Initiated", report.Answer);
        Assert.DoesNotContain("Resource Health reported Unavailable", report.Answer);
    }

    // Now is 04:00:00Z, shown as 12:00:00 in Taiwan time. A time is a start time only when it is more than a minute before it.
    [Theory]
    [InlineData("2026-12-06T03:58:59Z", true)]
    [InlineData("2026-12-06T03:59:00Z", false)]
    [InlineData("2026-12-06T04:00:00Z", false)]
    [InlineData("2026-12-06T04:01:35Z", false)]
    [InlineData(null, false)]
    public async Task L3ATimeAtOrAfterTheReadOrNoTimeIsNeverGivenAsTheStart(string? at, bool isStart)
    {
        foreach (var (state, reason) in new[] { ("Unavailable", "Unplanned"), ("Unavailable", "Customer Initiated"), ("Degraded", "Unplanned"), ("Available", "") })
        {
            var report = await CheckWith(VmRow, CurrentStatus(state, reason, at));
            var text = report.Answer + "\n" + string.Join('\n', report.Conclusion);
            Assert.Equal(isStart, text.Contains(" since ", StringComparison.Ordinal));
            if (!isStart)
                Assert.Contains(report.Conclusion, c => c.StartsWith($"Resource Health when read: {state}", StringComparison.Ordinal) &&
                    c.Contains("when this state began is not known", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task L2AFailedHistoryReadKeepsTheCurrentStateAndGivesNoCount()
    {
        var azure = HealthReader(_ => Json("""{"name":"current","properties":{"availabilityState":"Available","occuredTime":"2026-12-06T01:00:00Z"}}"""),
            () => throw new RequestFailedException(500, "synthetic", "InternalServerError", null));
        var (report, _) = await Run(azure, "check", VmId);
        Assert.Equal("NoIssueFound (partial coverage)", report.Verdict);
        Assert.Contains(report.Conclusion, c => c.Contains("Resource Health when read: Available", StringComparison.Ordinal) &&
            c.Contains("could not be read, so earlier states are not known", StringComparison.Ordinal) && !c.Contains("status record(s) started", StringComparison.Ordinal));
        Assert.Contains("the Resource Health status records for the period could not be read", report.Answer);
        Assert.Contains(report.Sources, s => s.Source == "Resource Health history" && s.Status != SourceWords.Queried);
        Assert.Contains(report.Sources, s => s.Source == "Resource Health" && s.Status == SourceWords.Queried && !s.Detail.Contains("status record(s)", StringComparison.Ordinal));
    }
}
