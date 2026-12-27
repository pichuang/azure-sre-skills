namespace AzOps.Tests;

// Checks of what an automated review of the pull request pointed at. Each one failed before its fix.
public partial class TriageTests
{
    private const string OtherNetRg = $"/subscriptions/{Sub}/resourceGroups/rg-other";
    private static string LawId(string name) => $"{Rg}/providers/Microsoft.OperationalInsights/workspaces/{name}";
    private static string LawCustomer(int n) => $"00000000-0000-0000-0000-0000000001{n:00}";

    /// <summary>The lab's two NICs, with flow logs of other networks that write to workspaces sorting before the one of their own network.</summary>
    private static FakeReader ManyFlowLogs(int unrelated, params string[] covering)
    {
        var azure = LabReader("\"enabled\":1,\"taEnabled\":1");
        var rows = new List<string>();
        for (var n = 1; n <= unrelated; n++)
        {
            rows.Add($$"""{"entry":"flowLog","id":"{{OtherNetRg}}/providers/Microsoft.Network/networkWatchers/nw-example/flowLogs/fl-other-{{n}}","subscriptionId":"{{Sub}}","enabled":1,"taEnabled":1,"target":"{{OtherNetRg}}/providers/Microsoft.Network/virtualNetworks/vnet-other-{{n}}","taWorkspaceResourceId":"{{LawId($"law-a{n}")}}"}""");
            rows.Add($$"""{"entry":"workspace","id":"{{LawId($"law-a{n}")}}","subscriptionId":"{{Sub}}","customerId":"{{LawCustomer(n)}}"}""");
        }
        for (var n = 0; n < covering.Length; n++)
        {
            rows.Add($$"""{"entry":"flowLog","id":"{{Rg}}/providers/Microsoft.Network/networkWatchers/nw-example/flowLogs/fl-own-{{n}}","subscriptionId":"{{Sub}}","enabled":1,"taEnabled":1,"target":"{{covering[n]}}","taWorkspaceResourceId":"{{LawId($"law-z{n}")}}"}""");
            rows.Add($$"""{"entry":"workspace","id":"{{LawId($"law-z{n}")}}","subscriptionId":"{{Sub}}","customerId":"{{LawCustomer(50 + n)}}"}""");
        }
        azure.Graph["conn-infra"] = $"[{string.Join(',', rows)}]";
        return azure;
    }

    [Fact]
    public async Task PR1TheWorkspaceOfAFlowLogThatCoversAnEndIsQueriedBeforeTheWorkspacesOfOtherNetworks()
    {
        // Six flow logs of other networks, whose workspaces sort first, and one flow log on the subnet of the destination.
        var azure = ManyFlowLogs(6, SubnetB);
        var (report, _) = await Run(azure, "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.Contains(LawCustomer(50), azure.LogWorkspaces);
        Assert.Equal(5, azure.LogWorkspaces.Distinct().Count());
        // The two that were left out are named, with what they hold, and the answer is partial.
        var left = report.Sources.Where(s => s.Detail.StartsWith("More than 5 log workspaces are in scope; this one was not queried.", StringComparison.Ordinal)).ToArray();
        Assert.Equal(["Workspace law-a5", "Workspace law-a6"], left.Select(s => s.Source));
        Assert.All(left, s => Assert.EndsWith("It receives a flow log that targets neither the NIC, the subnet nor the virtual network of either address.", s.Detail));
        Assert.Equal((TriageReport.Partial, 1), (report.Status, report.ExitCode));
    }

    [Fact]
    public async Task PR1AWorkspaceThatCoversAnEndAndIsStillLeftOutIsNamedAndTheAnswerDoesNotSayNothingWasBlocked()
    {
        // Six workspaces that each receive a flow log covering one of the two ends: one more than the limit.
        var vnet = $"{Rg}/providers/Microsoft.Network/virtualNetworks/vnet-example";
        var azure = ManyFlowLogs(1, NicA, SubnetA, vnet, NicB, SubnetB, vnet);
        var (report, _) = await Run(azure, "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.DoesNotContain(LawCustomer(1), azure.LogWorkspaces);
        Assert.Equal(5, azure.LogWorkspaces.Distinct().Count());
        var missed = Assert.Single(report.Sources, s => s.Source == "Workspace law-z5");
        Assert.Equal(SourceWords.NotEvaluated, missed.Status);
        Assert.EndsWith("It receives a flow log that covers 10.0.1.4 and 10.0.2.5, so a record of this traffic may be in it.", missed.Detail);
        Assert.Equal((TriageReport.Partial, 1), (report.Status, report.ExitCode));
        Assert.StartsWith("Can't tell whether", report.Answer);
        Assert.Contains("That is not proof that nothing was blocked", report.Answer);
    }

    private static void FirewallWritesTo(FakeReader azure, params string[] workspaces)
    {
        var infra = azure.Graph["conn-infra"];
        azure.Graph["conn-infra"] = $$"""[{"entry":"firewall","id":"{{Firewall}}","privateIps":["10.0.0.4"]},""" + infra[1..];
        var arm = azure.Arm;
        azure.Arm = request => request.Path.Contains("diagnosticSettings", StringComparison.Ordinal)
            ? FakeReader.Items("[" + string.Join(',', workspaces.Select((w, n) => $$"""{"name":"to-law-{{n}}","properties":{"workspaceId":"{{w}}","logAnalyticsDestinationType":"Dedicated","logs":[{"categoryGroup":"allLogs","enabled":true}]} }""")) + "]")
            : arm(request);
    }

    [Fact]
    public async Task PR1WithAPublicAddressFlowRecordsAreNotQueriedSoFirewallWorkspacesComeFirst()
    {
        // One firewall writes to five workspaces, and a sixth receives the flow log of the source NIC. The destination is
        // public, so no flow record is queried: the sixth must not take the place of a firewall workspace.
        var azure = ManyFlowLogs(0, NicA);
        var firewallOnly = Enumerable.Range(1, 5).Select(n => LawId($"law-f{n}")).ToArray();
        azure.Graph["conn-infra"] = "[" + string.Join(',', firewallOnly.Select((w, n) => $$"""{"entry":"workspace","id":"{{w}}","customerId":"{{LawCustomer(n + 1)}}"}""")) + "," + azure.Graph["conn-infra"][1..];
        FirewallWritesTo(azure, firewallOnly);
        var (report, _) = await Run(azure, "conn", "10.0.1.4", "203.0.113.9", "443", "2h");
        Assert.DoesNotContain("logs:conn-nta-flows", azure.Calls);
        Assert.Equal(Enumerable.Range(1, 5).Select(LawCustomer), azure.LogWorkspaces.Distinct().Order());
        var missed = Assert.Single(report.Sources, s => s.Source == "Workspace law-z0");
        Assert.EndsWith("this one was not queried. It receives a flow log that covers 10.0.1.4. Flow records are not queried when an address is public.", missed.Detail);
    }

    [Fact]
    public async Task PR1AWorkspaceLeftOutThatHoldsFirewallLogsAndAFlowLogIsSaidToHoldBoth()
    {
        // Five workspaces receive flow logs that cover the two ends. A sixth receives the firewall's logs and the flow log of another network.
        var azure = ManyFlowLogs(1, NicA, SubnetA, $"{Rg}/providers/Microsoft.Network/virtualNetworks/vnet-example", NicB, SubnetB);
        FirewallWritesTo(azure, LawId("law-a1"));
        var (report, _) = await Run(azure, "conn", "10.0.1.4", "10.0.2.5", "443", "2h");
        Assert.DoesNotContain(LawCustomer(1), azure.LogWorkspaces);
        var missed = Assert.Single(report.Sources, s => s.Source == "Workspace law-a1");
        Assert.EndsWith("this one was not queried. It receives Azure Firewall logs and a flow log that targets neither the NIC, the subnet nor the virtual network of either address, so a record of this traffic may be in it.", missed.Detail);
    }

    [Fact]
    public async Task PR1WhenAnAddressIsOnNoReadableNicAFlowLogIsNotSaidToBelongToAnotherNetwork()
    {
        // 10.9.9.9 is on no NIC that was read, so which flow log covers it is not known.
        var azure = ManyFlowLogs(6, SubnetA);
        var (report, _) = await Run(azure, "conn", "10.0.1.4", "10.9.9.9", "443", "2h");
        Assert.Contains(LawCustomer(50), azure.LogWorkspaces);
        var left = report.Sources.Where(s => s.Detail.StartsWith("More than 5 log workspaces are in scope", StringComparison.Ordinal)).ToArray();
        Assert.Equal(2, left.Length);
        Assert.All(left, s => Assert.EndsWith("this one was not queried. It receives a flow log. Whether that flow log covers 10.9.9.9 is not known, because the address is not on a NIC that this sign-in can read.", s.Detail));
    }

    // ---- 3. A canceled end ----

    private const string VmStart = "Microsoft.Compute/virtualMachines/start/action";

    [Fact]
    public void PR3AnAcceptedOperationWithACanceledEndIsNotCountedAsHavingNoFinalStatus()
    {
        var report = CheckActivity(
            Act(VmStart, "Accepted", "o1", "c1", "2026-12-05T03:20:00Z"),
            Act(VmStart, "Canceled", "o2", "c1", "2026-12-05T03:21:00Z"));
        var line = ChangesLine(report);
        Assert.Contains("0 succeeded, 0 failed, 1 accepted or started, each with exactly one other record of the same operation, resource and correlation ID that has a final status (under another operation ID), 1 with another status", line);
        Assert.DoesNotContain("no final status on record", line);
    }

    [Theory]
    [InlineData("Canceled")]
    [InlineData("Cancelled")]
    public void PR3ASucceededEndIsNotTheOneMatchWhenACanceledEndExistsToo(string canceled)
    {
        var rows = ResourceCheck.Pair(ResourceCheck.Group(new[]
        {
            (VmStart, "Accepted", "o1", "2026-12-05T03:20:00Z"), (VmStart, "Succeeded", "o2", "2026-12-05T03:21:00Z"),
            (VmStart, canceled, "o3", "2026-12-05T03:22:00Z")
        }.Select(r => ActivityChanges.ReadEvent(FakeReader.Items($"[{Act(r.Item1, r.Item2, r.Item3, "c1", r.Item4)}]")[0], VmId))));
        Assert.Null(Assert.Single(rows, r => r.Status == "Accepted").EndedAs);
        // With the canceled row alone it is the one end, under its own status.
        Assert.Equal(canceled, Assert.Single(ResourceCheck.Pair(rows.Where(r => r.Status != "Succeeded").ToArray()), r => r.Status == "Accepted").EndedAs);
    }
}
