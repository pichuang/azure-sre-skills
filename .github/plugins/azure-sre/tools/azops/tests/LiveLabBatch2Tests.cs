using System.Net;
using System.Text.Json;

namespace AzOps.Tests;

// The second batch from the run against a real lab: suggestions that change what an answer says.
// The rows have the shape of real responses with made-up values.
public partial class TriageTests
{
    private const string VmA = $"{Rg}/providers/Microsoft.Compute/virtualMachines/vm-a";
    private const string VmB = $"{Rg}/providers/Microsoft.Compute/virtualMachines/vm-b";

    // ---- a. The VirtualNetwork service tag ----

    private static string TagNsg(string direction, string access, string source = "VirtualNetwork", string destination = "VirtualNetwork") =>
        $$"""[{"networkSecurityGroup":{"id":"{{Rg}}/providers/Microsoft.Network/networkSecurityGroups/nsg-app"},"effectiveSecurityRules":[{"name":"rule-vnet","direction":"{{direction}}","protocol":"Tcp","priority":200,"access":"{{access}}","sourcePortRange":"*","destinationPortRange":"443","sourceAddressPrefix":"{{source}}","destinationAddressPrefix":"{{destination}}"}]}]""";

    private static ConnEvidence InSubnets(ConnEvidence e, string? source, string? destination) =>
        e with { Source = e.Source with { SubnetId = source }, Destination = e.Destination with { SubnetId = destination } };

    [Fact]
    public void B2ATheVirtualNetworkTagMatchesOnlyAddressesKnownToBeInTheNetwork()
    {
        var (a, b) = (IPAddress.Parse("10.0.1.4"), IPAddress.Parse("10.0.2.5"));
        var groups = FakeReader.Items(TagNsg("Outbound", "Deny"));
        Assert.Equal("Unknown", NetworkRules.Nsg(groups, a, b, 443).Access);
        Assert.Equal("Unknown", NetworkRules.Nsg(groups, a, b, 443, "Outbound", [a]).Access);
        Assert.Equal("Unknown", NetworkRules.Nsg(groups, a, b, 443, "Outbound", [b]).Access);
        var both = NetworkRules.Nsg(groups, a, b, 443, "Outbound", [a, b]);
        Assert.Equal(("Deny", "rule-vnet"), (both.Access, both.Rules[0].Rule));
        // Another tag stays unknown, and the tag in another letter case is the same tag.
        Assert.Equal("Unknown", NetworkRules.Nsg(FakeReader.Items(TagNsg("Outbound", "Deny", "AzureLoadBalancer")), a, b, 443, "Outbound", [a, b]).Access);
        Assert.Equal("Deny", NetworkRules.Nsg(FakeReader.Items(TagNsg("Outbound", "Deny", "virtualnetwork", "VIRTUALNETWORK")), a, b, 443, "Outbound", [a, b]).Access);
    }

    [Fact]
    public void B2ATwoNicsInOneVirtualNetworkLetTheTagDecideAndAnythingElseStaysUnknown()
    {
        var deny = Evidence(srcNsg: TagNsg("Outbound", "Deny"));
        var same = ConnEvaluator.Evaluate(InSubnets(deny, SubnetA, SubnetB), false);
        Assert.Equal("WouldBlock", Details(same).Current);
        Assert.Contains(same.Conclusion, c => c.Contains("NSG nsg-app: Deny by rule rule-vnet", StringComparison.Ordinal));
        Assert.Contains(same.Basis, b => b.StartsWith("Both NICs are in virtual network vnet-example, so an NSG rule that names the VirtualNetwork service tag", StringComparison.Ordinal));

        var allow = ConnEvaluator.Evaluate(InSubnets(Evidence(srcNsg: TagNsg("Outbound", "Allow"), dstNsg: TagNsg("Inbound", "Allow")), SubnetA, SubnetB.Replace("/subnets/", "/Subnets/")), false);
        Assert.Equal("NoBlockInEvaluatedLayers", Details(allow).Current);

        var otherVnet = SubnetB.Replace("vnet-example", "vnet-other");
        foreach (var (source, destination) in new[] { (SubnetA, otherVnet), (SubnetA, (string?)null), (null, SubnetB), (null, null), ("not-a-subnet", "not-a-subnet") })
        {
            var report = ConnEvaluator.Evaluate(InSubnets(deny, source, destination), false);
            Assert.Equal("Unknown", Details(report).Current);
            Assert.DoesNotContain(report.Basis, b => b.StartsWith("Both NICs are in virtual network", StringComparison.Ordinal));
        }
    }

    // ---- b. A NIC that is not attached to a running VM ----

    private static Outcome<JsonElement[]> Refused(string code) => new(SourceWords.QueryFailed, null, $"HTTP 400, {code}") { Code = code, HttpStatus = 400 };

    [Theory]
    [InlineData("NicMustBeAttachedToRunningVm", true)]
    [InlineData("NicMustBeAttachedToRunningVmOrSomethingLonger", false)]
    public void B2BANicWithoutARunningVmIsNotApplicableAndNotAFailedRead(string code, bool withVm)
    {
        var e = Evidence() with { DstRoutes = Refused(code), DstNsg = Refused(code) };
        e = e with { Destination = e.Destination with { VmId = withVm ? VmB : null } };
        var report = ConnEvaluator.Evaluate(e, false);
        Assert.Equal((TriageReport.Complete, (int)ExitCode.Success), (report.Status, report.ExitCode));
        Assert.Equal(2, report.Sources.Count(s => s.Source.StartsWith("Destination NIC effective", StringComparison.Ordinal) && s.Status == SourceWords.NotApplicable));
        var line = Assert.Single(report.Conclusion, c => c.StartsWith("The destination 10.0.2.5: ", StringComparison.Ordinal));
        Assert.StartsWith($"The destination 10.0.2.5: Azure answered {code} to the read of its effective routes and NSG rules, which Azure gives only for a NIC attached to a running VM. ", line);
        Assert.Contains(withVm
            ? "Resource Graph lists VM vm-b for this NIC; its power state was not read here, so a VM that is stopped or deallocated is one explanation and not a finding."
            : "Resource Graph lists no VM for this NIC; the NIC of a private endpoint is one such case.", line);
        Assert.EndsWith("Its current routes and NSG rules can't be read, so they are not evaluated.", line);
        // Nothing is claimed about the VM's power state or about what another read would give.
        var said = string.Join('\n', report.Conclusion.Concat(report.Sources.Select(x => x.Detail)));
        Assert.DoesNotContain("is not running", said);
        Assert.DoesNotContain("not a temporary failure", said);
        Assert.DoesNotContain("reading again", said);
        Assert.Equal("Unknown", Details(report).Current);
    }

    [Fact]
    public void B2BAnyOtherFailedReadOfANicIsStillAFailedRead()
    {
        var report = ConnEvaluator.Evaluate(Evidence() with { DstRoutes = Refused("InternalServerError"), DstNsg = Refused("InternalServerError") }, false);
        Assert.Equal((TriageReport.Partial, (int)ExitCode.Failure), (report.Status, report.ExitCode));
        Assert.DoesNotContain(report.Conclusion, c => c.Contains("only for a NIC attached to a running VM", StringComparison.Ordinal));
    }

    // ---- c. The resources behind an address ----

    [Fact]
    public void B2CBothEndsAreNamedRightUnderTheAnswerWithTheNicAndItsVm()
    {
        var e = Evidence();
        // The source was given as a name and the destination as an address: both are listed the same way.
        e = e with { Source = e.Source with { Input = "vm-a", VmId = VmA } };
        var report = ConnEvaluator.Evaluate(e, false);
        Assert.Equal($"Source 10.0.1.4: NIC nic-a | type microsoft.network/networkinterfaces | {NicA} | resource group rg-example | subscription {Sub}; " +
            $"VM vm-a | type microsoft.compute/virtualmachines | {VmA} | resource group rg-example | subscription {Sub}.", report.Conclusion[0]);
        Assert.Equal($"Destination 10.0.2.5: NIC nic-b | type microsoft.network/networkinterfaces | {NicB} | resource group rg-example | subscription {Sub}; " +
            "Resource Graph lists no VM for this NIC.", report.Conclusion[1]);
        // In the text output the answer is the first line under Conclusion, and they are the two lines after it.
        var lines = Render(report).Split('\n').Select(l => l.Trim()).ToList();
        var at = lines.IndexOf("Conclusion");
        Assert.Equal(report.Answer, lines[at + 1]);
        Assert.StartsWith("Can't tell whether 10.0.1.4 -> 10.0.2.5", lines[at + 1]);
        Assert.StartsWith("Asked: ", lines[at + 4]);
        // JSON has the same order: the answer, then the two ends, then the other points.
        var json = Render(report, json: true);
        using var doc = JsonDocument.Parse(json);
        var names = doc.RootElement.EnumerateObject().Select(p => p.Name).ToList();
        Assert.True(names.IndexOf("answer") >= 0 && names.IndexOf("answer") < names.IndexOf("conclusion"));
        Assert.Equal(report.Answer, doc.RootElement.GetProperty("answer").GetString());
        var points = doc.RootElement.GetProperty("conclusion").EnumerateArray().Select(x => x.GetString()!).ToArray();
        Assert.StartsWith("Source 10.0.1.4: NIC nic-a | ", points[0]);
        Assert.StartsWith("Destination 10.0.2.5: NIC nic-b | ", points[1]);
        Assert.StartsWith("Asked: ", points[2]);
        Assert.Equal(lines.Skip(at + 2).Take(points.Length), points);
        Assert.StartsWith("Source 10.0.1.4: NIC nic-a | ", lines[at + 2]);
        Assert.StartsWith("Destination 10.0.2.5: NIC nic-b | ", lines[at + 3]);
    }

    [Fact]
    public void B2CAnEndThatWasNotMatchedToANicSaysSo()
    {
        var e = Evidence();
        var report = ConnEvaluator.Evaluate(e with { Destination = new("10.0.2.5", "10.0.2.5", "notFoundInAzure", null, null, null) }, false);
        Assert.StartsWith("Source 10.0.1.4: NIC nic-a | ", report.Conclusion[0]);
        Assert.Equal("Destination 10.0.2.5: not matched to a NIC that this sign-in can read (notFoundInAzure), so it has no resource ID, resource group or subscription to give.", report.Conclusion[1]);
        var neither = ConnEvaluator.Evaluate(Evidence(nics: false), false);
        Assert.All(neither.Conclusion.Take(2), c => Assert.Contains(": not matched to a NIC that this sign-in can read (notFoundInAzure)", c));
    }

    // ---- h. Application rule Deny records for the same source ----

    private static Dictionary<string, object?> AppRow(string action, long hits, string? firewall = null)
    {
        var row = FwRow(action, hits);
        row["Fqdn"] = "example.com";
        row["ResourceId"] = (firewall ?? Firewall).ToLowerInvariant();
        return row;
    }

    [Fact]
    public void B2HApplicationRuleDeniesFromTheSourceAreSaidInTheConclusionAndDecideNothing()
    {
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-application", AppRow("Deny", 7), AppRow("Deny", 5), AppRow("Allow", 100))]), false);
        Assert.Equal("Inconclusive", report.Verdict);
        var line = Assert.Single(report.Conclusion, c => c.StartsWith("Application rules: ", StringComparison.Ordinal));
        Assert.StartsWith("Application rules: 12 Deny record(s) in 2 row group(s) from the source 10.0.1.4 were found on ", line);
        Assert.Contains("records an FQDN and not the destination IP address, so it is not known whether any of them is the connection to 10.0.2.5", line);
        Assert.Contains("They do not decide the answer", line);
        Assert.DoesNotContain("Yes, a block was recorded", report.Answer);
    }

    [Fact]
    public void B2HNoApplicationRuleLineWithoutADenyFromAFirewallInScope()
    {
        var other = Firewall.Replace("providers/Microsoft.Network/azureFirewalls/", "providers/Microsoft.Network/azureFirewalls/other-", StringComparison.OrdinalIgnoreCase);
        Assert.NotEqual(Firewall, other);
        foreach (var row in new[] { AppRow("Allow", 9), AppRow("Deny", 9, other) })
            Assert.DoesNotContain(ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-application", row)]), false).Conclusion,
                c => c.StartsWith("Application rules: ", StringComparison.Ordinal));
    }

    // ---- j. The order of Basis ----

    [Fact]
    public void B2JRecordsThatMatchTheQuestionComeBeforeTheOnesForReferenceInBasis()
    {
        var other = Firewall + "-other";
        // 25 newer rows from a firewall that is not in scope, and one older row that decides.
        var reference = Enumerable.Range(0, 25).Select(i =>
        {
            var row = FwRow("Deny", 1, rule: $"rule-ref-{i}");
            row["ResourceId"] = other.ToLowerInvariant();
            row["lastSeen"] = Now.AddMinutes(-90 + i);
            return row;
        });
        var deciding = FwRow("Deny", 3, rule: "rule-decides");
        deciding["lastSeen"] = Now.AddHours(-20);
        deciding["firstSeen"] = Now.AddHours(-21);
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network", [.. reference, deciding])]), false);
        Assert.Equal("DenyObserved", report.Verdict);
        Assert.Contains("rule-decides", report.Basis[0]);
        Assert.DoesNotContain("[does not decide", report.Basis[0]);
        Assert.All(report.Basis.Skip(1).Take(19), b => Assert.StartsWith("[does not decide", b));
        // Within each group the newest still comes first, and the JSON list keeps its order by time.
        Assert.Contains("rule-ref-24", report.Basis[1]);
        Assert.Contains("rule-ref-24", Details(report).Observations[0].Rule);
        Assert.Contains(report.Basis, b => b == "6 more row groups are in the JSON output (--json).");
    }

    // ---- k. Flow records are written late ----

    [Fact]
    public void B2KATimeRangeThatIncludesTheLastHourSaysThatFlowCountsMayBeLow()
    {
        var report = ConnEvaluator.Evaluate(Evidence([Leg("conn-table-coverage"), Leg("conn-nta-flows", FlowRow())], flowLogs: FlowLogForNicA), false);
        Assert.Equal("DenyObserved", report.Verdict);
        Assert.Contains(report.Conclusion, c => c.StartsWith("The time range includes the last hour. Traffic Analytics writes flow records after the traffic, an hour later or more at its default processing interval, so the flow counts given here may be lower", StringComparison.Ordinal));
    }

    [Fact]
    public void B2KNoFlowRecordInARangeThatIncludesTheLastHourSaysTheyMayNotBeWrittenYet()
    {
        var report = ConnEvaluator.Evaluate(Evidence([Leg("conn-table-coverage"), Leg("conn-nta-flows")], flowLogs: FlowLogForNicA), false);
        Assert.Equal("Inconclusive", report.Verdict);
        Assert.Contains("No flow record was returned, which can also mean that records of the last hour are not written yet.", report.Answer);
        Assert.DoesNotContain(report.Conclusion, c => c.Contains("may be lower", StringComparison.Ordinal));
    }

    [Fact]
    public void B2KNothingIsSaidAboutLateFlowRecordsWhenTheRangeEndsEarlierOrNoFlowLogWasQueried()
    {
        static bool Says(TriageReport r) => (r.Answer + string.Join(' ', r.Conclusion)).Contains("The time range includes the last hour", StringComparison.Ordinal);
        foreach (var rows in new[] { new[] { FlowRow() }, [] })
        {
            // The range ended an hour before the effective settings were read.
            var earlier = Evidence([Leg("conn-table-coverage"), Leg("conn-nta-flows", rows)], flowLogs: FlowLogForNicA) with { AsOf = Now.AddHours(1) };
            Assert.False(Says(ConnEvaluator.Evaluate(earlier, false)));
        }
        Assert.False(Says(ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network", FwRow("Deny", 4))]), false)));
        var failed = new LogLeg(Workspace, "conn-nta-flows", new(SourceWords.QueryFailed, null, "HTTP 500"));
        Assert.False(Says(ConnEvaluator.Evaluate(Evidence([failed], flowLogs: FlowLogForNicA), false)));
    }

    // ---- d to g. The Activity Log in check ----

    private static string Act(string operation, string status, string operationId, string correlation, string time,
        string category = "Administrative", string id = VmId, string? errorCode = null)
    {
        // As Azure writes it: statusMessage is a string that holds JSON.
        var message = JsonSerializer.Serialize("{\"error\":{\"code\":\"" + errorCode + "\",\"message\":\"example\"}}");
        var properties = errorCode is null ? "{}" : "{\"statusCode\":\"Forbidden\",\"statusMessage\":" + message + "}";
        return "{" + $"\"eventTimestamp\":\"{time}\",\"resourceId\":\"{id}\",\"caller\":\"00000000-0000-0000-0000-0000000000bb\",\"correlationId\":\"{correlation}\",\"operationId\":\"{operationId}\"," +
            "\"category\":{\"value\":\"" + category + "\"},\"operationName\":{\"value\":\"" + operation + "\"},\"status\":{\"value\":\"" + status + "\"},\"properties\":" + properties + "}";
    }

    private static TriageReport CheckActivity(params string[] rows) => ResourceCheck.Evaluate(Check(activity: $"[{string.Join(',', rows)}]"), false);
    private static string ChangesLine(TriageReport report) => Assert.Single(report.Basis, b => b.StartsWith("Changes in the last", StringComparison.Ordinal));

    private const string Restart = "Microsoft.Compute/virtualMachines/restart/action";
    private const string VmWrite = "Microsoft.Compute/virtualMachines/write";

    [Fact]
    public void B2DTheLatestActionIsInTheConclusionNextToTheLatestWrite()
    {
        var report = CheckActivity(
            Act(Restart, "Succeeded", "o1", "c1", "2026-12-05T03:20:00Z"),
            Act("Microsoft.Compute/virtualMachines/runCommand/action", "Succeeded", "o2", "c2", "2026-12-04T03:00:00Z"),
            Act("Microsoft.Authorization/policies/audit/action", "Succeeded", "o3", "c3", "2026-12-05T03:30:00Z", category: "Policy"));
        Assert.Contains(report.Conclusion, c => c == $"Latest action with an Activity Log record (a restart is one, for example): {Restart} by 00000000-0000-0000-0000-0000000000bb at 2026-12-05 11:20:00, status Succeeded. 2 action(s) are on record in the last 7d.");
        Assert.DoesNotContain(CheckActivity(Act(VmWrite, "Succeeded", "o1", "c1", "2026-12-05T03:20:00Z")).Conclusion, c => c.StartsWith("Latest action", StringComparison.Ordinal));
    }

    private const string RoleDelete = "Microsoft.Authorization/roleAssignments/delete";
    private const string RoleId = $"{VmId}/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000cc";

    [Fact]
    public void B2ERoleAssignmentChangesOnTheResourceAreSaidOnTheirOwn()
    {
        var report = CheckActivity(
            Act(RoleDelete, "Started", "o1", "c1", "2026-12-05T03:20:00Z", id: RoleId),
            Act(RoleDelete, "Succeeded", "o1", "c1", "2026-12-05T03:20:05Z", id: RoleId),
            Act("Microsoft.Authorization/roleAssignments/write", "Succeeded", "o2", "c2", "2026-12-04T03:20:05Z", id: RoleId.Replace("cc", "dd")),
            // On another resource whose ID only starts the same way, and another operation on the same child: neither counts.
            Act(RoleDelete, "Succeeded", "o3", "c3", "2026-12-05T04:00:00Z", id: RoleId.Replace("vm-app-01/", "vm-app-01-other/")),
            Act("Microsoft.Authorization/roleAssignments/read", "Succeeded", "o4", "c4", "2026-12-05T04:00:00Z", id: RoleId));
        var line = Assert.Single(report.Conclusion, c => c.StartsWith("Role assignment operations on this resource", StringComparison.Ordinal));
        Assert.StartsWith("Role assignment operations on this resource in the last 7d: roleAssignments/write: 1 succeeded, 0 failed, 0 with no success or failure on record; " +
            "roleAssignments/delete: 1 succeeded, 0 failed, 0 with no success or failure on record. " +
            $"{RoleDelete} by 00000000-0000-0000-0000-0000000000bb at 2026-12-05 11:20:05, status Succeeded; ", line);
        Assert.EndsWith("status Succeeded. Which role and which principal is not in these records, and who has access now was not read.", line);
        Assert.DoesNotContain("created or updated a role assignment", line);
        Assert.DoesNotContain("Who has access changed", line);
        // What was not checked above the resource is part of the line about child resources, not a line of its own.
        Assert.Contains(report.Unknown, u => u == "Changes to child resources (for example VM extensions) were not checked. " +
            "Role assignments made on the resource group, the subscription or a management group also apply to this resource, and this part did not check changes to them either.");
        Assert.Single(report.Unknown, u => u.Contains("ole assignments", StringComparison.Ordinal));
        // They are child resources, so they stay out of the resource's own operation count.
        Assert.Contains("0 Activity Log operation(s) with an operation ID", ChangesLine(report));
    }

    [Fact]
    public void B2EWithoutARoleAssignmentRecordNoLineIsAddedForRoleAssignments()
    {
        var none = CheckActivity(Act(VmWrite, "Succeeded", "o1", "c1", "2026-12-05T03:20:00Z"));
        var unread = ResourceCheck.Evaluate(Check(activity: null), false);
        foreach (var report in new[] { none, unread })
        {
            Assert.DoesNotContain(report.Conclusion, c => c.Contains("ole assignments", StringComparison.Ordinal));
            // One sentence inside the line about child resources, and the number of lines is what it was without it.
            var line = Assert.Single(report.Unknown, u => u.Contains("ole assignments", StringComparison.Ordinal));
            Assert.StartsWith("Changes to child resources (for example VM extensions) were not checked. Role assignments made on the resource group", line);
        }
        Assert.Equal(none.Unknown.Count, CheckActivity(Act(RoleDelete, "Succeeded", "o1", "c1", "2026-12-05T03:20:05Z", id: RoleId)).Unknown.Count);
    }

    [Fact]
    public void B2EWithChildrenTheRoleAssignmentSentenceJoinsTheChildrenLine()
    {
        var report = ResourceCheck.Evaluate(Check() with { Children = true }, false);
        var line = Assert.Single(report.Unknown, u => u.Contains("ole assignments", StringComparison.Ordinal));
        Assert.StartsWith("With --children the change period is at most 1 day", line);
        Assert.EndsWith("Role assignments made on the resource group, the subscription or a management group also apply to this resource, and this part did not check changes to them.", line);
    }

    private static string[] RefusedByPolicy(int n) =>
    [
        Act("Microsoft.KeyVault/vaults/write", "Started", $"w{n}", $"c{n}", $"2026-12-05T03:0{n}:00Z"),
        Act("Microsoft.KeyVault/vaults/write", "Failed", $"w{n}", $"c{n}", $"2026-12-05T03:0{n}:02Z", errorCode: "RequestDisallowedByPolicy"),
        Act("Microsoft.Authorization/policies/deny/action", "Failed", $"p{n}", $"c{n}", $"2026-12-05T03:0{n}:01Z", category: "Policy"),
        Act("Microsoft.Authorization/policies/modify/action", "Failed", $"q{n}", $"c{n}", $"2026-12-05T03:0{n}:01Z", category: "Policy")
    ];

    private const string PolicyNote = "they are counted apart from failed operations, and some of them may be the policy evaluation records of the same write requests, which can't be confirmed row by row";

    [Fact]
    public void B2FFailedOperationsAndFailedPolicyRowsAreCountedApartAndNeverAdded()
    {
        var report = CheckActivity([.. RefusedByPolicy(1), .. RefusedByPolicy(2)]);
        Assert.Contains("2 operation(s) failed in the last 7d (2 of them with the error code RequestDisallowedByPolicy), the latest Microsoft.KeyVault/vaults/write at 2026-12-05 11:02:02", report.Answer);
        Assert.Contains("4 Activity Log row(s) of the Policy category have the status Failed in the last 7d, the latest Microsoft.Authorization/policies/", report.Answer);
        Assert.Contains(PolicyNote, report.Answer);
        Assert.Contains("6 Activity Log operation(s) with an operation ID (0 succeeded, 2 failed, 4 with rows of the Policy category only); " +
            "4 Activity Log row(s) of the Policy category with the status Failed, which are log rows and not operations, and are not added to the failed operations or events", ChangesLine(report));
        var details = (CheckDetails)report.Details!;
        Assert.Equal((2, 4), (details.FailedOperations, details.FailedPolicyRows));
        // No sum, and nothing said as merged or taken off.
        var text = report.Answer + string.Join('\n', report.Basis.Concat(report.Conclusion));
        Assert.DoesNotContain("6 operation(s) failed", text);
        Assert.DoesNotContain("already counted", text);
        Assert.DoesNotContain("refused by policy", text);
    }

    [Fact]
    public void B2FFailedPolicyRowsAloneAreStillSaidInTheConclusion()
    {
        var report = CheckActivity(Act("Microsoft.Authorization/policies/deny/action", "Failed", "p8", "c8", "2026-12-05T04:00:00Z", category: "Policy"));
        Assert.Contains("but: 1 Activity Log row(s) of the Policy category have the status Failed in the last 7d, the latest Microsoft.Authorization/policies/deny/action at 2026-12-05 12:00:00; " + PolicyNote, report.Answer);
        Assert.DoesNotContain("operation(s) failed", report.Answer);
        Assert.DoesNotContain("No availability or operations problem found", report.Answer);
        var details = (CheckDetails)report.Details!;
        Assert.Equal((0, 1), (details.FailedOperations, details.FailedPolicyRows));
        // A Policy row that did not fail is no finding.
        var audit = CheckActivity(Act("Microsoft.Authorization/policies/audit/action", "Succeeded", "p8", "c8", "2026-12-05T04:00:00Z", category: "Policy"));
        Assert.DoesNotContain("Policy category", audit.Answer);
        Assert.Equal(0, ((CheckDetails)audit.Details!).FailedPolicyRows);
    }

    [Fact]
    public void B2GAnAcceptedOperationWhoseEndIsUnderAnotherOperationIdIsNotCalledUnfinished()
    {
        var report = CheckActivity(
            Act(Restart, "Accepted", "c1", "c1", "2026-12-05T03:20:00Z"),
            Act(Restart, "Succeeded", "o1", "c1", "2026-12-05T03:20:30Z"));
        Assert.Contains("2 Activity Log operation(s) with an operation ID (1 succeeded, 0 failed, 1 accepted or started, each with exactly one other record of the same operation, resource and correlation ID that has a final status (under another operation ID))", ChangesLine(report));
        Assert.DoesNotContain("not finished", string.Join('\n', report.Basis.Concat(report.Conclusion)) + report.Answer);
    }

    public static TheoryData<string, string[]> AcceptedRowsWithNoSingleEnd => new()
    {
        { "nothing else", [Act(Restart, "Accepted", "c1", "c1", "2026-12-05T03:20:00Z")] },
        { "another correlation ID", [Act(Restart, "Accepted", "c1", "c1", "2026-12-05T03:20:00Z"), Act(Restart, "Succeeded", "o1", "c2", "2026-12-05T03:20:30Z")] },
        { "another operation", [Act(Restart, "Accepted", "c1", "c1", "2026-12-05T03:20:00Z"), Act(VmWrite, "Succeeded", "o1", "c1", "2026-12-05T03:20:30Z")] },
        { "an end that is earlier", [Act(Restart, "Accepted", "c1", "c1", "2026-12-05T03:20:00Z"), Act(Restart, "Succeeded", "o1", "c1", "2026-12-05T03:19:30Z")] },
        { "two ends", [Act(Restart, "Accepted", "c1", "c1", "2026-12-05T03:20:00Z"), Act(Restart, "Succeeded", "o1", "c1", "2026-12-05T03:20:30Z"), Act(Restart, "Failed", "o2", "c1", "2026-12-05T03:20:40Z")] }
    };

    [Theory]
    [MemberData(nameof(AcceptedRowsWithNoSingleEnd))]
    public void B2GAnAcceptedOperationThatCannotBePairedIsSaidAsNotConfirmed(string why, string[] rows)
    {
        var line = ChangesLine(CheckActivity(rows));
        Assert.True(line.Contains("1 accepted or started with no final status on record, so whether they finished can't be confirmed", StringComparison.Ordinal), why + ": " + line);
        Assert.DoesNotContain("exactly one other record", line);
        Assert.DoesNotContain("not finished", line);
    }

    [Fact]
    public void B2GTheLatestWriteNamesTheEndThatIsOnRecordUnderAnotherOperationId()
    {
        var changes = $$"""[{"changedAt":"2026-12-05T03:20:10Z","target":"{{VmId}}","changeType":"Update","changedBy":"example","clientType":"example","operation":"{{VmWrite}}","changedProperties":[]}]""";
        var e = Check(activity: "[" + Act(VmWrite, "Accepted", "c1", "c1", "2026-12-05T03:20:00Z") + "," + Act(VmWrite, "Succeeded", "o1", "c1", "2026-12-05T03:19:59Z") + "]") with { Changes = GraphRows(changes) };
        var unpaired = Assert.Single(ResourceCheck.Evaluate(e, false).Conclusion, c => c.StartsWith("Latest write or delete", StringComparison.Ordinal));
        Assert.Contains("status Accepted (whether it completed is not confirmed: this status is not a final one)", unpaired);
        e = Check(activity: "[" + Act(VmWrite, "Accepted", "c1", "c1", "2026-12-05T03:20:00Z") + "," + Act(VmWrite, "Succeeded", "o1", "c1", "2026-12-05T03:20:30Z") + "]") with { Changes = GraphRows(changes) };
        var latest = Assert.Single(ResourceCheck.Evaluate(e, false).Conclusion, c => c.StartsWith("Latest write or delete", StringComparison.Ordinal));
        Assert.DoesNotContain("not confirmed", latest);
    }

    // ---- i. Names, script lines and a stopped VM ----

    [Fact]
    public void B2IPartialMatchesThatStartWithTheNameAndAreResourcesOfTheirOwnComeFirst()
    {
        // The order the query used to return: by name. Ten rows that only contain the name come before the two VMs.
        var rows = Enumerable.Range(0, 10).Select(i => Candidate("partial", $"alert-{i}-vm-app", "microsoft.insights/metricalerts"))
            .Append(Candidate("partial", "vm-app-01/ext-a", "microsoft.compute/virtualmachines/extensions"))
            .Append(Candidate("partial", "vm-app-01")).Append(Candidate("partial", "VM-APP-02")).ToArray();
        var (_, issue) = NameResolver.Decide("vm-app", PageOf(rows), 3);
        Assert.Equal(["vm-app-01", "VM-APP-02", "vm-app-01/ext-a", "alert-0-vm-app"], issue!.Candidates.Take(4).Select(c => c.Name));
        Assert.Equal((10, 13), (issue.Candidates.Length, issue.TotalCandidates));
        // The query sorts the same way, so the first page holds them when there are more rows than one page.
        var text = NameResolver.Query("vm-app", new NameFilter(null, null, null, null)).Text;
        Assert.Contains("extend rank = case(match == 'exact', 0, lfull startswith \"vm-app\" and n == 3, 1, lfull startswith \"vm-app\", 2, n == 3, 3, 4)", text);
        Assert.Contains("order by rank asc, name asc, id asc", text);
    }

    [Theory]
    [InlineData("hostname\nwhoami\n", 2)]
    [InlineData("hostname\nwhoami", 2)]
    [InlineData("hostname\r\nwhoami\r\n", 2)]
    [InlineData("hostname", 1)]
    [InlineData("hostname\n\n", 2)]
    public async Task B2IATrailingNewlineIsNotCountedAsALine(string script, int lines)
    {
        var azure = new FakeReader();
        azure.Graph["run-targets"] = $"[{VmTarget("vm-app-01", "Windows")}]";
        var (report, _) = await Run(azure, "run", $"{Rg}/providers/Microsoft.Compute/virtualMachines/vm-app-01", "--script", script);
        Assert.Equal(lines, ((RunDetails)report.Details!).Script.Lines);
        Assert.Contains($", {lines} line(s), ", Render(report));
    }

    [Theory]
    [InlineData("PowerState/deallocated", true)]
    [InlineData("PowerState/stopped", true)]
    [InlineData("PowerState/deallocating", false)]
    [InlineData("PowerState/running", false)]
    public void B2IAStoppedVmIsSaidInTheFirstSentenceWhateverElseWasFound(string power, bool said)
    {
        var row = VmRow.Replace("PowerState/running", power);
        var unread = ResourceCheck.Evaluate(Check(resource: row, healthOutcome: new(SourceWords.QueryFailed, null, "HTTP 409")), false);
        Assert.Equal(said, unread.Answer.StartsWith($"vm-app-01 is stopped (power state {power} when read). Can't yet tell whether vm-app-01 is healthy", StringComparison.Ordinal));
        var failedWrite = ResourceCheck.Evaluate(Check(resource: row, activity: Activity("Failed")), false);
        Assert.Equal(said, failedWrite.Answer.StartsWith($"vm-app-01 is stopped (power state {power} when read). ", StringComparison.Ordinal));
        Assert.DoesNotContain("user", unread.Answer.Split(". ")[0], StringComparison.OrdinalIgnoreCase);
    }
}

// ---- A task that is started before another await is never left unobserved ----

[Collection("AzOps unobserved task check")]
public class StartedTaskUnobservedTests
{
    [Theory]
    [InlineData("check", "vm-app-01")]
    [InlineData("conn", "10.0.1.4")]
    public async Task AReadThatFailsAfterTheCommandAlreadyFailedLeavesNoUnobservedException(string command, string target)
    {
        const string marker = "batch-2 synthetic failure";
        var unobserved = 0;
        void Drain()
        {
            for (var i = 0; i < 3; i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }
        }
        Drain();
        void Count(object? _, UnobservedTaskExceptionEventArgs e)
        {
            if (e.Exception.Flatten().InnerExceptions.Any(x => x.Message == marker))
                Interlocked.Increment(ref unobserved);
        }
        TaskScheduler.UnobservedTaskException += Count;
        try
        {
            async Task OnceAsync()
            {
                var azure = new FakeReader { FailEverything = new InvalidOperationException(marker) };
                string[] args = command == "conn" ? ["conn", target, "10.0.2.5", "443"] : [command, target];
                var context = new TriageContext(azure, TriageArgs.Parse(args)!, DateTimeOffset.Parse("2026-12-06T04:00:00Z"), CancellationToken.None);
                var thrown = await Assert.ThrowsAsync<InvalidOperationException>(() => Triage.DispatchAsync(context));
                Assert.Equal(marker, thrown.Message);
                // The Resource Graph read was started first and fails after the command has already thrown.
                Assert.Contains(azure.Calls, c => c.StartsWith("graph:", StringComparison.Ordinal));
            }
            await OnceAsync();
            await Task.Delay(200);
            Drain();
            Assert.Equal(0, unobserved);
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= Count;
        }
    }
}
