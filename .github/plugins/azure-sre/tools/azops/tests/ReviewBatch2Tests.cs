using System.Text.Json;

namespace AzOps.Tests;

/// <summary>The reproductions of the read-only review of batch 2, and the same kind of case found next to them.</summary>
public partial class TriageTests
{
    // ---- 1. A role assignment operation that did not succeed is not a change of access ----

    [Theory]
    [InlineData("delete", "Failed", "0 succeeded, 1 failed, 0 with no success or failure on record")]
    [InlineData("delete", "Canceled", "0 succeeded, 0 failed, 1 with no success or failure on record")]
    [InlineData("delete", "Accepted", "0 succeeded, 0 failed, 1 with no success or failure on record")]
    [InlineData("write", "Failed", "0 succeeded, 1 failed, 0 with no success or failure on record")]
    [InlineData("write", "Started", "0 succeeded, 0 failed, 1 with no success or failure on record")]
    public void RB2ARoleAssignmentOperationThatDidNotSucceedIsAnAttempt(string verb, string status, string tally)
    {
        var report = CheckActivity(Act($"Microsoft.Authorization/roleAssignments/{verb}", status, "o1", "c1", "2026-12-05T03:20:00Z", id: RoleId));
        var line = Assert.Single(report.Conclusion, c => c.Contains("ole assignment", StringComparison.Ordinal));
        Assert.Contains($"roleAssignments/{verb}: {tally}", line);
        Assert.Contains($"status {status}", line);
        Assert.EndsWith($"status {status}. None of them has the status Succeeded on record. Which role and which principal is not in these records, and who has access now was not read.", line);
        Assert.DoesNotContain("1 deleted", line);
        Assert.DoesNotContain("created or updated", line);
        Assert.DoesNotContain("access changed", line);
    }

    [Fact]
    public void RB2ASucceededAndFailedRoleAssignmentOperationsAreCountedApart()
    {
        var report = CheckActivity(
            Act(RoleDelete, "Succeeded", "o1", "c1", "2026-12-05T03:20:00Z", id: RoleId),
            Act(RoleDelete, "Failed", "o2", "c2", "2026-12-05T03:21:00Z", id: RoleId),
            Act(RoleDelete, "Accepted", "o3", "c3", "2026-12-05T03:22:00Z", id: RoleId));
        var line = Assert.Single(report.Conclusion, c => c.Contains("ole assignment", StringComparison.Ordinal));
        Assert.Contains("roleAssignments/write: 0 succeeded, 0 failed, 0 with no success or failure on record; roleAssignments/delete: 1 succeeded, 1 failed, 1 with no success or failure on record.", line);
        Assert.DoesNotContain("None of them", line);
        Assert.Contains("who has access now was not read", line);
    }

    [Theory]
    [InlineData("delete")]
    [InlineData("write")]
    public void RB2AOnlyTheCountsSayWhichKindSucceeded(string verb)
    {
        var report = CheckActivity(Act($"Microsoft.Authorization/roleAssignments/{verb}", "Succeeded", "o1", "c1", "2026-12-05T03:20:00Z", id: RoleId));
        var line = Assert.Single(report.Conclusion, c => c.Contains("ole assignment", StringComparison.Ordinal));
        var other = verb == "write" ? "delete" : "write";
        Assert.Contains($"roleAssignments/{verb}: 1 succeeded, 0 failed, 0 with no success or failure on record", line);
        Assert.Contains($"roleAssignments/{other}: 0 succeeded, 0 failed, 0 with no success or failure on record", line);
        // No sentence says what a write or a delete did: with one kind on record it would speak of the other too.
        foreach (var word in new[] { "created", "updated", "removed", "succeeded write", "succeeded delete", "access changed" })
            Assert.DoesNotContain(word, line);
        Assert.EndsWith("status Succeeded. Which role and which principal is not in these records, and who has access now was not read.", line);
    }

    // ---- 2. One final record is the end of one open row at most ----

    private static string By(string row, string caller) => row.Replace("00000000-0000-0000-0000-0000000000bb", caller, StringComparison.Ordinal);

    public static TheoryData<string, string[], int> RowsThatCannotBePairedOneToOne => new()
    {
        { "one end for two open rows", [Act(Restart, "Accepted", "a1", "c1", "2026-12-05T03:20:00Z"), Act(Restart, "Accepted", "a2", "c1", "2026-12-05T03:20:10Z"),
            Act(Restart, "Succeeded", "o1", "c1", "2026-12-05T03:20:30Z")], 2 },
        { "an end without an operation ID", [Act(Restart, "Accepted", "a1", "c1", "2026-12-05T03:20:00Z"), Act(Restart, "Succeeded", "", "c1", "2026-12-05T03:20:30Z")], 1 },
        { "an open row without an operation ID", [Act(Restart, "Accepted", "", "c1", "2026-12-05T03:20:00Z"), Act(Restart, "Succeeded", "o1", "c1", "2026-12-05T03:20:30Z")], 0 },
        { "two callers", [Act(Restart, "Accepted", "a1", "c1", "2026-12-05T03:20:00Z"),
            By(Act(Restart, "Succeeded", "o1", "c1", "2026-12-05T03:20:30Z"), "00000000-0000-0000-0000-0000000000ee")], 1 },
        { "one usable end and one without an operation ID", [Act(Restart, "Accepted", "a1", "c1", "2026-12-05T03:20:00Z"),
            Act(Restart, "Succeeded", "o1", "c1", "2026-12-05T03:20:30Z"), Act(Restart, "Succeeded", "", "c1", "2026-12-05T03:20:40Z")], 1 }
    };

    [Theory]
    [MemberData(nameof(RowsThatCannotBePairedOneToOne))]
    public void RB2BAnEndIsNamedOnlyWhenTheMatchIsOneToOne(string why, string[] rows, int openWithId)
    {
        var report = CheckActivity(rows);
        var line = ChangesLine(report);
        Assert.False(line.Contains("exactly one other record", StringComparison.Ordinal), why + ": " + line);
        if (openWithId > 0)
            Assert.True(line.Contains($"{openWithId} accepted or started with no final status on record, so whether they finished can't be confirmed", StringComparison.Ordinal), why + ": " + line);
        var action = Assert.Single(report.Conclusion, c => c.StartsWith("Latest action", StringComparison.Ordinal));
        Assert.DoesNotContain("another record with the same correlation ID", action);
    }

    [Fact]
    public void RB2BAPairedStartAndEndAreOneActionAndUnpairedRowsThatShareACorrelationIdAreNotCountedAsActions()
    {
        var paired = CheckActivity(Act(Restart, "Accepted", "a1", "c1", "2026-12-05T03:20:00Z"), Act(Restart, "Succeeded", "o1", "c1", "2026-12-05T03:20:30Z"));
        Assert.EndsWith("status Succeeded. 1 action(s) are on record in the last 7d.", Assert.Single(paired.Conclusion, c => c.StartsWith("Latest action", StringComparison.Ordinal)));
        var shared = CheckActivity(Act(Restart, "Accepted", "a1", "c1", "2026-12-05T03:20:00Z"), Act(Restart, "Accepted", "a2", "c1", "2026-12-05T03:20:10Z"),
            Act(Restart, "Succeeded", "o1", "c1", "2026-12-05T03:20:30Z"));
        var line = Assert.Single(shared.Conclusion, c => c.StartsWith("Latest action", StringComparison.Ordinal));
        Assert.EndsWith("3 action record(s) are on record; some share a correlation ID, so they may be fewer actions than records in the last 7d.", line);
        Assert.DoesNotContain("3 action(s) are on record", line);
        // Two restarts that share nothing are two actions.
        var apart = CheckActivity(Act(Restart, "Succeeded", "o1", "c1", "2026-12-05T03:20:00Z"), Act(Restart, "Succeeded", "o2", "c2", "2026-12-05T03:30:00Z"));
        Assert.EndsWith("2 action(s) are on record in the last 7d.", Assert.Single(apart.Conclusion, c => c.StartsWith("Latest action", StringComparison.Ordinal)));
    }

    [Fact]
    public void RB2BARecordWithoutAnOperationIdIsNotSaidToHaveOne()
    {
        var report = CheckActivity(Act(Restart, "Accepted", "a1", "c1", "2026-12-05T03:20:00Z"), Act(Restart, "Succeeded", "", "c1", "2026-12-05T03:20:01Z"));
        var line = Assert.Single(report.Conclusion, c => c.StartsWith("Latest action", StringComparison.Ordinal));
        Assert.EndsWith("2 action record(s) are on record; some share a correlation ID, so they may be fewer actions than records in the last 7d.", line);
        Assert.DoesNotContain("operation ID", line);
        Assert.Contains(report.Basis, b => b.StartsWith("Activity Log event without an operation ID: ", StringComparison.Ordinal));
    }

    // ---- 3. Failed Policy rows are counted apart and never merged ----

    private const string RefusedWrite = "RequestDisallowedByPolicy";

    private static string PolicyRow(string effect, string time, string? errorCode = "InternalServerError") =>
        By(Act($"Microsoft.Authorization/policies/{effect}/action", "Failed", "p1", "c1", time, category: "Policy", errorCode: errorCode), "00000000-0000-0000-0000-0000000000ee");

    public static TheoryData<string, string[]> OneFailedOperationAndOneFailedPolicyRow => new()
    {
        // The review's table: a refused write, and a failed Policy row of another caller with another error code.
        { "modify, 1 second later", [Act(VmWrite, "Failed", "o1", "c1", "2026-12-05T03:20:00Z", errorCode: RefusedWrite), PolicyRow("modify", "2026-12-05T03:20:01Z")] },
        { "audit, 60 seconds later", [Act(VmWrite, "Failed", "o1", "c1", "2026-12-05T03:20:00Z", errorCode: RefusedWrite), PolicyRow("audit", "2026-12-05T03:21:00Z")] },
        { "audit, 61 seconds later", [Act(VmWrite, "Failed", "o1", "c1", "2026-12-05T03:20:00Z", errorCode: RefusedWrite), PolicyRow("audit", "2026-12-05T03:21:01Z")] },
        { "deny, 60 seconds earlier", [Act(VmWrite, "Failed", "o1", "c1", "2026-12-05T03:20:00Z", errorCode: RefusedWrite), PolicyRow("deny", "2026-12-05T03:19:00Z")] },
        // The same caller, the same second, no error code on the Policy row: still two numbers.
        { "deny, same second and caller", [Act(VmWrite, "Failed", "o1", "c1", "2026-12-05T03:20:00Z", errorCode: RefusedWrite),
            Act("Microsoft.Authorization/policies/deny/action", "Failed", "p1", "c1", "2026-12-05T03:20:00Z", category: "Policy")] },
        // The first review's cases.
        { "a restart that failed for another reason, a deny an hour later", [Act(Restart, "Failed", "o1", "c1", "2026-12-05T03:00:00Z", errorCode: "InternalServerError"),
            Act("Microsoft.Authorization/policies/deny/action", "Failed", "p1", "c1", "2026-12-05T04:00:00Z", category: "Policy")] },
        { "a write with no error code", [Act(VmWrite, "Failed", "o1", "c1", "2026-12-05T03:00:00Z"),
            Act("Microsoft.Authorization/policies/deny/action", "Failed", "p1", "c1", "2026-12-05T03:00:00Z", category: "Policy")] }
    };

    [Theory]
    [MemberData(nameof(OneFailedOperationAndOneFailedPolicyRow))]
    public void RB2CAFailedPolicyRowIsNeverMergedIntoAFailedOperationOrAddedToIt(string why, string[] rows)
    {
        var report = CheckActivity(rows);
        var details = (CheckDetails)report.Details!;
        Assert.True((1, 1) == (details.FailedOperations, details.FailedPolicyRows), why);
        Assert.Contains("1 operation(s) failed in the last 7d", report.Answer);
        Assert.Contains("1 Activity Log row(s) of the Policy category have the status Failed in the last 7d", report.Answer);
        Assert.Contains(PolicyNote, report.Answer);
        Assert.Contains("2 Activity Log operation(s) with an operation ID (0 succeeded, 1 failed, 1 with rows of the Policy category only); " +
            "1 Activity Log row(s) of the Policy category with the status Failed, which are log rows and not operations", ChangesLine(report));
        var text = report.Answer + string.Join('\n', report.Basis.Concat(report.Conclusion));
        Assert.DoesNotContain("2 operation(s) failed", text);
        Assert.DoesNotContain("already counted", text);
        // Both are listed, each under its own unit.
        Assert.Single(report.Basis, b => b.StartsWith("Activity Log operation: ", StringComparison.Ordinal) && b.Contains("status Failed", StringComparison.Ordinal));
        Assert.Single(report.Basis, b => b.StartsWith("Activity Log row of the Policy category: Microsoft.Authorization/policies/", StringComparison.Ordinal) && b.Contains("status Failed", StringComparison.Ordinal));
    }

    // ---- 3b. Failed Policy rows are counted from the events, before grouping (review round 3) ----

    private static string A(string op, string time) => Act(VmWrite, "Failed", op, "c1", time, errorCode: RefusedWrite);
    private static string B(string op, string time) => Act("Microsoft.Authorization/policies/deny/action", "Failed", op, "c1", time, category: "Policy");
    private static string C(string op, string time) => Act("Microsoft.Authorization/policies/modify/action", "Failed", op, "c1", time, category: "Policy");

    public static TheoryData<string, string[], int, int, int, string?> FailedRowsThatShareAnOperationId => new()
    {
        { "A then B, one operation ID", [A("o1", "2026-12-05T03:20:00Z"), B("o1", "2026-12-05T03:20:01Z")], 1, 0, 1, "deny" },
        { "B then A, one operation ID", [B("o1", "2026-12-05T03:20:00Z"), A("o1", "2026-12-05T03:20:01Z")], 1, 0, 1, "deny" },
        { "B then C, one operation ID", [B("o1", "2026-12-05T03:20:00Z"), C("o1", "2026-12-05T03:20:01Z")], 0, 0, 2, "modify" },
        { "B then C, two operation IDs", [B("o1", "2026-12-05T03:20:00Z"), C("o2", "2026-12-05T03:20:01Z")], 0, 0, 2, "modify" },
        { "B then C, no operation ID", [B("", "2026-12-05T03:20:00Z"), C("", "2026-12-05T03:20:01Z")], 0, 0, 2, "modify" },
        // The same kind of case: three rows under one operation ID, and a failed write without an operation ID.
        { "B, A, C, one operation ID", [B("o1", "2026-12-05T03:20:00Z"), A("o1", "2026-12-05T03:20:01Z"), C("o1", "2026-12-05T03:20:02Z")], 1, 0, 2, "modify" },
        { "A and B, no operation ID", [A("", "2026-12-05T03:20:00Z"), B("", "2026-12-05T03:20:01Z")], 0, 1, 1, "deny" }
    };

    [Theory]
    [MemberData(nameof(FailedRowsThatShareAnOperationId))]
    public void RB3FailedPolicyRowsAreCountedAsRowsWhateverOperationIdTheyShare(string why, string[] rows, int operations, int events, int policyRows, string? latest)
    {
        var report = CheckActivity(rows);
        // JSON, as it is printed.
        using var doc = JsonDocument.Parse(Render(report, json: true));
        var details = doc.RootElement.GetProperty("details");
        Assert.True((operations, events, policyRows) == (details.GetProperty("failedOperations").GetInt32(),
            details.GetProperty("failedEventsWithoutOperationId").GetInt32(), details.GetProperty("failedPolicyRows").GetInt32()), why);
        // Text: the first sentence names both kinds, each with its own number.
        var answer = doc.RootElement.GetProperty("answer").GetString()!;
        var text = Render(report);
        Assert.Contains($"{policyRows} Activity Log row(s) of the Policy category have the status Failed in the last 7d, the latest Microsoft.Authorization/policies/{latest}/action at ", answer);
        Assert.Contains(PolicyNote, answer);
        if (operations > 0)
            Assert.Contains($"{operations} operation(s) failed in the last 7d ({operations} of them with the error code RequestDisallowedByPolicy), the latest {VmWrite} at ", answer);
        else
            Assert.DoesNotContain("operation(s) failed", answer);
        if (events > 0)
            Assert.Contains($"{events} event(s) without an operation ID have the status Failed in the last 7d ({events} of them with the error code RequestDisallowedByPolicy)", answer);
        // Basis keeps the two units apart and lists every failed Policy row.
        var line = ChangesLine(report);
        Assert.Contains($"; {policyRows} Activity Log row(s) of the Policy category with the status Failed, which are log rows and not operations, and are not added to the failed operations or events", line);
        Assert.Contains($"{operations} failed", line);
        Assert.Equal(policyRows, report.Basis.Count(b => b.StartsWith("Activity Log row of the Policy category: ", StringComparison.Ordinal)));
        Assert.Equal(operations + events, report.Basis.Count(b => b.StartsWith("Activity Log ", StringComparison.Ordinal) && !b.Contains("of the Policy category", StringComparison.Ordinal) &&
            b.Contains($"{VmWrite}, status Failed", StringComparison.Ordinal) && b.Contains("error code RequestDisallowedByPolicy", StringComparison.Ordinal)));
        Assert.DoesNotContain($"{operations + events + policyRows} operation(s) failed", text);
    }

    [Fact]
    public void RB3AnActionOrARoleAssignmentThatSharesAnOperationIdWithAPolicyRowIsStillReported()
    {
        // The Policy row is the later failed event of the same operation ID; it does not decide for the action.
        var report = CheckActivity(Act(Restart, "Succeeded", "o1", "c1", "2026-12-05T03:20:00Z"), B("o1", "2026-12-05T03:20:01Z"),
            Act(RoleDelete, "Succeeded", "o2", "c2", "2026-12-05T03:25:00Z", id: RoleId),
            Act("Microsoft.Authorization/policies/deny/action", "Failed", "o2", "c2", "2026-12-05T03:25:01Z", category: "Policy", id: RoleId));
        Assert.Contains(report.Conclusion, c => c.StartsWith($"Latest action with an Activity Log record (a restart is one, for example): {Restart} by ", StringComparison.Ordinal) &&
            c.Contains("status Succeeded. 1 action(s) are on record", StringComparison.Ordinal));
        Assert.Contains("roleAssignments/delete: 1 succeeded, 0 failed, 0 with no success or failure on record", Assert.Single(report.Conclusion, c => c.StartsWith("Role assignment operations", StringComparison.Ordinal)));
        var details = (CheckDetails)report.Details!;
        Assert.Equal((0, 1), (details.FailedOperations, details.FailedPolicyRows));
        // One operation ID on one resource is one operation, whatever the categories of its rows.
        Assert.Contains("1 Activity Log operation(s) with an operation ID (1 succeeded, 0 failed); 1 Activity Log row(s) of the Policy category with the status Failed", ChangesLine(report));
        Assert.Equal(1, details.ActivityOperations);
    }

    // ---- 3c. The number of operations is one per resource and operation ID, whatever the category (review round 4) ----

    private static (int Operations, int Events, string Source, string Line, JsonElement Details) Totals(params string[] rows)
    {
        var report = CheckActivity(rows);
        using var doc = JsonDocument.Parse(Render(report, json: true));
        var details = doc.RootElement.GetProperty("details").Clone();
        return (details.GetProperty("activityOperations").GetInt32(), details.GetProperty("activityEventsWithoutOperationId").GetInt32(),
            Assert.Single(report.Sources, s => s.Source == "Activity Log").Detail, ChangesLine(report), details);
    }

    [Theory]
    [InlineData("A, B, one operation ID", "A:w,B:w", 1, 0, 1, 1)]
    [InlineData("B, A, one operation ID", "B:w,A:w", 1, 0, 1, 1)]
    [InlineData("B, C, one operation ID", "B:w,C:w", 1, 0, 0, 2)]
    [InlineData("B, C, two operation IDs", "B:w,C:x", 2, 0, 0, 2)]
    [InlineData("B, C, no operation ID", "B:,C:", 0, 2, 0, 2)]
    public void RB4TheNumberOfOperationsIsOnePerResourceAndOperationId(string why, string input, int operations, int events, int failedOperations, int failedPolicyRows)
    {
        var rows = input.Split(',').Select((r, i) => (Kind: r[0], Id: r[2..], Time: $"2026-12-05T03:20:0{i}Z"))
            .Select(r => r.Kind == 'A' ? A(r.Id, r.Time) : r.Kind == 'B' ? B(r.Id, r.Time) : C(r.Id, r.Time)).ToArray();
        var t = Totals(rows);
        Assert.True((operations, events) == (t.Operations, t.Events), why);
        Assert.Equal((failedOperations, failedPolicyRows), (t.Details.GetProperty("failedOperations").GetInt32(), t.Details.GetProperty("failedPolicyRows").GetInt32()));
        // The JSON list has one row per operation and per event without an ID, and no more.
        Assert.Equal(operations + events, t.Details.GetProperty("operations").GetArrayLength());
        Assert.StartsWith($"{operations} operation(s) with an operation ID and {events} event(s) without one between ", t.Source);
        Assert.Contains($"): {operations} Activity Log operation(s) with an operation ID (", t.Line);
        if (events > 0)
            Assert.Contains($"; {events} Activity Log event(s) without an operation ID (", t.Line);
    }

    [Fact]
    public void RB4TheNumberOfOperationsIsWhatItWasBeforeForAnyMixOfRows()
    {
        // What the rule has always been, worked out here without azops: every in-scope row, one per operation ID
        // (letter case ignored) on this resource, and one per row that has no operation ID.
        var kinds = new (string Operation, string Category)[]
        {
            (VmWrite, "Administrative"), (Restart, "Administrative"), ("Microsoft.Authorization/policies/deny/action", "Policy"),
            ("Microsoft.Authorization/policies/modify/action", "Policy"), ("Microsoft.Authorization/policies/audit/action", "Policy")
        };
        var statuses = new[] { "Started", "Accepted", "Succeeded", "Failed" };
        var ids = new[] { "", "o1", "O1", "o2", "o3" };
        var random = new Random(20261227);
        for (var round = 0; round < 300; round++)
        {
            var picked = Enumerable.Range(0, random.Next(1, 8)).Select(i => (Kind: kinds[random.Next(kinds.Length)], Status: statuses[random.Next(statuses.Length)],
                Id: ids[random.Next(ids.Length)], Time: $"2026-12-05T03:{random.Next(10, 60)}:{random.Next(10, 60)}Z")).ToArray();
            var rows = picked.Select(r => Act(r.Kind.Operation, r.Status, r.Id, "c1", r.Time, category: r.Kind.Category,
                errorCode: r.Status == "Failed" && r.Kind.Category != "Policy" ? RefusedWrite : null)).ToArray();
            var operations = picked.Where(r => r.Id.Length > 0).Select(r => r.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            var events = picked.Count(r => r.Id.Length == 0);
            var t = Totals(rows);
            var why = string.Join(" | ", picked.Select(r => $"{r.Kind.Category} {r.Status} '{r.Id}'"));
            Assert.True((operations, events) == (t.Operations, t.Events), why);
            Assert.True(operations + events == t.Details.GetProperty("operations").GetArrayLength(), why);
            Assert.True(t.Source.StartsWith($"{operations} operation(s) with an operation ID and {events} event(s) without one between ", StringComparison.Ordinal), why);
            Assert.True(t.Line.Contains($"): {operations} Activity Log operation(s) with an operation ID (", StringComparison.Ordinal), why);
            // The breakdown is worked out on its own, and each part of it is checked on its own too.
            var failedPolicyRows = picked.Count(r => r.Kind.Category == "Policy" && r.Status == "Failed");
            var failedOperations = picked.Where(r => r.Kind.Category != "Policy" && r.Id.Length > 0).GroupBy(r => r.Id, StringComparer.OrdinalIgnoreCase).Count(g => g.Any(r => r.Status == "Failed"));
            var failedEvents = picked.Count(r => r.Kind.Category != "Policy" && r.Id.Length == 0 && r.Status == "Failed");
            Assert.True((failedOperations, failedEvents, failedPolicyRows) == (t.Details.GetProperty("failedOperations").GetInt32(),
                t.Details.GetProperty("failedEventsWithoutOperationId").GetInt32(), t.Details.GetProperty("failedPolicyRows").GetInt32()), why);
        }
    }

    // ---- 4. One read of a NIC is refused and the other answered ----

    [Fact]
    public void RB2DARefusedRouteReadDoesNotUnsayTheNsgRulesThatWereRead()
    {
        var e = InSubnets(Evidence(dstNsg: TagNsg("Inbound", "Deny")), SubnetA, SubnetB) with { DstRoutes = Refused("NicMustBeAttachedToRunningVm") };
        e = e with { Destination = e.Destination with { VmId = VmB } };
        var report = ConnEvaluator.Evaluate(e, false);
        Assert.Equal("WouldBlock", Details(report).Current);
        var line = Assert.Single(report.Conclusion, c => c.StartsWith("The destination 10.0.2.5: ", StringComparison.Ordinal));
        Assert.StartsWith("The destination 10.0.2.5: Azure answered NicMustBeAttachedToRunningVm to the read of its effective routes, which", line);
        Assert.EndsWith("Its current routes can't be read, so that is not evaluated. The read of its effective NSG rules answered.", line);
        Assert.DoesNotContain("routes and NSG rules", line);
        Assert.DoesNotContain("is not running", string.Join('\n', report.Conclusion.Concat(report.Sources.Select(s => s.Detail))));
        var sources = report.Sources.Where(s => s.Source.StartsWith("Destination NIC effective", StringComparison.Ordinal)).ToArray();
        Assert.Equal([SourceWords.NotApplicable, SourceWords.Queried], sources.Select(s => s.Status).Order());
        Assert.Contains("Azure gives effective routes only for a NIC attached to a running VM", Assert.Single(sources, s => s.Status == SourceWords.NotApplicable).Detail);
    }

    [Fact]
    public void RB2DARefusedNsgReadAloneIsSaidForTheNsgRules()
    {
        var report = ConnEvaluator.Evaluate(Evidence() with { SrcNsg = Refused("NicMustBeAttachedToRunningVm") }, false);
        var line = Assert.Single(report.Conclusion, c => c.StartsWith("The source 10.0.1.4: ", StringComparison.Ordinal));
        Assert.StartsWith("The source 10.0.1.4: Azure answered NicMustBeAttachedToRunningVm to the read of its effective NSG rules, which", line);
        Assert.Contains("Resource Graph lists no VM for this NIC", line);
        Assert.EndsWith("Its current NSG rules can't be read, so that is not evaluated. The read of its effective routes answered.", line);
        Assert.Equal("Unknown", Details(report).Current);
        Assert.DoesNotContain(report.Conclusion, c => c.StartsWith("The destination 10.0.2.5: ", StringComparison.Ordinal));
    }

    [Fact]
    public void RB2DAReadThatAnsweredIsNotSaidToBeUsedWhenNothingWasEvaluated()
    {
        // No port: NSG rules are read and not evaluated.
        var report = ConnEvaluator.Evaluate(Evidence(port: -1) with { DstRoutes = Refused("NicMustBeAttachedToRunningVm") }, false);
        var text = string.Join('\n', report.Conclusion);
        Assert.Contains("were not evaluated", text);
        Assert.DoesNotContain("is used", text);
        var line = Assert.Single(report.Conclusion, c => c.StartsWith("The destination 10.0.2.5: ", StringComparison.Ordinal));
        Assert.EndsWith("The read of its effective NSG rules answered.", line);
    }

    // ---- h. An application rule Deny when a protocol was asked ----

    [Fact]
    public void RB2HAnApplicationRuleDenyIsStillMentionedWhenTheQuestionNamesTcp()
    {
        var row = AppRow("Deny", 7);
        row["Protocol"] = "HTTPS";
        var report = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-application", row)]) with { Protocol = "TCP" }, false);
        Assert.Equal("Inconclusive", report.Verdict);
        var line = Assert.Single(report.Conclusion, c => c.StartsWith("Application rules: ", StringComparison.Ordinal));
        Assert.StartsWith("Application rules: 7 Deny record(s) in 1 row group(s) from the source 10.0.1.4", line);
        Assert.EndsWith("They do not decide the answer, and the list is a sample of at most 50 row groups from each workspace query.", line);
    }

    // ---- k. No flow record, and another log answered ----

    [Fact]
    public void RB2KNoFlowRecordIsSaidAsPossiblyNotWrittenYetWhenAnotherLogDecidedTheAnswer()
    {
        foreach (var action in new[] { "Allow", "Deny" })
        {
            var report = ConnEvaluator.Evaluate(Evidence([Coverage(), Leg("conn-fw-network", FwRow(action, 4)), Leg("conn-nta-flows")], flowLogs: FlowLogForNicA), false);
            Assert.Equal(action + "Observed", report.Verdict);
            Assert.Single(report.Conclusion, c => c.EndsWith("No flow record was returned, which can also mean that records of the last hour are not written yet.", StringComparison.Ordinal));
        }
        // In the Inconclusive answer it is said once, in the answer.
        var none = ConnEvaluator.Evaluate(Evidence([Leg("conn-table-coverage"), Leg("conn-nta-flows")], flowLogs: FlowLogForNicA), false);
        Assert.DoesNotContain(none.Conclusion, c => c.Contains("The time range includes the last hour", StringComparison.Ordinal));
    }
}
