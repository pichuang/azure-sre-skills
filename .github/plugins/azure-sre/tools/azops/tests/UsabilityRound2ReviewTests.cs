using System.Text.Json;
using Azure;

namespace AzOps.Tests;

// Review of the second usability round: each test is one counterexample the reviewer gave.
public partial class TriageTests
{
    private const string UserAOid = "00000000-0000-0000-0000-0000000000a1";
    private const string UserBOid = "00000000-0000-0000-0000-0000000000b1";
    private const string AppObjectId2 = "00000000-0000-0000-0000-0000000000ab";
    private const string AppClientId2 = "00000000-0000-0000-0000-0000000000cd";

    private static string Sp(string oid, string appId, string name) =>
        $$"""{"@odata.type":"#microsoft.graph.servicePrincipal","id":"{{oid}}","appId":"{{appId}}","displayName":"{{name}}"}""";
    private static string User(string oid, string name) =>
        $$"""{"@odata.type":"#microsoft.graph.user","id":"{{oid}}","displayName":"{{name}}"}""";

    // ---- 1: a delegated user's object ID is not the object ID of the client application ----

    [Fact]
    public void R1ADelegatedUsersObjectIdIsNotShownAsTheClientApplications()
    {
        var e = WithChanges(Check(activity: $"[{Ev("2026-12-05T07:46:00Z", "Succeeded", UserAOid, "op-2", AppClientId)}]"),
            ChangeRow("2026-12-05T07:47:00Z", AppClientId)) with { Directory = Read($"[{User(UserAOid, "User A")}]") };
        var report = ResourceCheck.Evaluate(e, false);

        var record = Assert.Single(report.Conclusion, c => c.StartsWith("Latest change record:", StringComparison.Ordinal));
        Assert.Contains($"the record is filed under {AppClientId},", record);
        Assert.DoesNotContain(report.Conclusion.Concat(report.Basis), c => c.Contains("application; object ID", StringComparison.Ordinal) ||
            c.Contains($"an application (object ID {UserAOid}", StringComparison.Ordinal));
        Assert.Contains(report.Conclusion, c => c.StartsWith("Latest write or delete", StringComparison.Ordinal) && c.Contains($"by User A (object ID {UserAOid})"));
        // Without a directory entry the two IDs of one event are still not tied: the appid claim names the client.
        var bare = ResourceCheck.Evaluate(e with { Directory = null }, false);
        Assert.DoesNotContain(bare.Conclusion.Concat(bare.Basis), c => c.Contains("an application (object ID", StringComparison.Ordinal));
    }

    [Fact]
    public void R1TwoUsersOfOneClientStayTwoCallers()
    {
        var activity = $"[{Ev("2026-12-05T07:46:00Z", "Succeeded", UserAOid, "op-1", AppClientId)},{Ev("2026-12-05T07:50:00Z", "Succeeded", UserBOid, "op-2", AppClientId)}]";
        var e = WithChanges(Check(activity: activity), ChangeRow("2026-12-05T07:51:00Z", AppClientId)) with
            { Directory = Read($"[{User(UserAOid, "User A")},{User(UserBOid, "User B")}]") };
        var report = ResourceCheck.Evaluate(e, false);
        var callers = Assert.Single(report.Conclusion, c => c.StartsWith("Logged writes and deletes by caller", StringComparison.Ordinal));
        Assert.Contains($"User A (object ID {UserAOid}): 1", callers);
        Assert.Contains($"User B (object ID {UserBOid}): 1", callers);
        Assert.Contains(report.Conclusion, c => c.StartsWith("Latest change record:", StringComparison.Ordinal) && c.Contains($"filed under {AppClientId},"));
        Assert.All(((CheckDetails)report.Details!).Principals!, p => Assert.Null(p.AppId));
    }

    [Fact]
    public void R1ApplicationsWithOneNameAndDifferentIdsStaySeparate()
    {
        var activity = $"[{Ev("2026-12-05T07:46:00Z", "Succeeded", AppObjectId, "op-1")},{Ev("2026-12-05T07:50:00Z", "Succeeded", AppObjectId2, "op-2")}]";
        var e = Check(activity: activity) with { Directory = Read($"[{Sp(AppObjectId, AppClientId, "app-b")},{Sp(AppObjectId2, AppClientId2, "app-b")}]") };
        var callers = Assert.Single(ResourceCheck.Evaluate(e, false).Conclusion, c => c.StartsWith("Logged writes and deletes by caller", StringComparison.Ordinal));
        Assert.Contains($"object ID {AppObjectId}, application ID {AppClientId}): 1", callers);
        Assert.Contains($"object ID {AppObjectId2}, application ID {AppClientId2}): 1", callers);
    }

    [Fact]
    public void R1AnApplicationIdThatTwoEntriesClaimIsNotTiedToEither()
    {
        var e = WithChanges(Check(activity: $"[{Ev("2026-12-05T07:46:00Z", "Succeeded", AppObjectId, "op-1")}]"), ChangeRow("2026-12-05T07:47:00Z", AppClientId)) with
            { Directory = Read($"[{Sp(AppObjectId, AppClientId, "app-b")},{Sp(AppObjectId2, AppClientId, "app-c")}]") };
        var report = ResourceCheck.Evaluate(e, false);
        Assert.Contains(report.Conclusion, c => c.StartsWith("Latest change record:", StringComparison.Ordinal) && c.Contains($"filed under {AppClientId},"));

        // An entry that is not a service principal is named by its own ID and ties nothing.
        var application = e with { Directory = Read($$"""[{"@odata.type":"#microsoft.graph.application","id":"{{AppObjectId}}","appId":"{{AppClientId}}","displayName":"app-b"}]""") };
        var other = ResourceCheck.Evaluate(application, false);
        Assert.Contains(other.Conclusion, c => c.StartsWith("Latest change record:", StringComparison.Ordinal) && c.Contains($"filed under {AppClientId},"));
        Assert.Contains(other.Conclusion, c => c.StartsWith("Latest write or delete", StringComparison.Ordinal) && c.Contains($"by app-b (object ID {AppObjectId})"));
    }

    [Fact]
    public void R1RowsWithoutACallerAreUnattributed()
    {
        var row = $$"""{"eventTimestamp":"2026-12-05T07:46:00Z","resourceId":"{{VmId}}","operationId":"op-9","category":{"value":"Administrative"},"operationName":{"value":"Microsoft.Compute/virtualMachines/write"},"status":{"value":"Succeeded"} }""";
        var callers = Assert.Single(ResourceCheck.Evaluate(Check(activity: $"[{row}]"), false).Conclusion, c => c.StartsWith("Logged writes and deletes by caller", StringComparison.Ordinal));
        Assert.Contains("caller not reported (unattributed): 1", callers);
    }

    [Fact]
    public async Task R1TheDirectoryIsAskedOnlyForCallersOfThisResource()
    {
        var elsewhere = $"{Rg}/providers/Microsoft.Compute/virtualMachines/vm-other";
        var azure = new FakeReader
        {
            Graph = { ["resource-by-id"] = VmRow },
            Arm = r => r.Path.Contains("eventtypes", StringComparison.Ordinal)
                ? FakeReader.Items($"[{Ev("2026-12-05T07:46:00Z", "Succeeded", AppObjectId, "op-2", AppClientId)},{Ev("2026-12-05T07:46:00Z", "Succeeded", UserBOid, "op-3", resourceId: elsewhere)}]")
                : r.Path.Contains("ResourceHealth", StringComparison.Ordinal) ? FakeReader.Items(Health("Available")) : []
        };
        await Run(azure, "check", VmId);
        // The appid claim is not a directory object ID, and another resource's caller is not shown.
        Assert.Equal([AppObjectId], Assert.Single(azure.DirectoryRequests));
    }

    // ---- 2: only a write or delete on the same resource is compared, and closeness is not attribution ----

    [Fact]
    public void R2AReadNearTheRecordIsNotAMatchAndTheNearestWriteIsSaidWithItsDistance()
    {
        var activity = $"[{Ev("2026-12-05T15:08:00Z", "Succeeded", UserA, "op-1", operation: "Microsoft.Compute/virtualMachines/read")}," +
            $"{Ev("2026-12-05T14:59:00Z", "Accepted", "user-b@example.com", "op-2")}]";
        var report = ResourceCheck.Evaluate(WithChanges(Check(activity: activity), ChangeRow("2026-12-05T15:09:00Z", UserA)), false);
        var record = Assert.Single(report.Conclusion, c => c.StartsWith("Latest change record:", StringComparison.Ordinal));
        Assert.DoesNotContain("virtualMachines/read", record);
        Assert.Contains("No write or delete on this resource was logged within 5 minutes of it; the nearest one that was read is 10 minute(s) away", record);
        Assert.Contains("by user-b@example.com, status Accepted", record);
        Assert.Contains("does not show that this account made the change itself", record);
    }

    [Fact]
    public void R2AWriteCloseInTimeIsOnlyCloseInTime()
    {
        var report = ResourceCheck.Evaluate(WithChanges(Check(activity: $"[{Ev("2026-12-05T15:08:00Z", "Succeeded", UserA, "op-2")}]"),
            ChangeRow("2026-12-05T15:09:00Z", UserA)), false);
        var record = Assert.Single(report.Conclusion, c => c.StartsWith("Latest change record:", StringComparison.Ordinal));
        Assert.Contains("A write or delete on this resource was logged 1 minute(s) from it", record);
        Assert.Contains("Being close in time does not show that this operation made the change", record);
        Assert.Contains("is also filed under an account", record);
    }

    [Fact]
    public void R2WithChildrenOnlyAWriteOnTheRecordsOwnResourceIsCompared()
    {
        var child = $"{VmId}/extensions/ext-a";
        var activity = $"[{Ev("2026-12-05T15:08:00Z", "Succeeded", UserA, "op-1", resourceId: child)}]";
        var report = ResourceCheck.Evaluate(WithChanges(Check(activity: activity, children: true), ChangeRow("2026-12-05T15:09:00Z", UserA)), false);
        Assert.Contains(report.Conclusion, c => c.StartsWith("Latest change record:", StringComparison.Ordinal) &&
            c.Contains("No write or delete on this resource was logged within 5 minutes of it") && !c.Contains("was logged 1 minute(s) from it"));
    }

    [Fact]
    public void R2ACancelledWriteIsFinishedAndAnAcceptedOneIsNotConfirmed()
    {
        foreach (var status in new[] { "Canceled", "Cancelled", "Succeeded", "Failed" })
            Assert.DoesNotContain(ResourceCheck.Evaluate(Check(activity: $"[{Ev("2026-12-05T07:46:00Z", status, UserA, "op-2")}]"), false).Conclusion,
                c => c.StartsWith("Latest write or delete", StringComparison.Ordinal) && c.Contains("not confirmed", StringComparison.Ordinal));
        foreach (var status in new[] { "Accepted", "Started", "Running" })
            Assert.Contains(ResourceCheck.Evaluate(Check(activity: $"[{Ev("2026-12-05T07:46:00Z", status, UserA, "op-2")}]"), false).Conclusion,
                c => c.StartsWith("Latest write or delete", StringComparison.Ordinal) && c.Contains($"status {status} (whether it completed is not confirmed"));
    }

    [Fact]
    public void R2RecordsWithoutAResourceIdLimitWhatNoneMeans()
    {
        var loose = Ev("2026-12-05T15:08:00Z", "Succeeded", UserA, "op-1", resourceId: null);
        var report = ResourceCheck.Evaluate(WithChanges(Check(activity: $"[{loose}]"), ChangeRow("2026-12-05T15:09:00Z", UserA)), false);
        Assert.Contains(report.Conclusion, c => c.StartsWith("Latest change record:", StringComparison.Ordinal) &&
            c.Contains("within 5 minutes of it among the records that were read and name a resource"));
        Assert.Contains(report.Conclusion, c => c.StartsWith("Latest write or delete with an Activity Log record: none among the records that were read and name a resource", StringComparison.Ordinal) &&
            c.Contains("1 record(s) have no resource ID"));
        Assert.DoesNotContain(report.Conclusion, c => c.StartsWith("No operation or event was recorded for this resource", StringComparison.Ordinal));
        Assert.Equal(TriageReport.Partial, report.Status);
    }

    // ---- 3: a read that is only for names never stops the report or makes it partial ----

    private static FakeReader Healthy() => new()
    {
        Graph = { ["resource-by-id"] = VmRow },
        Arm = r => r.Path.Contains("eventtypes", StringComparison.Ordinal) ? FakeReader.Items($"[{Ev("2026-12-05T07:46:00Z", "Succeeded", AppObjectId, "op-2")}]")
            : r.Path.Contains("ResourceHealth", StringComparison.Ordinal) ? FakeReader.Items(Health("Available")) : []
    };

    private static TokenFailureException TokenFailed(bool beforeData = false) =>
        new(new TokenFailure("FAILED: could not get a token", "Synthetic reason.", "Synthetic fix.", ExitCode.Failure), beforeData);

    [Fact]
    public async Task R3ATokenFailureForNamesOnlyKeepsTheReportAndItsStatus()
    {
        var azure = Healthy();
        azure.Directory = _ => throw TokenFailed();
        azure.PageFor = q => q.Name == "resource-subscription" ? throw TokenFailed() : null;
        var (report, _) = await Run(azure, "check", VmId);
        Assert.Equal((TriageReport.Complete, "Healthy", (int)ExitCode.Success), (report.Status, report.Verdict, report.ExitCode));
        Assert.Contains(report.Conclusion, c => c.Contains($"by {AppObjectId}", StringComparison.Ordinal));
        Assert.Contains(report.Sources, s => s.Source == "Microsoft Graph (display names)" && s.Status == SourceWords.NotEvaluated);

        var similar = new FakeReader { PageFor = q => q.Name == "resolve-similar" ? throw TokenFailed() : null };
        var (missing, _) = await Run(similar, "check", "vm-ap-01");
        Assert.Equal((TriageReport.NeedsInput, NameResolver.NotFound), (missing.Status, missing.Verdict));
        Assert.Null(missing.Issue!.Similar);
    }

    [Fact]
    public async Task R3ACoreTokenFailureStillStopsTheCommand()
    {
        var core = Healthy();
        core.Arm = _ => throw TokenFailed();
        await Assert.ThrowsAsync<TokenFailureException>(() => Run(core, "check", VmId));
        // A failure before any data was read is the sign-in itself, whichever read met it.
        var first = Healthy();
        first.Directory = _ => throw TokenFailed(beforeData: true);
        await Assert.ThrowsAsync<TokenFailureException>(() => Run(first, "check", VmId));
    }

    [Fact]
    public async Task R3TheTimeLimitDuringANameReadIsNotAGap()
    {
        using var deadline = new CancellationTokenSource();
        var azure = Healthy();
        azure.Directory = _ =>
        {
            deadline.Cancel();
            throw new OperationCanceledException(deadline.Token);
        };
        var context = new TriageContext(azure, TriageArgs.Parse(["check", VmId])!, Now, deadline.Token);
        var report = await Triage.DispatchAsync(context);
        Assert.False(context.DeadlineHit);
        Assert.Equal((TriageReport.Complete, "Healthy", (int)ExitCode.Success), (report.Status, report.Verdict, report.ExitCode));
    }

    [Fact]
    public async Task R3CtrlCDuringANameReadStillStopsTheCommand()
    {
        using var user = new CancellationTokenSource();
        var azure = Healthy();
        azure.Directory = _ =>
        {
            user.Cancel();
            throw new OperationCanceledException(user.Token);
        };
        var context = new TriageContext(azure, TriageArgs.Parse(["check", VmId])!, Now, user.Token, userCancel: user.Token);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Triage.DispatchAsync(context));
    }

    // ---- 4: a failed read is "not applicable" only for the one confirmed answer; registration is a second fact ----

    [Theory]
    [InlineData(403, SourceWords.PermissionDenied)]
    [InlineData(500, SourceWords.QueryFailed)]
    public async Task R4AFailedDiagnosticReadWithTheSameCodeIsStillAGap(int http, string status)
    {
        var azure = Healthy();
        var arm = azure.Arm;
        azure.Arm = r => r.Path.Contains("diagnosticSettings", StringComparison.Ordinal)
            ? throw new RequestFailedException(http, "synthetic", "ResourceTypeNotSupported", null) : arm(r);
        var (report, _) = await Run(azure, "check", VmId);
        Assert.Equal((TriageReport.Partial, (int)ExitCode.Failure), (report.Status, report.ExitCode));
        Assert.Equal(status, Assert.Single(report.Sources, s => s.Source == "Diagnostic settings").Status);

        var unsupported = Healthy();
        unsupported.Arm = r => r.Path.Contains("diagnosticSettings", StringComparison.Ordinal)
            ? throw new RequestFailedException(400, "synthetic", "ResourceTypeNotSupported", null) : arm(r);
        var (fine, _) = await Run(unsupported, "check", VmId);
        Assert.Equal((TriageReport.Complete, (int)ExitCode.Success), (fine.Status, fine.ExitCode));
    }

    [Fact]
    public void R4AnUnregisteredProviderIsTheCauseOnlyWhenTheFailedReadSaysSo()
    {
        var notRegistered = Read("""[{"namespace":"Microsoft.ResourceHealth","registrationState":"NotRegistered"}]""");
        var denied = new Outcome<JsonElement[]>(SourceWords.PermissionDenied, null, "Azure request failed (HTTP 403, AuthorizationFailed).") { Code = "AuthorizationFailed", HttpStatus = 403 };
        var separate = ResourceCheck.Evaluate(Check(healthOutcome: denied) with { HealthProvider = notRegistered }, false);
        Assert.DoesNotContain("because the subscription has not registered", separate.Answer);
        Assert.DoesNotContain(separate.NextSteps, n => n.Contains("Running the check again does not help", StringComparison.Ordinal));
        Assert.Contains(separate.Unknown, u => u.Contains("why Resource Health could not be read", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(separate.Conclusion, c => c.Contains("Microsoft.ResourceHealth is NotRegistered", StringComparison.Ordinal) && c.Contains("does not say that this is the cause"));

        var stated = new Outcome<JsonElement[]>(SourceWords.QueryFailed, null, "Azure request failed (HTTP 409, MissingSubscriptionRegistration).") { Code = "MissingSubscriptionRegistration", HttpStatus = 409 };
        var cause = ResourceCheck.Evaluate(Check(healthOutcome: stated) with { HealthProvider = notRegistered }, false);
        Assert.Contains("because the subscription has not registered the Microsoft.ResourceHealth resource provider", cause.Answer);
        Assert.Contains(cause.NextSteps, n => n.Contains("Running the check again does not help", StringComparison.Ordinal));
    }

    // ---- 6: the command to copy names the one resource the hint is about ----

    [Fact]
    public void R6TheCommandToCopyUsesTheCandidatesResourceId()
    {
        var one = NameResolver.Decide("vm-app", PageOf(Candidate("partial", "vm-app-east")), 1).Issue!;
        var id = $"/subscriptions/{Sub}/resourceGroups/rg-example/providers/microsoft.compute/virtualmachines/vm-app-east";
        Assert.Contains(Triage.NameProblem("check", one).NextSteps, n => n.Contains($"azops check '{id}'", StringComparison.Ordinal) && n.Contains("azops did not choose it"));
        Assert.DoesNotContain(Triage.NameProblem("check", one).NextSteps, n => n.Contains("azops check 'vm-app-east'", StringComparison.Ordinal));
        Assert.Contains(Triage.NameProblem("conn", one).NextSteps, n => n.Contains($"the resource ID '{id}'", StringComparison.Ordinal));
        // An ID outside the allowed characters is never put in a command.
        var odd = NameResolver.Decide("vm-app", PageOf(Candidate("partial", "vm-app-01", rg: "rg example;x")), 1).Issue!;
        Assert.DoesNotContain(Triage.NameProblem("check", odd).NextSteps, n => n.Contains("rg example", StringComparison.Ordinal));
    }

    // ---- adopted suggestions ----

    [Fact]
    public async Task RSRunSaysWhenTheLookupOfOtherTypesWasCutShortAndLeavesOutVirtualMachines()
    {
        var page = PageOf(Candidate("exact", "arc-a", "microsoft.hybridcompute/machines"), Candidate("exact", "arc-a")) with { Truncated = true };
        var azure = new FakeReader { PageFor = q => q.Text.Contains("microsoft.compute/virtualmachines", StringComparison.Ordinal) ? null : page };
        var (report, _) = await Run(azure, "run", "arc-a", "--script", "hostname");
        Assert.Equal(RunPreview.TypeUnsupported, report.Verdict);
        Assert.Contains("microsoft.hybridcompute/machines", report.Answer);
        Assert.DoesNotContain("is of type microsoft.compute/virtualmachines", report.Answer);
        Assert.Contains("This lookup was cut short or did not cover every subscription", report.Answer);
    }

    [Fact]
    public async Task RSTheSubscriptionNameIsReadFromOnePageOnly()
    {
        var azure = Healthy();
        azure.PageFor = q => q.Name == "resource-subscription" ? new(FakeReader.Rows("""[{"name":"Sub One"}]"""), 5, true) : null;
        var (report, _) = await Run(azure, "check", VmId);
        Assert.Contains(report.Conclusion, c => c == "Subscription: Sub One.");
        Assert.Equal(TriageReport.Complete, report.Status);
    }

    [Fact]
    public void RSTheTimeIsCalledTotalTime()
    {
        using var writer = new StringWriter();
        TriageOutput.Write(writer, ResourceCheck.Evaluate(Check(), false) with { Timing = new(4.0, 150, false) }, false);
        Assert.Contains("\nTotal time\n  4.0 s (time limit 150 s)", writer.ToString().Replace("\r\n", "\n"));
        Assert.DoesNotContain("Azure query time", writer.ToString());
    }

    // ---- second review: the object ID of a record's own event decides who it is counted under ----

    private static string CallersOf(string activity, Outcome<JsonElement[]>? directory = null) =>
        Assert.Single(ResourceCheck.Evaluate(Check(activity: activity) with { Directory = directory }, false).Conclusion,
            c => c.StartsWith("Logged writes and deletes by caller", StringComparison.Ordinal));

    [Fact]
    public void RR1TwoUsersWithOneCallerTextAndDifferentObjectIdsStayTwoCallers()
    {
        var activity = $"[{Ev("2026-12-05T07:46:00Z", "Succeeded", "shared-caller", "op-1", AppClientId, oid: UserAOid)}," +
            $"{Ev("2026-12-05T07:50:00Z", "Succeeded", "shared-caller", "op-2", AppClientId, oid: UserBOid)}]";
        var callers = CallersOf(activity);
        Assert.Contains($"shared-caller (object ID {UserAOid}): 1", callers);
        Assert.Contains($"shared-caller (object ID {UserBOid}): 1", callers);
        Assert.DoesNotContain("shared-caller: 2", callers);
        // The latest write and a write near a change record are named by the same ID.
        var report = ResourceCheck.Evaluate(WithChanges(Check(activity: activity), ChangeRow("2026-12-05T07:51:00Z", UserA)), false);
        Assert.Contains(report.Conclusion, c => c.StartsWith("Latest write or delete", StringComparison.Ordinal) && c.Contains($"by shared-caller (object ID {UserBOid}) at"));
        Assert.Contains(report.Conclusion, c => c.StartsWith("Latest change record:", StringComparison.Ordinal) && c.Contains($"by shared-caller (object ID {UserBOid}), status"));
    }

    [Fact]
    public void RR1TwoAppOnlyEventsWithOneClientAndDifferentObjectIdsStayTwoCallers()
    {
        var activity = $"[{Ev("2026-12-05T07:46:00Z", "Succeeded", AppClientId, "op-1", AppClientId, oid: AppObjectId, appOnly: true)}," +
            $"{Ev("2026-12-05T07:50:00Z", "Succeeded", AppClientId, "op-2", AppClientId, oid: AppObjectId2, appOnly: true)}]";
        var callers = CallersOf(activity);
        Assert.Contains($"an application (object ID {AppObjectId}, application ID {AppClientId}; name not read): 1", callers);
        Assert.Contains($"an application (object ID {AppObjectId2}, application ID {AppClientId}; name not read): 1", callers);
        Assert.DoesNotContain(": 2", callers);
    }

    [Fact]
    public void RR1ARecordWithoutAnObjectIdIsNotAddedToOneThatHasIt()
    {
        var activity = $"[{Ev("2026-12-05T07:46:00Z", "Succeeded", "shared-caller", "op-1", oid: UserAOid)}," +
            $"{Ev("2026-12-05T07:50:00Z", "Succeeded", "shared-caller", "op-2")}]";
        var callers = CallersOf(activity);
        Assert.Contains($"shared-caller (object ID {UserAOid}): 1", callers);
        Assert.Contains("shared-caller (no object ID on this record; it may be the same caller as the one listed with an object ID): 1", callers);
        Assert.DoesNotContain(": 2", callers);
        // Without any object ID, one caller text is one caller, as before.
        Assert.Contains("shared-caller: 2", CallersOf($"[{Ev("2026-12-05T07:46:00Z", "Succeeded", "shared-caller", "op-1")},{Ev("2026-12-05T07:50:00Z", "Succeeded", "shared-caller", "op-2")}]"));
    }

    [Fact]
    public void RR2ADistanceJustOverFiveMinutesIsNotSaidAsFiveMinutes()
    {
        var report = ResourceCheck.Evaluate(WithChanges(Check(activity: $"[{Ev("2026-12-05T15:03:59Z", "Succeeded", UserA, "op-2")}]"),
            ChangeRow("2026-12-05T15:09:00Z", UserA)), false);
        var record = Assert.Single(report.Conclusion, c => c.StartsWith("Latest change record:", StringComparison.Ordinal));
        Assert.Contains("No write or delete on this resource was logged within 5 minutes of it; the nearest one that was read is 5 minute(s) 1 second(s) away", record);
        Assert.Equal("5 minute(s) 1 second(s)", ResourceCheck.Apart(TimeSpan.FromSeconds(300.2)));
        Assert.Equal("5 minute(s)", ResourceCheck.Apart(TimeSpan.FromMinutes(5)));
        Assert.Equal("about 4 day(s)", ResourceCheck.Apart(TimeSpan.FromHours(100)));
    }
}
