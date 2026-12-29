using System.Text.Json;
using Azure;

namespace AzOps.Tests;

// Second usability round: each test is one thing a tester saw go wrong.
public partial class TriageTests
{
    private const string UserA = "user-a@example.com";
    private const string AppObjectId = "00000000-0000-0000-0000-0000000000aa";
    private const string AppClientId = "00000000-0000-0000-0000-0000000000cc";

    private static string Ev(string time, string status, string caller, string? operationId = null, string? appId = null,
        string operation = "Microsoft.Compute/virtualMachines/write", string? oid = null, bool appOnly = false, string? resourceId = VmId)
    {
        var claims = string.Join(',', new[] { appId is null ? null : $"\"appid\":\"{appId}\"", oid is null ? null : $"\"oid\":\"{oid}\"",
            appOnly ? "\"idtyp\":\"app\"" : null }.OfType<string>());
        return $$"""{"eventTimestamp":"{{time}}",{{(resourceId is null ? "" : $"\"resourceId\":\"{resourceId}\",")}}"caller":"{{caller}}",{{(operationId is null ? "" : $"\"operationId\":\"{operationId}\",")}}"claims":{ {{claims}} },"category":{"value":"Administrative"},"operationName":{"value":"{{operation}}"},"status":{"value":"{{status}}"} }""";
    }

    private static string ChangeRow(string time, string by, string client = "Unspecified") =>
        $$"""{"changedAt":"{{time}}","target":"{{VmId.ToLowerInvariant()}}","changeType":"Update","changedBy":"{{by}}","clientType":"{{client}}","operation":"","changedProperties":["properties.networkProfile","properties.agentConfiguration"]}""";

    private static CheckEvidence WithChanges(CheckEvidence e, params string[] rows) => e with { Changes = GraphRows($"[{string.Join(',', rows)}]") };

    // ---- A1: the latest change record and the latest logged write are two different things ----

    [Fact]
    public void U2A1TheLatestChangeRecordAndTheLatestLoggedWriteAreSaidSeparately()
    {
        var activity = $"[{Ev("2026-12-01T17:12:00Z", "Succeeded", AppObjectId, "op-1")},{Ev("2026-12-05T07:46:00Z", "Accepted", UserA, "op-2")}]";
        var report = ResourceCheck.Evaluate(WithChanges(Check(activity: activity), ChangeRow("2026-12-05T15:09:00Z", UserA)), false);

        var record = Assert.Single(report.Conclusion, c => c.StartsWith("Latest change record:", StringComparison.Ordinal));
        Assert.Contains("2026-12-05 23:09:00", record);
        Assert.Contains("properties.networkProfile", record);
        Assert.Contains($"the record is filed under {UserA}", record);
        // An unfinished write is still the latest logged write, with its status said.
        var write = Assert.Single(report.Conclusion, c => c.StartsWith("Latest write or delete with an Activity Log record:", StringComparison.Ordinal));
        Assert.Contains($"by {UserA} at 2026-12-05 15:46:00, status Accepted", write);
        Assert.Contains("whether it completed is not confirmed", write);
        Assert.Contains(report.Conclusion, c => c.Contains("These two do not agree", StringComparison.Ordinal));
        Assert.DoesNotContain(report.Conclusion, c => c.Contains("Latest successful write", StringComparison.Ordinal));
        // Who wrote, how often and when last.
        Assert.Contains(report.Conclusion, c => c.StartsWith("Logged writes and deletes by caller", StringComparison.Ordinal) &&
            c.Contains($"{UserA}: 1, latest 2026-12-05 15:46:00 (Accepted)") && c.Contains("1, latest 2026-12-02 01:12:00 (Succeeded)"));
    }

    [Fact]
    public void U2CountsAreInTheBasisAndNotInTheConclusion()
    {
        var report = ResourceCheck.Evaluate(Check(activity: $"[{Ev("2026-12-05T07:46:00Z", "Succeeded", UserA, "op-2")}]"), false);
        Assert.DoesNotContain(report.Conclusion, c => c.Contains("operation(s) with an operation ID", StringComparison.Ordinal));
        Assert.StartsWith("Changes in the last 7d", report.Basis[0]);
        Assert.Contains("1 Activity Log operation(s) with an operation ID (1 succeeded, 0 failed", report.Basis[0]);
    }

    // ---- A2: the account on a change record is where the record is filed, not who did it ----

    [Fact]
    public void U2A2AChangeRecordWithoutAMatchingOperationDoesNotNameWhoDidIt()
    {
        var report = ResourceCheck.Evaluate(WithChanges(Check(), ChangeRow("2026-12-05T15:09:00Z", UserA)), false);
        var record = Assert.Single(report.Conclusion, c => c.StartsWith("Latest change record:", StringComparison.Ordinal));
        Assert.Contains("No write or delete on this resource was logged within 5 minutes of it, and none was read for the period", record);
        Assert.Contains("does not show that this account made the change itself", record);
        Assert.Contains(report.Basis, b => b.StartsWith("Resource Graph change:", StringComparison.Ordinal) && b.Contains($"record filed under {UserA}"));
        Assert.DoesNotContain(report.Basis, b => b.Contains("changed by", StringComparison.Ordinal));
    }

    [Fact]
    public void U2A2AMatchingOperationIsNamedAndAnUnreadActivityLogIsSaid()
    {
        var matched = ResourceCheck.Evaluate(WithChanges(Check(activity: $"[{Ev("2026-12-05T15:08:00Z", "Succeeded", UserA, "op-2")}]"),
            ChangeRow("2026-12-05T15:09:00Z", UserA)), false);
        Assert.Contains(matched.Conclusion, c => c.StartsWith("Latest change record:", StringComparison.Ordinal) &&
            c.Contains("A write or delete on this resource was logged 1 minute(s) from it") && c.Contains("does not show that this operation made the change"));

        var unread = ResourceCheck.Evaluate(WithChanges(Check(activity: null), ChangeRow("2026-12-05T15:09:00Z", UserA)), false);
        Assert.Contains(unread.Conclusion, c => c.StartsWith("Latest change record:", StringComparison.Ordinal) &&
            c.Contains("The Activity Log could not be read, so whether an operation matches this record is not known"));
    }

    // ---- A3: run says what it found when the target is not a VM, and always shows the risk ----

    private const string ArcId = $"{Rg}/providers/Microsoft.HybridCompute/machines/arc-a";

    [Fact]
    public async Task U2A3ANameThatIsAnotherTypeIsNamedAndTheRiskIsStillShown()
    {
        var azure = new FakeReader
        {
            PageFor = q => q.Text.Contains("microsoft.compute/virtualmachines", StringComparison.Ordinal) ? null
                : PageOf(Candidate("exact", "arc-a", "microsoft.hybridcompute/machines"))
        };
        var (report, _) = await Run(azure, "run", "arc-a", "--script", "Remove-Item C:\\Temp\\gone -Recurse -Force");
        Assert.Equal(TriageReport.NeedsInput, report.Status);
        Assert.Equal(RunPreview.TypeUnsupported, report.Verdict);
        Assert.Contains("arc-a", report.Answer);
        Assert.Contains("microsoft.hybridcompute/machines", report.Answer);
        Assert.Contains("Azure virtual machines", report.Answer);
        Assert.DoesNotContain("was not found", report.Answer);
        Assert.Contains(report.Conclusion, c => c.StartsWith("Risk: ChangesState.", StringComparison.Ordinal) && c.Contains("deletes or overwrites files"));
        Assert.Contains(report.Conclusion, c => c.StartsWith("Script:", StringComparison.Ordinal) && c.Contains("SHA-256"));
        Assert.Equal((int)ExitCode.Validation, report.ExitCode);
        Assert.DoesNotContain("Remove-Item", TriageOutput.Json(report));
    }

    [Fact]
    public async Task U2A3AResourceIdOfAnotherTypeIsAReportAndNothingIsRead()
    {
        var (report, azure) = await Run(new FakeReader(), "run", ArcId, "--script", "hostname");
        Assert.Equal(RunPreview.TypeUnsupported, report.Verdict);
        Assert.Contains("microsoft.hybridcompute/machines", report.Answer);
        Assert.Contains(report.Conclusion, c => c.StartsWith("Risk: NoChangePatternFound.", StringComparison.Ordinal));
        Assert.Empty(azure.Calls);
    }

    [Fact]
    public async Task U2A3ANameThatIsNotFoundStillShowsTheRisk()
    {
        var (report, _) = await Run(new FakeReader(), "run", "vm-missing", "--script", "shutdown -r now");
        Assert.Equal(NameResolver.NotFound, report.Verdict);
        Assert.Contains(report.Conclusion, c => c.StartsWith("Risk: ChangesState.", StringComparison.Ordinal) && c.Contains("restarts or shuts down"));
    }

    // ---- B1: neither end is readable ----

    [Fact]
    public void U2B1WithNeitherEndReadableTheNextStepIsNotALongerTimeRange()
    {
        var report = ConnEvaluator.Evaluate(Evidence(nics: false, firewalls: []) with { Subscriptions = 1, SubscriptionNames = ["Sub One"] }, false);
        Assert.DoesNotContain(report.NextSteps, n => n.Contains("Look further back", StringComparison.Ordinal));
        Assert.Contains(report.NextSteps, n => n.StartsWith("Check the two IP addresses", StringComparison.Ordinal));
        Assert.Contains(report.NextSteps, n => n.Contains("tenant and subscription", StringComparison.Ordinal) && n.Contains("Sub One"));
        Assert.Contains(report.NextSteps, n => n.Contains("on-premises or in another tenant", StringComparison.Ordinal));
        // Said once, not once per end.
        Assert.Single(report.Unknown, u => u.Contains("is on a NIC that this sign-in can read", StringComparison.Ordinal));
        Assert.Contains(report.Conclusion, c => c.StartsWith("Neither 10.0.1.4 nor 10.0.2.5 is on a NIC or firewall", StringComparison.Ordinal) && c.Contains("Sub One"));
    }

    [Fact]
    public void U2B1ALongerTimeRangeIsSuggestedOnlyWhenALogWasQueried()
    {
        var queried = ConnEvaluator.Evaluate(Evidence(legs: [Coverage(), Leg("conn-fw-network")]), false);
        Assert.Contains(queried.NextSteps, n => n.Contains("Look further back", StringComparison.Ordinal));
        var none = ConnEvaluator.Evaluate(Evidence(firewalls: []), false);
        Assert.DoesNotContain(none.NextSteps, n => n.Contains("Look further back", StringComparison.Ordinal));
    }

    // ---- B2: Resource Health failed; is the provider registered? ----

    private static Outcome<JsonElement[]> HealthFailed => new(SourceWords.QueryFailed, null, "Azure request failed (HTTP 409, AuthError).") { Code = "AuthError", HttpStatus = 409 };
    private static Outcome<JsonElement[]> HealthUnregistered => new(SourceWords.QueryFailed, null, "Azure request failed (HTTP 409, MissingSubscriptionRegistration).") { Code = "MissingSubscriptionRegistration", HttpStatus = 409 };

    [Fact]
    public void U2B2AnUnregisteredProviderIsSaidOnlyWhenItWasRead()
    {
        var unregistered = ResourceCheck.Evaluate(Check(healthOutcome: HealthUnregistered) with
            { HealthProvider = Read("""[{"namespace":"Microsoft.ResourceHealth","registrationState":"NotRegistered"}]""") }, false);
        Assert.Contains("has not registered the Microsoft.ResourceHealth resource provider", unregistered.Answer);
        Assert.Contains(unregistered.NextSteps, n => n.Contains("register Microsoft.ResourceHealth", StringComparison.Ordinal) && n.Contains("Running the check again does not help"));

        foreach (var provider in new[] { Read("""[{"namespace":"Microsoft.ResourceHealth","registrationState":"Registered"}]"""),
            new Outcome<JsonElement[]>(SourceWords.PermissionDenied, null, "Azure request failed (HTTP 403, AuthorizationFailed)."), null })
        {
            var other = ResourceCheck.Evaluate(Check(healthOutcome: HealthFailed) with { HealthProvider = provider }, false);
            Assert.DoesNotContain("register", other.Answer + string.Join(' ', other.NextSteps) + string.Join(' ', other.Unknown), StringComparison.OrdinalIgnoreCase);
            Assert.Contains(other.Sources, s => s.Source == "Resource Health" && s.Detail.Contains("AuthError"));
            Assert.Contains(other.Unknown, u => u.Contains("why Resource Health could not be read", StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public async Task U2B2TheRegistrationIsReadOnlyAfterResourceHealthFailed()
    {
        var failing = new FakeReader
        {
            Graph = { ["resource-by-id"] = VmRow },
            Arm = r => r.Path.Contains("Microsoft.ResourceHealth", StringComparison.Ordinal)
                ? throw new RequestFailedException(409, "synthetic", "AuthError", null) : [],
            ArmGet = _ => JsonDocument.Parse("""{"namespace":"Microsoft.ResourceHealth","registrationState":"NotRegistered"}""").RootElement.Clone()
        };
        var (report, _) = await Run(failing, "check", VmId);
        Assert.Contains(failing.Calls, c => c == $"armget:/subscriptions/{Sub}/providers/Microsoft.ResourceHealth?api-version=2021-04-01");
        // The failed read (HTTP 409, AuthError) does not name registration, so the state is a second fact and not the cause.
        Assert.DoesNotContain("because the subscription has not registered", report.Answer);
        Assert.Contains(report.Conclusion, c => c.Contains("Microsoft.ResourceHealth is NotRegistered", StringComparison.Ordinal));
        Assert.Contains(report.NextSteps, n => n.Contains("A subscription administrator can register it", StringComparison.Ordinal));

        var working = new FakeReader { Graph = { ["resource-by-id"] = VmRow }, Arm = r => r.Path.Contains("ResourceHealth", StringComparison.Ordinal) ? FakeReader.Items(Health("Available")) : [] };
        await Run(working, "check", VmId);
        // The one armget is the current Resource Health status; the registration is not read.
        Assert.Equal([$"armget:{VmId}/providers/Microsoft.ResourceHealth/availabilityStatuses/current?api-version=2024-02-01"],
            working.Calls.Where(c => c.StartsWith("armget:", StringComparison.Ordinal)));
    }

    // ---- B3: a type without diagnostic settings is not a gap; the Arc agent status is shown ----

    [Fact]
    public void U2B3ATypeWithoutDiagnosticSettingsIsNotApplicable()
    {
        var report = ResourceCheck.Evaluate(Check() with
        {
            Diagnostics = new(SourceWords.QueryFailed, null, "Azure request failed (HTTP 400, ResourceTypeNotSupported).") { Code = "ResourceTypeNotSupported", HttpStatus = 400 }
        }, false);
        Assert.Equal("Healthy", report.Verdict);
        Assert.Equal(TriageReport.Complete, report.Status);
        Assert.Equal((int)ExitCode.Success, report.ExitCode);
        var source = Assert.Single(report.Sources, s => s.Source == "Diagnostic settings");
        Assert.Equal(SourceWords.NotApplicable, source.Status);
        Assert.Contains("does not support diagnostic settings", source.Detail);

        // Any other failure of the same read is still a gap.
        var failed = ResourceCheck.Evaluate(Check() with { Diagnostics = new(SourceWords.QueryFailed, null, "HTTP 500") { Code = "InternalServerError" } }, false);
        Assert.Equal(TriageReport.Partial, failed.Status);
    }

    [Fact]
    public async Task U2B3TheErrorCodeOfAFailedReadIsKept()
    {
        var context = new TriageContext(new FakeReader(), TriageArgs.Parse(["check", VmId])!, Now, CancellationToken.None);
        var outcome = await context.CaptureAsync<JsonElement[]>(_ => throw new RequestFailedException(400, "synthetic", "ResourceTypeNotSupported", null));
        Assert.Equal((SourceWords.QueryFailed, "ResourceTypeNotSupported", 400), (outcome.Status, outcome.Code, outcome.HttpStatus));
    }

    [Fact]
    public void U2B3AnArcMachineShowsItsAgentStatusAndItsTime()
    {
        var arc = $$"""[{"id":"{{ArcId}}","name":"arc-a","type":"microsoft.hybridcompute/machines","location":"japaneast","provisioningState":"Succeeded","powerState":"","agentStatus":"Connected","agentStatusAt":"2026-12-05T02:00:00Z"}]""";
        var report = ResourceCheck.Evaluate(Check(resource: arc), false);
        var line = Assert.Single(report.Conclusion, c => c.StartsWith("Azure Arc agent:", StringComparison.Ordinal));
        Assert.Contains("Connected, status last changed at 2026-12-05 10:00:00", line);
        Assert.Contains("not proof that the machine is healthy", line);
        Assert.Equal(("Connected", "2026-12-05 10:00:00"), (((CheckDetails)report.Details!).ArcAgentStatus, ((CheckDetails)report.Details!).ArcAgentStatusAt));
        Assert.Contains("agentStatus", Kql.Template("resource-by-id"));
        // A VM has no such line.
        Assert.DoesNotContain(ResourceCheck.Evaluate(Check(), false).Conclusion, c => c.StartsWith("Azure Arc agent:", StringComparison.Ordinal));
    }

    // ---- B4: names for callers, and one application under two IDs ----

    private static CheckEvidence TwoIds() => WithChanges(Check(activity: $"[{Ev("2026-12-05T07:46:00Z", "Succeeded", AppObjectId, "op-2")}]"),
        ChangeRow("2026-12-05T07:47:00Z", AppClientId, "Azure Portal"));

    [Fact]
    public void U2B4OneApplicationUnderTwoIdsIsShownAsOneNamedCaller()
    {
        var report = ResourceCheck.Evaluate(TwoIds() with
        {
            Directory = Read($"[{Sp(AppObjectId, AppClientId, "app-b")}]")
        }, false);
        var who = $"app-b (application; object ID {AppObjectId}, application ID {AppClientId})";
        Assert.Contains(report.Conclusion, c => c.StartsWith("Latest change record:", StringComparison.Ordinal) && c.Contains($"filed under {who}"));
        Assert.Contains(report.Conclusion, c => c.StartsWith("Latest write or delete", StringComparison.Ordinal) && c.Contains($"by {who}"));
        Assert.DoesNotContain(report.Unknown, u => u.Contains("may be the same application", StringComparison.Ordinal));
        // The IDs stay in the JSON output.
        var json = TriageOutput.Json(report);
        Assert.Contains(AppObjectId, json);
        Assert.Contains(AppClientId, json);
    }

    [Fact]
    public void U2B4AnAppOnlyRequestTiesTwoIdsWithoutAName()
    {
        var tied = WithChanges(Check(activity: $"[{Ev("2026-12-05T07:46:00Z", "Succeeded", AppObjectId, "op-2", AppClientId, oid: AppObjectId, appOnly: true)}]"),
            ChangeRow("2026-12-05T07:47:00Z", AppClientId));
        var report = ResourceCheck.Evaluate(tied, false);
        Assert.Contains(report.Conclusion, c => c.Contains($"filed under an application (object ID {AppObjectId}, application ID {AppClientId}; name not read)"));
    }

    [Fact]
    public void U2B4WithoutNamesTheIdsAreShownAndNothingIsGuessed()
    {
        var failed = ResourceCheck.Evaluate(TwoIds() with { Directory = new(SourceWords.PermissionDenied, null, "Azure request failed (HTTP 403, Authorization_RequestDenied).") }, false);
        Assert.Contains(failed.Conclusion, c => c.Contains($"filed under {AppClientId}"));
        Assert.Contains(failed.Unknown, u => u.Contains("may be the same application", StringComparison.Ordinal) && u.Contains("azops does not guess"));
        // The failed name lookup changes names only.
        Assert.Equal((TriageReport.Complete, "Healthy", (int)ExitCode.Success), (failed.Status, failed.Verdict, failed.ExitCode));
        Assert.Contains(failed.Sources, s => s.Source == "Microsoft Graph (display names)" && s.Status == SourceWords.NotEvaluated && s.Detail.Contains("Authorization_RequestDenied"));
    }

    [Fact]
    public async Task U2B4TheDirectoryIsAskedOnlyForIdsAndOnlyOnce()
    {
        var azure = new FakeReader
        {
            Graph = { ["resource-by-id"] = VmRow, ["check-changes"] = $"[{ChangeRow("2026-12-05T07:47:00Z", AppClientId)},{ChangeRow("2026-12-05T07:40:00Z", UserA)}]" },
            Arm = r => r.Path.Contains("eventtypes", StringComparison.Ordinal) ? FakeReader.Items($"[{Ev("2026-12-05T07:46:00Z", "Succeeded", AppObjectId, "op-2")}]")
                : r.Path.Contains("ResourceHealth", StringComparison.Ordinal) ? FakeReader.Items(Health("Available")) : [],
            Directory = _ => FakeReader.Items($"[{Sp(AppObjectId, AppClientId, "app-b")}]")
        };
        var (report, _) = await Run(azure, "check", VmId);
        Assert.Equal([AppObjectId, AppClientId], Assert.Single(azure.DirectoryRequests).Order());
        Assert.Contains(report.Conclusion, c => c.Contains("app-b (application;"));

        var none = new FakeReader { Graph = { ["resource-by-id"] = VmRow } };
        await Run(none, "check", VmId);
        Assert.Empty(none.DirectoryRequests);
    }

    // ---- B5: with a gap, the first words say the state is not known yet ----

    [Fact]
    public void U2B5AGapIsTheFirstThingSaid()
    {
        var gap = ResourceCheck.Evaluate(Check(healthOutcome: HealthFailed), false);
        Assert.Equal("NoIssueFound (partial coverage)", gap.Verdict);
        Assert.StartsWith("Can't yet tell whether vm-app-01 is healthy: Resource Health could not be read", gap.Answer);
        Assert.DoesNotContain("No availability or operations problem found", gap.Answer);

        var both = ResourceCheck.Evaluate(Check(activity: Activity("Failed"), healthOutcome: HealthFailed), false);
        Assert.Equal("FindingsFound (partial coverage)", both.Verdict);
        Assert.StartsWith("Can't yet tell whether vm-app-01 is healthy: findings were recorded, and not everything is known. Findings: 1 event(s) without an operation ID have the status Failed", both.Answer);
        Assert.Contains("Not known or not read: Resource Health could not be read", both.Answer);
    }

    // ---- B6: one candidate gets a ready command; nothing found gets up to three similar names ----

    [Fact]
    public void U2B6ASingleCandidateGetsACommandWithItsResourceId()
    {
        var id = $"/subscriptions/{Sub}/resourceGroups/rg-example/providers/microsoft.compute/virtualmachines/vm-app-01";
        var one = NameResolver.Decide("vm-app", PageOf(Candidate("partial", "vm-app-01")), 3).Issue!;
        var report = Triage.NameProblem("check", one);
        Assert.Contains(report.NextSteps, n => n.Contains($"azops check '{id}'", StringComparison.Ordinal) && n.Contains("azops did not choose it"));
        Assert.Null(NameResolver.Decide("vm-app", PageOf(Candidate("partial", "vm-app-01")), 3).Resolution);
        Assert.Contains(Triage.NameProblem("conn", one).NextSteps, n => n.Contains($"the resource ID '{id}'", StringComparison.Ordinal));

        var two = NameResolver.Decide("vm-app", PageOf(Candidate("partial", "vm-app-01"), Candidate("partial", "vm-app-02")), 3).Issue!;
        Assert.DoesNotContain(Triage.NameProblem("check", two).NextSteps, n => n.Contains("azops check '/subscriptions/", StringComparison.Ordinal));
        // A name outside the allowed characters makes an ID that is never put in a command.
        var odd = NameResolver.Decide("vm-app", PageOf(Candidate("partial", "vm-app 01;x")), 3).Issue!;
        Assert.DoesNotContain(Triage.NameProblem("check", odd).NextSteps, n => n.Contains("vm-app 01", StringComparison.Ordinal));
    }

    [Fact]
    public async Task U2B6ANameThatIsNotFoundListsAtMostThreeSimilarNames()
    {
        var azure = new FakeReader
        {
            PageFor = q => q.Name != "resolve-similar" ? null : PageOf(Candidate("similar", "vm-app-02"), Candidate("similar", "vm-app-01"),
                Candidate("similar", "vm-app-011"), Candidate("similar", "vm-apx-01"), Candidate("similar", "vm-zzzzzzzzzz"))
        };
        var (report, _) = await Run(azure, "check", "vm-ap-01");
        Assert.Equal(NameResolver.NotFound, report.Verdict);
        Assert.Equal(["vm-app-01", "vm-apx-01", "vm-app-011"], report.Issue!.Similar!.Select(s => s.Name));
        Assert.Empty(report.Issue.Candidates);
        Assert.Contains(report.NextSteps, n => n.Contains("only similar", StringComparison.Ordinal));
        using var writer = new StringWriter();
        TriageOutput.Write(writer, report, false);
        Assert.Contains("Similar names (not matches; none was used)", writer.ToString());
        Assert.DoesNotContain("vm-zzzzzzzzzz", writer.ToString());
        Assert.Contains("resolve-similar", Kql.Names);
    }

    [Fact]
    public async Task U2B6AFailedSimilarNameSearchChangesNothingElse()
    {
        var azure = new FakeReader { PageFor = q => q.Name == "resolve-similar" ? throw new RequestFailedException(500, "synthetic", "InternalServerError", null) : null };
        var (report, _) = await Run(azure, "check", "vm-ap-01");
        Assert.Equal((NameResolver.NotFound, (int)ExitCode.Validation), (report.Verdict, report.ExitCode));
        Assert.Null(report.Issue!.Similar);
    }

    // ---- B8: the subscriptions are named ----

    [Fact]
    public void U2B8TheSubscriptionsAreNamedInTheText()
    {
        Assert.Equal("the 1 subscription you can read (Sub One)", Triage.SubscriptionList(1, ["Sub One"]));
        Assert.Equal("the 5 subscriptions you can read (A, B, C and 2 more)", Triage.SubscriptionList(5, ["A", "B", "C", "D", "E"]));
        Assert.Equal("the 3 subscriptions you can read", Triage.SubscriptionList(3, null));

        var conn = ConnEvaluator.Evaluate(Evidence() with { Subscriptions = 5, SubscriptionNames = ["A", "B", "C", "D", "E"] }, false);
        Assert.Contains(conn.Conclusion, c => c == "Searched: the 5 subscriptions you can read (A, B, C and 2 more).");

        var check = ResourceCheck.Evaluate(Check() with { SubscriptionName = "Sub One" }, false);
        Assert.Contains(check.Conclusion, c => c == "Subscription: Sub One.");
        Assert.Contains(Sub, TriageOutput.Json(check));

        var missing = NameResolver.Decide("vm-none", PageOf(), 1, ["Sub One"]).Issue!;
        Assert.Contains("the 1 subscription you can read (Sub One)", missing.Message);
    }

    [Fact]
    public async Task U2B8CheckReadsTheSubscriptionNameAndAFailureChangesOnlyTheName()
    {
        var azure = new FakeReader
        {
            Graph = { ["resource-by-id"] = VmRow },
            PageFor = q => q.Name == "resource-subscription" ? new(FakeReader.Rows("""[{"name":"Sub One"}]"""), 1, false) : null,
            Arm = r => r.Path.Contains("ResourceHealth", StringComparison.Ordinal) ? FakeReader.Items(Health("Available")) : []
        };
        var (report, _) = await Run(azure, "check", VmId);
        Assert.Contains(report.Conclusion, c => c == "Subscription: Sub One.");
        Assert.Equal("Healthy", report.Verdict);
        Assert.Equal([Sub], azure.ScopeOf("resource-subscription"));
        // It is read through Resource Graph, so check asks for no token beyond the one it already has.
        Assert.DoesNotContain("subscriptions", azure.Calls);

        var unnamed = new FakeReader { Graph = { ["resource-by-id"] = VmRow }, Arm = azure.Arm };
        var (plain, _) = await Run(unnamed, "check", VmId);
        Assert.Equal("Healthy", plain.Verdict);
        Assert.DoesNotContain(plain.Conclusion, c => c.StartsWith("Subscription:", StringComparison.Ordinal));
    }

}
