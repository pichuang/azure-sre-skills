using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AzOps;

// azops check: the state of one resource. It asks Resource Graph for the resource's row at the same time
// as the other sources, and says so when there is none, because an empty change list for a mistyped ID proves nothing.

internal sealed record HealthEvent(string State, string? ReasonType, string? OccurredAt)
{
    [JsonIgnore] public DateTimeOffset? Occurred { get; init; }
}
internal sealed record ChangeRecord(string ChangedAt, string Target, string ChangeType, string? ChangedBy, string? ClientType,
    string? Operation, string[] ChangedProperties);
internal sealed record AlertRecord(string Name, string Severity, string MonitorCondition, string AlertState,
    string? SignalType, string? MonitorService, string StartedAt, string Class)
{
    [JsonIgnore] public DateTimeOffset? Started { get; init; }
    /// <summary>InPeriod, BeforePeriod, AfterSnapshot or TimeUnknown: where the start time lies against the period asked.</summary>
    public string Timing { get; init; } = "TimeUnknown";
}
/// <summary>
/// One Activity Log row. With an operation ID it is one operation (Unit "operation"). Without one it is a
/// single log event (Unit "event"), and several such rows can belong to one operation. Status, time and caller come from the same event.
/// </summary>
internal sealed record CheckOperation(string? OperationId, string? CorrelationId, string OperationName, string Status,
    string Outcome, string At, string? Caller, string ResourceId, string? ErrorCode, int EventCount)
{
    [JsonIgnore] public DateTimeOffset Time { get; init; }
    public string Unit { get; init; } = "operation";
}
internal sealed record CheckQuery(string ResourceId, string HealthWindow, string ChangeWindow, string AlertWindow, string From,
    string To, bool IncludeChildren);
internal sealed record CheckDetails(string Verdict, bool? Exists, string? Type, string? Location, string? ProvisioningState,
    string? PowerState, HealthEvent? HealthNow, HealthEvent[] HealthEvents, int? ActivityOperations, int? FailedOperations,
    CheckOperation[] Operations, int? ChangeRecords, ChangeRecord[] Changes, AlertRecord[] Alerts, int? AlertsFiredUnconfirmed,
    int? AlertsResolved, int? AlertsUncertain, DiagSetting[]? DiagnosticSettings)
{
    /// <summary>Alerts marked Fired by a rule that keeps no state. They are history, not the current state.</summary>
    public int? AlertsFiredWithoutState { get; init; }
    /// <summary>Alerts left out of the counts: started before the period (stateless or resolved) or after the snapshot time.</summary>
    public AlertRecord[] AlertsExcluded { get; init; } = [];
    /// <summary>Activity Log records with no resourceId or resourceUri. They are in no count, and the run is incomplete.</summary>
    public int? ActivityRecordsWithoutResourceId { get; init; }
    /// <summary>ActivityOperations and FailedOperations count rows that have an operation ID. These two count single events without one.</summary>
    public int? ActivityEventsWithoutOperationId { get; init; }
    public int? FailedEventsWithoutOperationId { get; init; }
    public string ActivityCountUnits { get; init; } = "activityOperations and failedOperations: operations (rows with an operation ID). " +
        "activityEventsWithoutOperationId and failedEventsWithoutOperationId: single log events; several can belong to one operation.";
}

internal sealed record CheckEvidence(string Id, TimeSpan HealthWindow, TimeSpan ChangeWindow, bool Children, DateTimeOffset Now,
    Outcome<IReadOnlyList<Dictionary<string, JsonElement>>> Resource, Outcome<JsonElement[]> Health,
    Outcome<JsonElement[]> Activity, Outcome<IReadOnlyList<Dictionary<string, JsonElement>>> Changes,
    Outcome<IReadOnlyList<Dictionary<string, JsonElement>>> Alerts, Outcome<JsonElement[]> Diagnostics)
{
    /// <summary>Period for alerts. It is separate from the change period, which --children shortens.</summary>
    public TimeSpan? AlertWindow { get; init; }
}

internal static class ResourceCheck
{
    public const string Usage = "Use: azops check <resource ID or name> [window] [--children]. Example: azops check " +
        "'/subscriptions/<subscription-id>/resourceGroups/<resource-group>/providers/Microsoft.Compute/virtualMachines/<vm-name>' 7d. " +
        "window is a number with m, h or d. Without it, health covers 24h and changes and alerts cover 7d.";
    internal const string HealthApiVersion = "2024-02-01";
    internal static readonly TimeSpan ChildrenLimit = TimeSpan.FromDays(1);
    /// <summary>Azure Monitor keeps alert instances for 30 days.</summary>
    internal static readonly TimeSpan AlertRetention = TimeSpan.FromDays(30);

    public static async Task<TriageReport> RunAsync(TriageContext context)
    {
        var a = context.Args;
        TriageArgs.Require(a.Positional.Length is 1 or 2, Usage);
        var given = a.Since ?? (a.Positional.Length == 2 ? a.Positional[1] : null);
        TriageArgs.Require(a.Since is null || a.Positional.Length == 1, "Give the window once, as an argument or with --since.");
        var window = given is null ? (TimeSpan?)null : TriageArgs.Duration(given) ??
            throw new UsageException($"The window is not a duration such as 30m, 2h, 24h or 7d. {Usage}");
        TriageArgs.Require(window is null || window <= TimeSpan.FromDays(90), "The window can be at most 90d, the Activity Log retention.");

        var (resolution, issue) = await NameResolver.ResolveAsync(context, a.Positional[0],
            new NameFilter(null, a.Type, a.ResourceGroup, a.Sub));
        if (issue is not null)
            return Triage.NameProblem("check", issue);
        var id = resolution!.ResourceId;
        // Refused before any read: these child resources are outside what the preview commands read.
        TriageArgs.Require(!ArmRead.IsActionPath(id + "/"), "check does not read Run Command child resources. Give the resource ID of the virtual machine instead.");
        var subscription = id.Split('/')[2];
        string[] scope = [subscription];
        var healthWindow = window ?? TimeSpan.FromHours(24);
        var alertWindow = window ?? TimeSpan.FromDays(7);
        // With child resources the Activity Log is read for the whole resource group, which is slow: at most one day.
        var changeWindow = a.Children
            ? (window is { } w && w < ChildrenLimit ? w : ChildrenLimit)
            : window ?? TimeSpan.FromDays(7);
        var to = context.Now;
        var from = to - changeWindow;
        var lower = Kql.Str(id.ToLowerInvariant());
        var filter = $"eventTimestamp ge '{Scenario.Utc(from)}' and eventTimestamp le '{Scenario.Utc(to)}' and " +
            (a.Children ? $"resourceGroupName eq '{id.Split('/')[4]}'" : $"resourceUri eq '{id}'");

        var azure = context.Azure;
        var resource = context.CaptureAsync(t => azure.GraphAllAsync(Kql.Load("resource-by-id", ("id", lower)), scope, t));
        var health = context.CaptureAsync(t => azure.ArmListAsync(ArmRead.Get(
            $"{id}/providers/Microsoft.ResourceHealth/availabilityStatuses?api-version={HealthApiVersion}"), t));
        var activity = context.CaptureAsync(t => azure.ArmListAsync(ArmRead.Get(
            $"/subscriptions/{subscription}/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter={Uri.EscapeDataString(filter)}"), t));
        var changes = context.CaptureAsync(t => azure.GraphAllAsync(Kql.Load("check-changes", ("id", lower),
            ("childClause", a.Children ? $"target startswith {Kql.Str(id.ToLowerInvariant() + "/")}" : "false"),
            ("start", Kql.Time(from)), ("end", Kql.Time(to))), scope, t));
        var alerts = context.CaptureAsync(t => azure.GraphAllAsync(Kql.Load("check-alerts", ("id", lower),
            ("start", Kql.Time(to - alertWindow))), scope, t));
        var diagnostics = context.CaptureAsync(t => azure.ArmListAsync(ArmRead.Get(
            $"{id}/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview"), t));

        var evidence = new CheckEvidence(id, healthWindow, changeWindow, a.Children, to, await resource, await health,
            await activity, await changes, await alerts, await diagnostics) { AlertWindow = alertWindow };
        return Evaluate(evidence, context.DeadlineHit) with { Resolved = [resolution] };
    }

    internal static TriageReport Evaluate(CheckEvidence e, bool deadlineHit)
    {
        var from = e.Now - e.ChangeWindow;
        var alertWindow = e.AlertWindow ?? e.ChangeWindow;
        var changeText = Triage.Span(e.ChangeWindow);
        var healthText = Triage.Span(e.HealthWindow);
        var alertText = Triage.Span(alertWindow);
        var sources = new List<SourceStatus>();
        var unknown = new List<string>();
        var basis = new List<string>();
        var next = new List<string>();
        var gaps = new List<string>();
        void Source<T>(string name, Outcome<T> outcome, string detail) where T : class =>
            sources.Add(new(name, outcome.Status, outcome.Ok ? detail : outcome.Error ?? ""));
        static bool Is(string? value, string word) => string.Equals(value, word, StringComparison.OrdinalIgnoreCase);

        // 1. Is there a row for it, and what is its provisioning state? No row is "not confirmed", never "does not exist".
        var row = e.Resource.Ok ? e.Resource.Value!.FirstOrDefault() : null;
        bool? exists = row is not null ? true : null;
        var state = row is null ? null : Empty(Connectivity.Text(row, "provisioningState"));
        var power = row is null ? null : Empty(Connectivity.Text(row, "powerState"));
        var type = row is null ? NameResolver.TypeOf(e.Id) : Connectivity.Text(row, "type");
        Source("Resource Graph (resource)", e.Resource, row is not null ? "The resource was found." :
            "Resource Graph has no row for this resource ID in its subscription.");

        // 2. Resource Health. Only the entry named "current" says what the state is; older entries are history.
        // The current entry is the state when it was read. It is used even when it started after the cut-off time,
        // because it is the newer, true state. The history count is period data and stops at the cut-off time.
        HealthEvent? current = null;
        HealthEvent[] recent = [];
        if (e.Health.Ok)
        {
            current = e.Health.Value!.Where(h => h.String("name") == "current").Select(ReadHealth).FirstOrDefault(h => h is not null);
            recent = e.Health.Value!.Select(ReadHealth).OfType<HealthEvent>().Where(h => h.Occurred >= e.Now - e.HealthWindow && h.Occurred <= e.Now)
                .OrderByDescending(h => h.Occurred).ToArray();
        }
        Source("Resource Health", e.Health, current is null ? "Resource Health returned no current status for this resource." :
            $"State when read {current.State}; {recent.Length} status record(s) started in the last {healthText}, up to {Triage.Tw(e.Now)}.");
        // Said wherever the current state is reported, so a start time after the cut-off is not read as a mistake.
        var afterCutOff = current?.Occurred > e.Now
            ? $" That is after the cut-off time of this check ({Triage.Tw(e.Now)}), so it is the state when Resource Health was read and is not among the status records counted for the period."
            : "";

        // 3. Changes: Activity Log operations and Resource Graph change records.
        CheckOperation[]? operations = null;
        ActivityEvent? latestWrite = null;
        var unattributed = 0;
        if (e.Activity.Ok)
        {
            try
            {
                // As in azops changes: only resourceId or resourceUri names the resource of a record. One with neither
                // is counted and never guessed at from authorization.scope.
                var named = e.Activity.Value!.Select(r => (Row: r, Id: ActivityChanges.EventResourceId(r))).ToArray();
                unattributed = named.Count(r => r.Id is null);
                var events = named
                    .Where(r => ActivityChanges.InScope(r.Id, e.Id, e.Children))
                    .Select(r => (Event: ActivityChanges.ReadEvent(r.Row, r.Id!), Category: r.Row.Label("category"))).ToArray();
                operations = Group(events.Select(ev => ev.Event));
                // The latest successful change is one original event, so its time and caller belong together.
                latestWrite = events.Where(ev => (ev.Category is null || Is(ev.Category, "Administrative")) && Is(ev.Event.Status, "Succeeded") &&
                        (ev.Event.OperationName.EndsWith("/write", StringComparison.OrdinalIgnoreCase) ||
                         ev.Event.OperationName.EndsWith("/delete", StringComparison.OrdinalIgnoreCase)))
                    .Select(ev => ev.Event).OrderByDescending(ev => ev.Time).FirstOrDefault();
            }
            catch (OperationException)
            {
                sources.Add(new("Activity Log", SourceWords.QueryFailed, "The Activity Log returned an event without a valid time."));
            }
        }
        // Rows with an operation ID are operations. Rows without one are single events and are counted as events.
        var withId = operations?.Where(o => o.Unit == "operation").ToArray();
        var loose = operations?.Where(o => o.Unit == "event").ToArray();
        if (operations is not null || !e.Activity.Ok)
            Source("Activity Log", e.Activity, $"{withId?.Length ?? 0} operation(s) with an operation ID and {loose?.Length ?? 0} event(s) without one between {Triage.Tw(from)} and {Triage.Tw(e.Now)}" +
                (e.Children ? ", child resources included." : "; child resources not included."));
        var failed = operations?.Where(o => o.Outcome == "Failed").ToArray();
        var failedOperations = failed?.Count(o => o.Unit == "operation") ?? 0;
        var failedEvents = failed?.Count(o => o.Unit == "event") ?? 0;
        var records = e.Changes.Ok ? e.Changes.Value!.Select(ReadChange).ToArray() : [];
        Source("Resource Graph (resourcechanges)", e.Changes, $"{records.Length} change record(s) in the last {changeText}." +
            (e.ChangeWindow > TimeSpan.FromDays(14) ? " Resource Graph keeps change records for 14 days only." : ""));

        // 4. Alerts. Advisor recommendations are not alerts and are not read.
        // The query can't show whether a rule resolves its alerts on its own, so "Fired" is the recorded condition and
        // never, by itself, the current state. Each alert's start time is placed against the period: inside it, known to
        // be before it, after the time of this check, or unknown.
        //   - Started after the time of this check: left out, whatever its kind or state. It can't describe the snapshot.
        //   - Fired, Activity Log kind (known to keep no state): history from its start time. It counts inside the period,
        //     is left out before it, and can't be classified without a start time.
        //   - Fired, any other kind: counted whenever it started and reported as a finding to confirm. It rules out
        //     Healthy and is never a reason for Degraded.
        //   - Resolved: counted inside the period, left out otherwise.
        var alertStart = e.Now - alertWindow;
        var allAlerts = (e.Alerts.Ok ? e.Alerts.Value!.Select(ReadAlert).ToArray() : []).Select(al =>
        {
            var timing = al.Started is not { } t ? "TimeUnknown" : t > e.Now ? "AfterSnapshot" : t < alertStart ? "BeforePeriod" : "InPeriod";
            return al with { Timing = timing, Class = al.Class == "FiredWithoutState" && timing == "TimeUnknown" ? "Uncertain" : al.Class };
        }).ToArray();
        var excluded = allAlerts.Where(al => al.Timing == "AfterSnapshot" ||
            (al.Class is "FiredWithoutState" or "Resolved" && al.Timing != "InPeriod")).ToArray();
        var afterSnapshot = excluded.Count(al => al.Timing == "AfterSnapshot");
        var staleStateless = excluded.Count(al => al is { Class: "FiredWithoutState", Timing: "BeforePeriod" });
        var resolvedBefore = excluded.Count(al => al is { Class: "Resolved", Timing: "BeforePeriod" });
        var resolvedNoTime = excluded.Count(al => al is { Class: "Resolved", Timing: "TimeUnknown" });
        var excludedParts = new[]
        {
            staleStateless > 0 ? $"{staleStateless} from a rule that keeps no state started before the period and {(staleStateless == 1 ? "is" : "are")} still marked Fired" : null,
            afterSnapshot > 0 ? $"{afterSnapshot} started after the time of this check ({Triage.Tw(e.Now)})" : null,
            resolvedBefore > 0 ? $"{resolvedBefore} resolved that started before the period" : null,
            resolvedNoTime > 0 ? $"{resolvedNoTime} resolved with no start time, so whether {(resolvedNoTime == 1 ? "it" : "they")} started in the period is not known" : null
        }.OfType<string>().ToArray();
        var excludedNote = excluded.Length == 0 ? "" : $" Left out of these counts: {string.Join("; ", excludedParts)}. They do not show the current state.";
        var alertRows = allAlerts.Except(excluded).ToArray();
        var fired = alertRows.Where(al => al.Class == "FiredUnconfirmed").OrderByDescending(al => al.Started ?? DateTimeOffset.MinValue).ToArray();
        var resolved = alertRows.Where(al => al.Class == "Resolved").ToArray();
        var uncertain = alertRows.Where(al => al.Class == "Uncertain").ToArray();
        var stateless = alertRows.Where(al => al.Class == "FiredWithoutState").ToArray();
        var alertsCutShort = alertWindow > AlertRetention;
        var alertCover = alertsCutShort ? Triage.Span(AlertRetention) : alertText;
        Source("Azure Monitor alerts", e.Alerts, $"{alertRows.Length} alert(s) counted: {fired.Length} marked Fired and not confirmed as the current state, " +
            $"{resolved.Length} resolved, {stateless.Length} fired by a rule that keeps no state, " +
            $"{uncertain.Length} that could not be classified." + excludedNote +
            (alertsCutShort ? $" Azure Monitor keeps alerts for {Triage.Span(AlertRetention)}, so the rest of the {alertText} asked for is not covered." : ""));

        // 5. Diagnostic settings.
        var settings = e.Diagnostics.Ok ? Connectivity.ReadDiagnostics(e.Diagnostics.Value!) : null;
        Source("Diagnostic settings", e.Diagnostics, settings is { Length: > 0 }
            ? $"{settings.Length} setting(s): " + string.Join("; ", settings.Select(s => $"{s.Name} -> " + (s.WorkspaceId is null ? "no Log Analytics workspace" : $"workspace {Triage.Last(s.WorkspaceId)}") +
                $" ({(s.Categories.Length == 0 ? "no log category enabled" : string.Join(", ", s.Categories))})"))
            : "No diagnostic setting. That means resource logs are not exported; it does not mean there is no telemetry.");

        // Verdict. Healthy needs a confirmed current Available, every source read, and nothing else found.
        var healthState = current?.State;
        var transitional = state is not null && !Is(state, "Succeeded") && !Is(state, "Failed") && !Is(state, "Canceled");
        if (deadlineHit)
            gaps.Add("the time limit passed before every source returned");
        if (!e.Health.Ok)
            gaps.Add("Resource Health could not be read");
        else if (current is null)
            gaps.Add("Resource Health returned no current status, and older status records are not used as the current state");
        else if (Is(healthState, "Unknown"))
            gaps.Add("Resource Health reports Unknown");
        else if (!Is(healthState, "Available") && !Is(healthState, "Unavailable") && !Is(healthState, "Degraded"))
            gaps.Add($"Resource Health reports {healthState}, which this preview does not classify");
        if (!e.Alerts.Ok)
            gaps.Add("alerts could not be read");
        else if (uncertain.Length > 0)
            gaps.Add($"{uncertain.Length} alert(s) could not be classified: the state is neither Fired nor Resolved, or the alert is from a rule that keeps no state and has no start time");
        if (e.Alerts.Ok && alertsCutShort)
            gaps.Add($"alerts are kept for {Triage.Span(AlertRetention)}, so alerts older than that in the {alertText} asked for could not be read");
        if (transitional)
            gaps.Add($"provisioningState is {state}, an operation in progress whose start time is not known");
        if (Is(state, "Canceled"))
            gaps.Add("provisioningState is Canceled");
        if (operations is null)
            gaps.Add("the Activity Log could not be read");
        else if (unattributed > 0)
            gaps.Add($"{unattributed} Activity Log record(s) have no resource ID, so it is not known whether they belong to this resource, and they are in no count");
        if (!e.Changes.Ok)
            gaps.Add("Resource Graph change records could not be read");
        if (!e.Diagnostics.Ok)
            gaps.Add("diagnostic settings could not be read");
        var problems = new List<string>();
        if (Is(state, "Failed"))
            problems.Add("its provisioningState is Failed");
        if (Is(healthState, "Unavailable"))
            problems.Add($"Resource Health reported Unavailable{Since(current!)} when it was read");
        var warnings = new List<string>();
        if (Is(healthState, "Degraded"))
            warnings.Add($"Resource Health reported Degraded{Since(current!)} when it was read");
        // The order of the first sentence is fixed: failed operations, then alerts marked Fired, then stateless alerts.
        var findings = new List<string>();
        if (failed is { Length: > 0 })
            findings.Add(string.Join(" and ", new[] { failedOperations > 0 ? $"{failedOperations} operation(s) failed" : null,
                    failedEvents > 0 ? $"{failedEvents} event(s) without an operation ID have the status Failed" : null }.OfType<string>()) +
                $" in the last {changeText}, the latest {failed[0].OperationName} at {failed[0].At}");
        if (fired.Length > 0)
        {
            // An alert without a start time can't be ordered, so "the latest" is said only among those that have one.
            var timed = fired.Where(al => al.Started is not null).ToArray();
            var untimed = fired.Length - timed.Length;
            static string Named(AlertRecord al) => $"{al.Name} (severity {(al.Severity.Length == 0 ? "not reported" : al.Severity)})";
            findings.Add($"{fired.Length} alert(s) are marked Fired" + (timed.Length, untimed) switch
                {
                    (_, 0) => $", the latest {Named(timed[0])} started at {timed[0].StartedAt}",
                    (0, _) => ", none with a start time, so which one is the latest is not known",
                    _ => $"; among the {timed.Length} with a start time, the latest is {Named(timed[0])}, started at {timed[0].StartedAt}, and {untimed} have no start time and can't be ordered"
                } +
                "; whether the condition still holds is not confirmed, because the query can't show whether the alert rule resolves its alerts on its own. " +
                "Check the alert under Alerts in the Azure portal");
        }
        if (stateless.Length > 0)
            findings.Add($"{stateless.Length} alert(s) fired in the last {alertCover} from a rule that keeps no state, the latest {stateless[0].Name} at {stateless[0].StartedAt}; " +
                "such an alert stays marked Fired, so it does not show that the condition still holds");

        // Known failures come before gaps: with both, the answer names the failures first and never says "no problem found".
        var verdict = !e.Resource.Ok ? "Unknown" : row is null ? "NotFound" : problems.Count > 0 ? "Unhealthy" :
            warnings.Count > 0 ? "Degraded" : gaps.Count > 0 && findings.Count > 0 ? "FindingsFound (partial coverage)" :
            gaps.Count > 0 ? "NoIssueFound (partial coverage)" :
            findings.Count > 0 ? "AvailableWithFindings" : "Healthy";
        var name = Triage.Last(e.Id);
        var resolvedNote = resolved.Length > 0 ? $" {resolved.Length} alert(s) started in the last {alertText} and are resolved." : "";
        var answer = verdict switch
        {
            "Unknown" => $"Can't tell: the resource {name} could not be read from Resource Graph ({e.Resource.Status}). Nothing below shows whether it exists or is healthy.",
            "NotFound" => $"Can't confirm that {name} exists: Resource Graph has no row for this resource ID in subscription {e.Id.Split('/')[2]}. " +
                "The ID may be mistyped, you may lack read access, the resource may have been deleted, it may be too new to appear, or it may be " +
                "a child resource that Resource Graph does not list as its own row (a subnet, for example). " +
                "An empty change list below does not mean that nobody changed it.",
            "Unhealthy" => $"Yes, {name} has a problem now: {string.Join("; ", problems.Concat(warnings).Concat(findings))}." + GapNote(gaps),
            "Degraded" => $"{name} is degraded: {string.Join("; ", warnings.Concat(findings))}." + GapNote(gaps),
            "FindingsFound (partial coverage)" => $"Findings were recorded for {name}: {string.Join("; ", findings)}. " +
                $"Its current state is not confirmed, because {string.Join("; ", gaps)}.",
            "Healthy" => $"No problem found with {name}: it exists" + (state is null ? "" : $", provisioningState is {state}") +
                $", Resource Health reports Available when read, every source was read, no failed operation or event was recorded in the last {changeText}, and no alert marked Fired can be read as the current state.{resolvedNote}{excludedNote}",
            "AvailableWithFindings" => $"{name} is Available when read, but: {string.Join("; ", findings)}.{resolvedNote}{excludedNote}",
            _ => $"No problem found with {name} in what could be read, but this is not a clean result: {string.Join("; ", gaps.Concat(findings))}."
        };

        var conclusion = new List<string>();
        if (row is not null)
            conclusion.Add($"State when read: type {type}, location {Connectivity.Text(row, "location")}, provisioningState {state ?? "not reported for this type"}" +
                (power is null ? "" : $", power state {power}") + ".");
        if (current is not null)
            conclusion.Add($"Resource Health when read: {current.State}{Since(current)}" + (current.ReasonType is null ? "" : $", reason type {current.ReasonType}") +
                $".{afterCutOff} {recent.Length} status record(s) started in the last {healthText}, up to {Triage.Tw(e.Now)}.");
        if (operations is not null)
        {
            static string Split(CheckOperation[] rows) => $"{rows.Count(o => o.Outcome == "Succeeded")} succeeded, " +
                $"{rows.Count(o => o.Outcome == "Failed")} failed, {rows.Count(o => o.Outcome == "Other")} not finished or with another status";
            conclusion.Add($"Changes in the last {changeText} ({Triage.Tw(from)} to {Triage.Tw(e.Now)}): {withId!.Length} Activity Log operation(s) with an operation ID ({Split(withId)})" +
                (loose!.Length == 0 ? "" : $"; {loose.Length} Activity Log event(s) without an operation ID ({Split(loose)}), which are single log events and not a number of operations") +
                (e.Changes.Ok ? $"; {records.Length} Resource Graph change record(s)" : "") + "." +
                (latestWrite is null ? (operations.Length > 0 ? " No successful write or delete event is among them." : "")
                    : $" Latest successful write or delete event: {latestWrite.OperationName} by {latestWrite.Caller ?? latestWrite.ObjectId ?? "caller not reported"} at {Triage.Tw(latestWrite.Time)}" +
                      (e.Children ? $" on {Triage.Last(latestWrite.ResourceId)}" : "") + "."));
            if (operations.Length == 0)
                conclusion.Add(row is not null
                    ? $"No operation or event was recorded for this resource in that period{(e.Children ? "" : " (child resources were not checked)")}. Activity Log entries can arrive up to 20 minutes late."
                    : "Zero operations and events for an ID that was not found is not evidence that nothing changed.");
        }
        if (e.Alerts.Ok)
            conclusion.Add((alertRows.Length == 0
                ? $"Alerts: none is confirmed to have started in the last {alertCover}."
                : $"Alerts counted: {fired.Length} marked Fired and not confirmed as the current state, {resolved.Length} resolved (started in the last {alertCover}), " +
                  $"{stateless.Length} fired by a rule that keeps no state (history only, started in the last {alertCover}), {uncertain.Length} not classified. " +
                  "An alert rule that does not resolve on its own stays Fired, so Fired does not prove the condition still holds.") +
                // Said only when nothing counted contradicts it; a skill may repeat this sentence and no other.
                (fired.Length == 0 && uncertain.Length == 0 ? " No alert marked Fired can be read as the current state." :
                    fired.Length > 0 ? $" Whether the {fired.Length} alert(s) marked Fired still hold is not confirmed; check Alerts in the Azure portal." : "") + excludedNote +
                (alertsCutShort ? $" Alerts are kept for {Triage.Span(AlertRetention)}; nothing is known about alerts before that." : ""));

        foreach (var h in recent.Take(10))
            basis.Add($"Resource Health: {h.State} at {h.OccurredAt ?? "time not reported"}" + (h.ReasonType is null ? "" : $", reason type {h.ReasonType}"));
        foreach (var o in (failed ?? []).Concat(operations ?? []).Distinct().Take(10))
            basis.Add($"Activity Log {(o.Unit == "event" ? "event without an operation ID" : "operation")}: {o.OperationName}, status {o.Status}, by {o.Caller ?? "caller not reported"}, at {o.At}" +
                (o.ErrorCode is null ? "" : $", error code {o.ErrorCode}") +
                (e.Children ? $", resource {Triage.Last(o.ResourceId)}" : ""));
        if (operations is { Length: > 10 })
            basis.Add($"{operations.Length - 10} more Activity Log row(s) are in the JSON output (--json).");
        foreach (var c in records.Take(10))
            basis.Add($"Resource Graph change: {c.ChangeType} at {c.ChangedAt}" + (e.Children && c.Target.Length > 0 ? $", resource {Triage.Last(c.Target)}" : "") +
                (c.ChangedBy is null ? "" : $", changed by {c.ChangedBy}") +
                (c.ClientType is null ? "" : $", client {c.ClientType}") + (c.Operation is null ? "" : $", operation {c.Operation}") +
                (c.ChangedProperties.Length == 0 ? "" : $", properties: {string.Join(", ", c.ChangedProperties.Take(8))}" + (c.ChangedProperties.Length > 8 ? ", ..." : "")));
        foreach (var al in alertRows.Take(10))
            basis.Add($"Alert: {al.Name}, severity {al.Severity}, {al.Class} (monitor condition {(al.MonitorCondition.Length == 0 ? "not reported" : al.MonitorCondition)}), started {al.StartedAt}" +
                (al.MonitorService is null ? "" : $", from {al.MonitorService}"));
        foreach (var al in excluded.Take(5))
            basis.Add($"Alert left out of the counts ({al.Timing}): {al.Name}, severity {al.Severity}, monitor condition {(al.MonitorCondition.Length == 0 ? "not reported" : al.MonitorCondition)}, started {al.StartedAt}" +
                ((al.MonitorService ?? al.SignalType) is { } kind ? $", from {kind}" : ""));

        if (deadlineHit)
            next.Add(Triage.RunAgain);
        if (verdict is not ("Unknown" or "NotFound"))
            foreach (var gap in gaps)
                unknown.Add(char.ToUpperInvariant(gap[0]) + gap[1..] + ".");
        if (staleStateless > 0)
            unknown.Add($"{staleStateless} alert(s) from a rule that keeps no state fired before the period and are still marked Fired. They are not counted, and they do not show the current state.");
        if (fired.Length > 0)
            unknown.Add($"Whether the {fired.Length} alert(s) marked Fired still hold. Fired is the recorded condition; a rule that does not resolve its alerts leaves it there for good.");
        if (afterSnapshot > 0)
            unknown.Add($"{afterSnapshot} alert(s) have a start time after the time of this check. They can't describe the state at that time and are not counted, whatever their kind.");
        if (resolvedBefore > 0)
            unknown.Add($"{resolvedBefore} resolved alert(s) started before the period. They are not counted.");
        if (resolvedNoTime > 0)
            unknown.Add($"{resolvedNoTime} resolved alert(s) have no start time, so whether they started in the period is not known. They are not counted.");
        if (loose is { Length: > 0 })
            unknown.Add($"{loose.Length} Activity Log event(s) have no operation ID. They are listed one by one and counted as events: several of them can belong to one operation, so their number is not a number of operations.");
        if (!e.Children && row is not null)
            unknown.Add("Changes to child resources (for example VM extensions) were not checked.");
        unknown.Add("Not checked in this preview: metrics, Service Health events, the guest OS, and anything the resource depends on. Advisor recommendations are not alerts and were not read.");
        if (e.Children)
            unknown.Add($"With --children the change period is at most 1 day ({changeText} here), because reading a whole resource group for longer is slow. Alerts cover {alertText}.");

        if (verdict == "NotFound")
        {
            next.Add("Check the resource ID, or search by name by giving the name in place of the ID.");
            if (operations is { Length: > 0 })
                next.Add("The Activity Log does have operations for this ID (see Basis), so it may have existed and been deleted.");
        }
        if (!e.Children && row is not null)
            next.Add("To include child resources for the last day (slower), run the same command with --children added.");
        if (sources.Any(s => s.Status == SourceWords.PermissionDenied))
            next.Add(Triage.DeniedNote + " For a missing role: Reader on the resource, Monitoring Reader for the Activity Log.");
        if (type == "microsoft.compute/virtualmachines" && row is not null)
            next.Add("For a connection problem to or from this VM, use azops conn with the two IP addresses.");

        var incomplete = Triage.Incomplete(sources, deadlineHit, skipped: unattributed > 0);
        return new("check", incomplete ? TriageReport.Partial : TriageReport.Complete, verdict, answer)
        {
            Query = new CheckQuery(e.Id, healthText, changeText, alertText, Triage.Tw(from), Triage.Tw(e.Now), e.Children),
            Conclusion = conclusion,
            Basis = basis,
            Sources = sources,
            Unknown = unknown,
            NextSteps = next,
            Details = new CheckDetails(verdict, exists, type, row is null ? null : Connectivity.Text(row, "location"), state, power, current,
                recent, withId?.Length, operations is null ? null : failedOperations, operations ?? [], e.Changes.Ok ? records.Length : null, records, alertRows,
                e.Alerts.Ok ? fired.Length : null, e.Alerts.Ok ? resolved.Length : null, e.Alerts.Ok ? uncertain.Length : null, settings)
                {
                    AlertsFiredWithoutState = e.Alerts.Ok ? stateless.Length : null, AlertsExcluded = excluded,
                    ActivityEventsWithoutOperationId = loose?.Length, FailedEventsWithoutOperationId = operations is null ? null : failedEvents,
                    ActivityRecordsWithoutResourceId = unattributed > 0 ? unattributed : null
                },
            // The main target not found, or not readable for lack of permission, is "no result for what was asked".
            ExitCode = verdict == "NotFound" || e.Resource.Status == SourceWords.PermissionDenied
                ? (int)ExitCode.Validation : incomplete ? (int)ExitCode.Failure : (int)ExitCode.Success
        };
    }

    /// <summary>
    /// One row per operation ID and resource. An event without an operation ID stays a row of its own: a
    /// correlation ID covers several operations, so it is never used to merge them. A failed event is never
    /// replaced by a later success, and the status, time and caller of a row come from one event.
    /// </summary>
    internal static CheckOperation[] Group(IEnumerable<ActivityEvent> events) => events
        .Select((e, i) => (Event: e, Key: (e.OperationId is { Length: > 0 } op ? "op:" + op : $"event:{i}") + "|" + e.ResourceId.ToLowerInvariant()))
        .GroupBy(e => e.Key, StringComparer.OrdinalIgnoreCase)
        .Select(group =>
        {
            var timeline = group.Select(g => g.Event).OrderBy(g => g.Time).ToArray();
            bool Has(ActivityEvent ev, params string[] words) => words.Any(w => ev.Status.Equals(w, StringComparison.OrdinalIgnoreCase));
            var decisive = timeline.LastOrDefault(ev => Has(ev, "Failed")) ??
                timeline.LastOrDefault(ev => Has(ev, "Succeeded", "Canceled", "Cancelled")) ?? timeline[^1];
            var outcome = Has(decisive, "Failed") ? "Failed" : Has(decisive, "Succeeded") ? "Succeeded" : "Other";
            return new CheckOperation(decisive.OperationId, decisive.CorrelationId, decisive.OperationName, decisive.Status, outcome,
                Triage.Tw(decisive.Time), decisive.Caller ?? decisive.ObjectId, decisive.ResourceId,
                decisive.Error is null ? null : Errors.SafeCode(decisive.Error.Code), timeline.Length)
                { Time = decisive.Time, Unit = decisive.OperationId is { Length: > 0 } ? "operation" : "event" };
        })
        .OrderByDescending(o => o.Time).ToArray();

    private static string GapNote(List<string> gaps) => gaps.Count == 0 ? "" : $" Not everything was read: {string.Join("; ", gaps)}.";

    private static string Since(HealthEvent h) => h.OccurredAt is null ? "" : $" since {h.OccurredAt}";
    private static string? Empty(string value) => value.Length == 0 ? null : value;

    private static DateTimeOffset? Time(string? text) => DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture,
        DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time) ? time : null;

    // A status entry without an availability state is not a status.
    private static HealthEvent? ReadHealth(JsonElement item)
    {
        var p = item.Field("properties");
        if (p.String("availabilityState") is not { Length: > 0 } state)
            return null;
        var occurred = Time(p.String("occurredTime") ?? p.String("occuredTime"));
        return new(state, p.String("reasonType"), occurred is null ? null : Triage.Tw(occurred.Value)) { Occurred = occurred };
    }

    private static ChangeRecord ReadChange(Dictionary<string, JsonElement> row)
    {
        var at = Time(Connectivity.Text(row, "changedAt"));
        return new(at is null ? "time not reported" : Triage.Tw(at.Value), Connectivity.Text(row, "target"), Connectivity.Text(row, "changeType"),
            Empty(Connectivity.Text(row, "changedBy")), Empty(Connectivity.Text(row, "clientType")), Empty(Connectivity.Text(row, "operation")),
            row.TryGetValue("changedProperties", out var keys) ? keys.Items().Select(k => k.GetString() ?? "").Where(k => k.Length > 0).ToArray() : []);
    }

    private static AlertRecord ReadAlert(Dictionary<string, JsonElement> row)
    {
        var started = Time(Connectivity.Text(row, "startedAt"));
        var condition = Connectivity.Text(row, "monitorCondition");
        // Activity Log alerts, including the Service Health and Resource Health kinds, keep no state: they are
        // marked Fired when they start and never change. https://learn.microsoft.com/azure/azure-monitor/alerts/alerts-overview
        // Either field can name the kind: signalType is "Activity Log" for these alerts, and monitorService can be empty.
        var service = Connectivity.Text(row, "monitorService").Replace(" ", "", StringComparison.Ordinal);
        var signal = Connectivity.Text(row, "signalType").Replace(" ", "", StringComparison.Ordinal);
        var noState = service.StartsWith("ActivityLog", StringComparison.OrdinalIgnoreCase) || signal.Equals("ActivityLog", StringComparison.OrdinalIgnoreCase) ||
            service.Equals("ServiceHealth", StringComparison.OrdinalIgnoreCase) || service.Equals("ResourceHealth", StringComparison.OrdinalIgnoreCase);
        var group = condition.Equals("Resolved", StringComparison.OrdinalIgnoreCase) ? "Resolved" :
            !condition.Equals("Fired", StringComparison.OrdinalIgnoreCase) ? "Uncertain" : noState ? "FiredWithoutState" : "FiredUnconfirmed";
        return new(Connectivity.Text(row, "name"), Connectivity.Text(row, "severity"), condition,
            Connectivity.Text(row, "alertState"), Empty(Connectivity.Text(row, "signalType")), Empty(Connectivity.Text(row, "monitorService")),
            started is null ? "time not reported" : Triage.Tw(started.Value), group) { Started = started };
    }
}
