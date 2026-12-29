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
    string? Operation, string[] ChangedProperties)
{
    [JsonIgnore] public DateTimeOffset? At { get; init; }
}
/// <summary>
/// A caller whose directory entry was read. AppId is set only for a service principal: an application has two IDs,
/// and the Activity Log names it by object ID while a change record names it by application ID.
/// </summary>
internal sealed record Principal(string Name, string ObjectId, string? AppId);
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
    /// <summary>
    /// For a row whose own last status is Accepted or Started: the outcome of the one other row with the same correlation
    /// ID, resource and operation name that has a final status. Azure can log the end under another operation ID.
    /// Null when there is no such row or more than one, so the end is not known.
    /// </summary>
    [JsonIgnore] public string? EndedAs { get; init; }
    /// <summary>The object ID in the claims of the event that decided this row, or null. It is never taken from another event or from the caller text.</summary>
    [JsonIgnore] public string? ObjectId { get; init; }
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
    /// <summary>Azure Arc machines only: the agent's connection status and when it last changed, as Resource Graph lists them.</summary>
    public string? ArcAgentStatus { get; init; }
    public string? ArcAgentStatusAt { get; init; }
    /// <summary>Display names read for the caller IDs in this report. Null when none was read.</summary>
    public Principal[]? Principals { get; init; }
    /// <summary>ActivityOperations and FailedOperations count rows that have an operation ID. These two count single events without one.</summary>
    public int? ActivityEventsWithoutOperationId { get; init; }
    public int? FailedEventsWithoutOperationId { get; init; }
    /// <summary>Rows of the Policy category with the status Failed. They are in neither failed count, and are not added to them.</summary>
    public int? FailedPolicyRows { get; init; }
    public string ActivityCountUnits { get; init; } = "activityOperations: every resource and operation ID counted once, whatever the category of its rows. " +
        "failedOperations: operations whose rows outside the Policy category failed, worked out apart from activityOperations. " +
        "activityEventsWithoutOperationId and failedEventsWithoutOperationId: single log events; several can belong to one operation. " +
        "failedPolicyRows: rows of the Policy category with the status Failed; they are in neither failed count and are not added to them.";
}

internal sealed record CheckEvidence(string Id, TimeSpan HealthWindow, TimeSpan ChangeWindow, bool Children, DateTimeOffset Now,
    Outcome<IReadOnlyList<Dictionary<string, JsonElement>>> Resource, Outcome<JsonElement[]> Health,
    Outcome<JsonElement[]> Activity, Outcome<IReadOnlyList<Dictionary<string, JsonElement>>> Changes,
    Outcome<IReadOnlyList<Dictionary<string, JsonElement>>> Alerts, Outcome<JsonElement[]> Diagnostics)
{
    /// <summary>Period for alerts. It is separate from the change period, which --children shortens.</summary>
    public TimeSpan? AlertWindow { get; init; }
    /// <summary>Read only after Resource Health failed: the subscription's registration of Microsoft.ResourceHealth.</summary>
    public Outcome<JsonElement[]>? HealthProvider { get; init; }
    /// <summary>
    /// The list of status records, for the history only. When it is given, Health holds the one current status that was
    /// read on its own, and no list entry is ever used as the current state.
    /// </summary>
    public Outcome<JsonElement[]>? HealthHistory { get; init; }
    /// <summary>Directory objects for the caller IDs, for names only. Null when no ID needed a name.</summary>
    public Outcome<JsonElement[]>? Directory { get; init; }
    public string? SubscriptionName { get; init; }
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
    /// <summary>A change record and an Activity Log operation this close in time are taken as the same change.</summary>
    internal static readonly TimeSpan MatchWindow = TimeSpan.FromMinutes(5);
    internal const string ProviderApiVersion = "2021-04-01";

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
        // The current state is read on its own. The list is history: its entry named "current" can come without a state.
        var health = context.CaptureAsync(async t => new[] { await azure.ArmGetAsync(ArmRead.Get(
            $"{id}/providers/Microsoft.ResourceHealth/availabilityStatuses/current?api-version={HealthApiVersion}"), t) });
        var healthHistory = context.CaptureAsync(t => azure.ArmListAsync(ArmRead.Get(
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

        // The subscription's name is for the text only; without it the report is the same. One row is expected, so one page is read.
        var subscriptionName = context.OptionalAsync(t => azure.GraphFirstPageAsync(Kql.Load("resource-subscription", ("id", Kql.Str(subscription.ToLowerInvariant()))), scope, t));

        // Resource Health failed: one more read says whether the provider is registered. Without it only the code is reported.
        var healthResult = await health;
        var provider = healthResult.Ok || healthResult.Error == SourceWords.DeadlineReason || NoHealthFor(healthResult) ? null
            : await context.CaptureAsync(async t => new[] { await azure.ArmGetAsync(ArmRead.Get(
                $"/subscriptions/{subscription}/providers/Microsoft.ResourceHealth?api-version={ProviderApiVersion}"), t) });
        var activityResult = await activity;
        var changeResult = await changes;
        // Names for the IDs that stand where a caller is named. One request, and a failure changes names only:
        // it never stops the report and never makes it partial.
        var ids = PrincipalIds(activityResult, changeResult, id, a.Children);
        var directory = ids.Length == 0 ? null : await context.OptionalAsync(t => azure.DirectoryObjectsAsync(ids, t));
        var evidence = new CheckEvidence(id, healthWindow, changeWindow, a.Children, to, await resource, healthResult,
            activityResult, changeResult, await alerts, await diagnostics)
        {
            AlertWindow = alertWindow, HealthProvider = provider, Directory = directory, HealthHistory = await healthHistory,
            SubscriptionName = (await subscriptionName).Value?.Rows.Select(r => Connectivity.Text(r, "name")).FirstOrDefault(n => n.Length > 0)
        };
        // The health report is final here: every health read returned, with its pages and retries, and the status,
        // the verdict and the exit code are set. Only now is the first security request sent, so it can't take any
        // request quota a health read needed, and its result is attached without changing anything above.
        var report = Evaluate(evidence, context.DeadlineHit) with { Resolved = [resolution] };
        var details = report.Details as CheckDetails;
        var security = await SecurityCheck.RunAsync(context, id, details?.Type, details?.Exists == true, alertWindow);
        // One sentence of the health part is about something the security part also looks at. With a security part, it
        // says where, in words that hold whether that read worked or not; nothing else of the health report is touched.
        return security is null ? report : report with
        {
            Security = security,
            Unknown = report.Unknown.Select(u => u.Contains(RolesAbove, StringComparison.Ordinal) ? $"{u} {RolesAboveSeeSecurity}" : u).ToArray()
        };
    }

    /// <summary>
    /// The service's own answer that the resource type has no Resource Health. Only HTTP 422 with this code is that
    /// answer; any other status or code is a failed read. It is not a gap, and it is never read as "available".
    /// </summary>
    internal static bool NoHealthFor(Outcome<JsonElement[]> health) =>
        !health.Ok && health.HttpStatus == 422 && string.Equals(health.Code, "UnsupportedResourceType", StringComparison.OrdinalIgnoreCase);

    internal const string RolesAbove = "Role assignments made on the resource group, the subscription or a management group also apply to this resource, and this part did not check changes to them";
    internal const string RolesAboveSeeSecurity = "Whether the current role assignments were read, and their numbers if they were, is under Security.";

    private static string? AsGuid(string? value) => Guid.TryParse(value, out var guid) && guid != Guid.Empty ? guid.ToString() : null;

    /// <summary>
    /// Every ID that stands where a caller is named in the report: the callers and object IDs of Activity Log records for
    /// this resource (the read is already limited to the period), and the account of a change record. The appid claim
    /// is left out: it is an application ID, and the directory is asked by object ID. With --children the Activity Log
    /// read covers the whole resource group, so records of other resources are skipped and can't crowd these out.
    /// </summary>
    internal static string[] PrincipalIds(Outcome<JsonElement[]> activity, Outcome<IReadOnlyList<Dictionary<string, JsonElement>>> changes,
        string id, bool children)
    {
        var ids = new List<string?>();
        foreach (var row in (activity.Ok ? activity.Value! : []).Where(r => ActivityChanges.InScope(ActivityChanges.EventResourceId(r), id, children)))
        {
            var claims = row.Field("claims");
            ids.AddRange([AsGuid(row.String("caller")), AsGuid(claims.String("http://schemas.microsoft.com/identity/claims/objectidentifier")),
                AsGuid(claims.String("oid"))]);
        }
        foreach (var row in changes.Ok ? changes.Value! : [])
            ids.Add(AsGuid(Connectivity.Text(row, "changedBy")));
        return ids.OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).Take(1000).ToArray();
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

        // Azure Arc: the agent's connection to Azure, as Resource Graph lists it. It says nothing about the machine's workload.
        var arc = row is not null && Is(type, "microsoft.hybridcompute/machines") ? Empty(Connectivity.Text(row, "agentStatus")) : null;
        var arcAt = arc is null ? null : Time(Connectivity.Text(row!, "agentStatusAt")) is { } changed ? Triage.Tw(changed) : null;

        // Names. A caller is known by one verified ID, the object ID of its directory entry, and is grouped by that ID,
        // never by its display name. An application ID is taken as another ID of the same caller only when exactly one
        // object ID is shown to be that application: by a directory entry that is a service principal, or by a request
        // the application sent with no user (idtyp "app"). The appid claim of a user's request names the client the
        // user signed in to, so it ties nothing.
        var byObject = new Dictionary<string, Principal>(StringComparer.OrdinalIgnoreCase);
        var owners = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);   // application ID -> object IDs shown to be it
        var appsOf = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);   // object ID -> application IDs it sent app-only requests as
        static void Tie(Dictionary<string, HashSet<string>> map, string key, string value)
        {
            if (!map.TryGetValue(key, out var set))
                map[key] = set = new(StringComparer.OrdinalIgnoreCase);
            set.Add(value);
        }
        foreach (var item in e.Directory is { Ok: true } read ? read.Value! : [])
            if (AsGuid(item.String("id")) is { } oid && item.String("displayName") is { Length: > 0 } display)
            {
                var appId = Is(item.String("@odata.type"), "#microsoft.graph.servicePrincipal") ? AsGuid(item.String("appId")) : null;
                byObject[oid] = new Principal(display, oid, appId);
                if (appId is not null)
                    Tie(owners, appId, oid);
            }
        var unnamed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // The verified ID an ID stands for: itself, or the one object ID an application ID belongs to. A conflict is left alone.
        string Resolve(string guid) => !byObject.ContainsKey(guid) && !appsOf.ContainsKey(guid) &&
            owners.TryGetValue(guid, out var objects) && objects.Count == 1 ? objects.First() : guid;
        string Who(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
                return "caller not reported (unattributed)";
            if (AsGuid(raw) is not { } guid)
                return raw;
            var key = Resolve(guid);
            if (byObject.TryGetValue(key, out var p))
                return p.AppId is null ? $"{p.Name} (object ID {p.ObjectId})" : $"{p.Name} (application; object ID {p.ObjectId}, application ID {p.AppId})";
            if (appsOf.TryGetValue(key, out var apps) && apps.Count == 1)
                return $"an application (object ID {key}, application ID {apps.First()}; name not read)";
            unnamed.Add(guid);
            return raw;
        }
        // One Activity Log record: who it is counted under, and how that is shown. Three rules, and no others:
        // 1. A record whose claims hold an object ID is counted under that ID, as it is. No alias rewrites it.
        // 2. A record without one is counted under its caller text, as it is, even when that text is a GUID. It is never
        //    counted with a record of rule 1; when it may be the same caller, only the text shown says so.
        //    A record with neither is unattributed.
        // 3. An alias (Resolve) changes what is shown: a name and the two IDs of an application, here and for the account
        //    of a change record. It never changes which records are counted together.
        var textWithId = new HashSet<string>(StringComparer.OrdinalIgnoreCase);   // caller texts seen on a record that has a claims object ID
        var claimIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);     // every claims object ID in the records
        static string? CallerText(string? caller) => string.IsNullOrWhiteSpace(caller) || AsGuid(caller) is not null ? null : caller.Trim();
        static string ActorKey(string? caller, string? objectId) => objectId is not null ? "id:" + objectId :
            string.IsNullOrWhiteSpace(caller) ? "none" : "caller:" + caller.Trim();
        // An object ID from a record's own claims, shown as it is.
        string Described(string objectId)
        {
            if (byObject.TryGetValue(objectId, out var p))
                return p.AppId is null ? $"{p.Name} (object ID {p.ObjectId})" : $"{p.Name} (application; object ID {p.ObjectId}, application ID {p.AppId})";
            if (appsOf.TryGetValue(objectId, out var apps) && apps.Count == 1)
                return $"an application (object ID {objectId}, application ID {apps.First()}; name not read)";
            unnamed.Add(objectId);
            return objectId;
        }
        string Actor(string? caller, string? objectId)
        {
            var text = CallerText(caller);
            if (objectId is not null)
                return text is null ? Described(objectId) : $"{text} (object ID {objectId})";
            if (text is not null)
                return textWithId.Contains(text) ? $"{text} (no object ID on this record; it may be the same caller as the one listed with an object ID)" : text;
            if (AsGuid(caller) is not { } guid)
                return Who(caller);
            // A GUID caller that is, or stands for, the object ID of another record: said, and still counted apart.
            var same = claimIds.Contains(guid) ? guid : Resolve(guid) is var alias && claimIds.Contains(alias) ? alias : null;
            return same is null ? Who(guid) : $"{guid} (no object ID on this record; it may be the same caller as {Described(same)})";
        }

        // 2. Resource Health. Only the entry named "current" says what the state is; older entries are history.
        // The current entry is the state when it was read. It is used even when it started after the cut-off time,
        // because it is the newer, true state. The history count is period data and stops at the cut-off time.
        HealthEvent? current = null;
        HealthEvent[] recent = [];
        if (e.Health.Ok)
            current = e.Health.Value!.Where(h => h.String("name") == "current").Select(ReadHealth).FirstOrDefault(h => h is not null);
        // History comes from the list. A caller that gives one read only (no separate list) gets its history from that read.
        var history = e.HealthHistory ?? e.Health;
        if (history.Ok)
            // The list's entry named "current" is the same status as the one read on its own. When its time is not a
            // start time (see StartMargin), it is not a record that started in the period, so it is not counted or listed.
            recent = history.Value!.Where(h => h.String("name") != "current" || ReadHealth(h)?.Occurred < e.Now - StartMargin)
                .Select(ReadHealth).OfType<HealthEvent>().Where(h => h.Occurred >= e.Now - e.HealthWindow && h.Occurred <= e.Now)
                .OrderByDescending(h => h.Occurred).ToArray();
        // Read only after Resource Health failed. NotRegistered is the one state that names the cause.
        var registration = e.HealthProvider is { Ok: true } reg ? reg.Value!.FirstOrDefault().String("registrationState") : null;
        var unregistered = !e.Health.Ok && (Is(registration, "NotRegistered") || Is(registration, "Unregistered"));
        // The registration state is the cause only when the failed read itself points at registration. With any other
        // error (a 403, for example) the two are reported as separate facts.
        var notRegistered = unregistered && (Is(e.Health.Code, "MissingSubscriptionRegistration") || Is(e.Health.Code, "SubscriptionNotRegistered"));
        var registrationFact = unregistered && !notRegistered;
        if (e.HealthProvider is not null)
            sources.Add(new("Resource provider registration (Microsoft.ResourceHealth)", e.HealthProvider.Ok ? SourceWords.Queried : SourceWords.NotEvaluated,
                e.HealthProvider.Ok ? $"Registration state {registration ?? "not reported"}." : $"Could not be read, so the cause of the Resource Health failure is not known. {e.HealthProvider.Error}"));
        var noHealth = NoHealthFor(e.Health);
        if (noHealth)
            sources.Add(new("Resource Health", SourceWords.NotApplicable, "Not applicable: Azure has no Resource Health for this resource type (the service answered HTTP 422, UnsupportedResourceType)."));
        else
        Source("Resource Health", e.Health, current is null ? "Resource Health returned no current status for this resource." :
            $"State when read {current.State}" + (history.Ok ? $"; {recent.Length} status record(s) started in the last {healthText}, up to {Triage.Tw(e.Now)}." : "."));
        // The list is read for the history only. When it fails, the current state above still stands and no count is given.
        // The list of a type without Resource Health gives the same answer; that one is said once, above.
        if (e.HealthHistory is { Ok: false } failedHistory && !(noHealth && NoHealthFor(failedHistory)))
            Source("Resource Health history", failedHistory, "");
        // Resource Health can give the time of the read as the time of the status (a deallocated VM, for example), so the
        // time is a start time only when it is clearly before this check began. Otherwise it is given as the read time.
        var started = current?.Occurred is { } occurred && occurred < e.Now - StartMargin;
        var since = started ? $" since {current!.OccurredAt}" : "";
        var readAt = started || current?.OccurredAt is null ? "" : $" (read at {current.OccurredAt})";
        var afterCutOff = current is null || started ? ""
            : current.OccurredAt is null ? " Resource Health gave no time, so when this state began is not known."
            : $" The time Resource Health gives, {current.OccurredAt}, is the time of the read (the cut-off time of this check is {Triage.Tw(e.Now)}), so it is not a start time: " +
              "when this state began is not known, and it is not among the status records counted for the period.";
        // Who caused an Unavailable state, as Resource Health names it. A user's action (stopping a VM) is not a platform fault.
        var reasonKey = new string((current?.ReasonType ?? "").Where(char.IsLetter).ToArray()).ToLowerInvariant();
        var byUser = Is(current?.State, "Unavailable") && reasonKey is "userinitiated" or "customerinitiated";

        // 3. Changes: Activity Log operations and Resource Graph change records.
        CheckOperation[]? operations = null;
        CheckOperation[] unpolicied = [];
        CheckOperation[] policyOnly = [];
        static string Key(CheckOperation o) => o.OperationId + "|" + o.ResourceId.ToLowerInvariant();
        ActivityEvent[] policyFailed = [];
        CheckOperation[] writes = [];
        CheckOperation[] actions = [];
        CheckOperation[] roleChanges = [];
        ActivityEvent[] writeEvents = [];
        ActivityEvent[] logged = [];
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
                // f. Failed rows of the Policy category are taken from the events themselves, before any grouping, and counted as
                // rows: grouping by operation ID keeps one deciding event for a group, which would drop the others.
                policyFailed = events.Where(ev => Is(ev.Category, "Policy") && Is(ev.Event.Status, "Failed")).Select(ev => ev.Event).OrderByDescending(ev => ev.Time).ToArray();
                // The number of operations is what it always was: every event, one row per resource and operation ID,
                // whatever its category. This is also the list in the JSON output.
                operations = Group(events.Select(ev => ev.Event));
                // The breakdown is worked out on its own and not from that list: the events outside the Policy category,
                // grouped by the same rule, so a Policy row that shares an operation ID never decides for them.
                unpolicied = Pair(Group(events.Where(ev => !Is(ev.Category, "Policy")).Select(ev => ev.Event)));
                // Groups that have Policy rows only: what is left of the total once the rows above are told apart.
                var outsidePolicy = unpolicied.Where(o => o.Unit == "operation").Select(Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
                policyOnly = Group(events.Where(ev => Is(ev.Category, "Policy")).Select(ev => ev.Event)).Where(o => o.Unit == "event" || !outsidePolicy.Contains(Key(o))).ToArray();
                logged = events.Select(ev => ev.Event).ToArray();
                foreach (var ev in logged)
                    if (ev.ClaimsObjectId is { } claimed)
                    {
                        claimIds.Add(claimed);
                        if (CallerText(ev.Caller) is { } text)
                            textWithId.Add(text);
                    }
                // Only a request the application sent itself ties its two IDs, by the object ID in its own claims, and never
                // against what the directory said.
                foreach (var ev in logged)
                    if (ev is { AppOnly: true, ClaimsObjectId: { } oid, AppId: { } app } &&
                        (!byObject.TryGetValue(oid, out var known) || Is(known.AppId, app)))
                    {
                        Tie(owners, app, oid);
                        if (known is null)
                            Tie(appsOf, oid, app);
                    }
                // Writes and deletes with any status: one that was only accepted is still the latest logged write. Each row is
                // one operation (or one event without an operation ID), so its status, time and caller belong together.
                writeEvents = events.Where(ev => (ev.Category is null || Is(ev.Category, "Administrative")) &&
                        (ev.Event.OperationName.EndsWith("/write", StringComparison.OrdinalIgnoreCase) ||
                         ev.Event.OperationName.EndsWith("/delete", StringComparison.OrdinalIgnoreCase)))
                    .Select(ev => ev.Event).ToArray();
                writes = Pair(Group(writeEvents), unpolicied);
                // d. Actions (a restart, for example) change nothing that leaves a write, so the latest one is reported on its own.
                actions = Pair(Group(events.Where(ev => (ev.Category is null || Is(ev.Category, "Administrative")) &&
                    ev.Event.OperationName.EndsWith("/action", StringComparison.OrdinalIgnoreCase)).Select(ev => ev.Event)), unpolicied);
                // e. Role assignments made on this resource itself. Their records name a child ID of the resource, and they
                // are used only when the Activity Log read that was made already returned them.
                roleChanges = Group(named.Where(r => r.Id?.StartsWith(e.Id + "/providers/Microsoft.Authorization/roleAssignments/", StringComparison.OrdinalIgnoreCase) == true)
                    .Select(r => ActivityChanges.ReadEvent(r.Row, r.Id!))
                    .Where(ev => ev.OperationName.Equals("Microsoft.Authorization/roleAssignments/write", StringComparison.OrdinalIgnoreCase) ||
                        ev.OperationName.Equals("Microsoft.Authorization/roleAssignments/delete", StringComparison.OrdinalIgnoreCase)));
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
        // Failures come from the breakdown, never from the total above.
        var failed = operations is null ? null : unpolicied.Where(o => o.Outcome == "Failed").ToArray();
        var refusedByPolicy = failed?.Count(o => Is(o.ErrorCode, "RequestDisallowedByPolicy")) ?? 0;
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
        // The service's own answer that the type has no diagnostic settings. That is not a failed read and not a gap.
        // Only HTTP 400 with this code is that answer. The same code on a 403 or a 500 is a failed read and stays a gap.
        var noDiagnostics = !e.Diagnostics.Ok && e.Diagnostics.HttpStatus == 400 && Is(e.Diagnostics.Code, "ResourceTypeNotSupported");
        if (noDiagnostics)
            sources.Add(new("Diagnostic settings", SourceWords.NotApplicable, "Not applicable: this resource type does not support diagnostic settings (the service answered HTTP 400, ResourceTypeNotSupported)."));
        else
        Source("Diagnostic settings", e.Diagnostics, settings is { Length: > 0 }
            ? $"{settings.Length} setting(s): " + string.Join("; ", settings.Select(s => $"{s.Name} -> " + (s.WorkspaceId is null ? "no Log Analytics workspace" : $"workspace {Triage.Last(s.WorkspaceId)}") +
                $" ({(s.Categories.Length == 0 ? "no log category enabled" : string.Join(", ", s.Categories))})"))
            : "No diagnostic setting. That means resource logs are not exported; it does not mean there is no telemetry.");

        // Verdict. Healthy needs a confirmed current Available, every source read, and nothing else found.
        var healthState = current?.State;
        var transitional = state is not null && !Is(state, "Succeeded") && !Is(state, "Failed") && !Is(state, "Canceled");
        if (deadlineHit)
            gaps.Add("the time limit passed before every source returned");
        // The list of status records is a read of its own. Its failure is a gap whenever the current state is not one:
        // the current state was read, or the type has none and the list failed for any other reason than that. Only
        // the same answer from both (HTTP 422, UnsupportedResourceType) means there is nothing to read.
        if (e.Health.Ok ? !history.Ok : noHealth && e.HealthHistory is { Ok: false } list && !NoHealthFor(list))
            gaps.Add("the Resource Health status records for the period could not be read");
        if (notRegistered)
            gaps.Add("Resource Health could not be read, because the subscription has not registered the Microsoft.ResourceHealth resource provider");
        else if (noHealth)
        {
            // Not a gap: there is nothing to read. The answer says so and never says "available".
        }
        else if (!e.Health.Ok)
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
        if (!e.Diagnostics.Ok && !noDiagnostics)
            gaps.Add("diagnostic settings could not be read");
        var problems = new List<string>();
        if (Is(state, "Failed"))
            problems.Add("its provisioningState is Failed");
        if (Is(healthState, "Unavailable") && !byUser)
            problems.Add($"Resource Health reported Unavailable{since} when it was read{readAt}" + (current!.ReasonType is { } reasonType
                ? $", reason type {reasonType}" : ", reason type not reported, so it is not known whether the platform or a user's action caused it"));
        var warnings = new List<string>();
        if (Is(healthState, "Degraded"))
            warnings.Add($"Resource Health reported Degraded{since} when it was read{readAt}");
        // The order of the first sentence is fixed: failed operations, then alerts marked Fired, then stateless alerts.
        var findings = new List<string>();
        if (failed is { Length: > 0 })
            findings.Add(string.Join(" and ", new[] { failedOperations > 0 ? $"{failedOperations} operation(s) failed" : null,
                    failedEvents > 0 ? $"{failedEvents} event(s) without an operation ID have the status Failed" : null }.OfType<string>()) +
                $" in the last {changeText}" + (refusedByPolicy == 0 ? "" : $" ({refusedByPolicy} of them with the error code RequestDisallowedByPolicy)") +
                $", the latest {failed[0].OperationName} at {failed[0].At}");
        // Said also when they are the only failures. The two numbers are not added and neither is taken off the other.
        if (policyFailed.Length > 0)
            findings.Add($"{policyFailed.Length} Activity Log row(s) of the Policy category have the status Failed in the last {changeText}, the latest {policyFailed[0].OperationName} at {Triage.Tw(policyFailed[0].Time)}; " +
                "they are counted apart from failed operations, and some of them may be the policy evaluation records of the same write requests, which can't be confirmed row by row");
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

        // "Every source was read" is taken from the list of sources itself, the one the status and the exit code are
        // taken from, and not worked out a second time: a source in it that failed or was denied is a gap, whatever
        // the lines above made of it.
        var unread = sources.Where(s => s.Status is SourceWords.QueryFailed or SourceWords.PermissionDenied).Select(s => s.Source).ToArray();
        if (gaps.Count == 0 && (unread.Length > 0 || unattributed > 0))
            gaps.Add(unread.Length > 0 ? $"not every source needed to judge health was read ({string.Join(", ", unread)})" : "not every record could be used");
        // Known failures come before gaps: with both, the answer names the failures first and never says "no problem found".
        var verdict = !e.Resource.Ok ? "Unknown" : row is null ? "NotFound" : problems.Count > 0 ? "Unhealthy" :
            warnings.Count > 0 ? "Degraded" : byUser ? "UnavailableByUserAction" : gaps.Count > 0 && findings.Count > 0 ? "FindingsFound (partial coverage)" :
            gaps.Count > 0 ? "NoIssueFound (partial coverage)" :
            noHealth ? findings.Count > 0 ? "FindingsFound (no Resource Health for this type)" : "NoIssueFound (no Resource Health for this type)" :
            findings.Count > 0 ? "AvailableWithFindings" : "Healthy";
        var name = Triage.Last(e.Id);
        // Only the two final states are "stopped". Stopping, deallocating and starting are still changing, and are said as they are.
        var stopped = Is(power, "PowerState/stopped") || Is(power, "PowerState/deallocated");
        var userAction = !byUser ? "" : (stopped ? $"its power state is {power}, and " : "") +
            $"Resource Health reports Unavailable with reason type {current!.ReasonType} when read{since}{readAt}" +
            (stopped || power is null ? "" : $"; its power state when read is {power}, which is not a stopped state");
        // Said in every answer about a type without Resource Health, so that no answer reads as "available".
        var noHealthLead = $"Azure has no Resource Health for the type of {name}, so azops can't say that it is available.";
        var noHealthNote = noHealth ? " Azure has no Resource Health for this resource type, so that source says nothing here." : "";
        var resolvedNote = resolved.Length > 0 ? $" {resolved.Length} alert(s) started in the last {alertText} and are resolved." : "";
        var answer = verdict switch
        {
            "Unknown" => $"Can't tell: the resource {name} could not be read from Resource Graph ({e.Resource.Status}). Nothing below shows whether it exists or is healthy.",
            "NotFound" => $"Can't confirm that {name} exists: Resource Graph has no row for this resource ID in subscription {e.Id.Split('/')[2]}. " +
                "The ID may be mistyped, you may lack read access, the resource may have been deleted, it may be too new to appear, or it may be " +
                "a child resource that Resource Graph does not list as its own row (a subnet, for example). " +
                "An empty change list below does not mean that nobody changed it.",
            "Unhealthy" => $"Yes, {name} has a problem now: {string.Join("; ", problems.Concat(warnings).Concat(findings))}." +
                (byUser ? $" Separately, {userAction}." : "") + GapNote(gaps) + noHealthNote,
            // A user's action is not a platform fault, and a stopped resource is not healthy: the answer says neither.
            "UnavailableByUserAction" => $"{name} is {(stopped ? "stopped" : "unavailable")}, and a user's action caused it: {userAction}. " +
                "Resource Health does not report this as a platform fault. It is not a healthy state either: the resource is not available." +
                (findings.Count == 0 ? "" : $" Also recorded: {string.Join("; ", findings)}.") + GapNote(gaps),
            "Degraded" => $"{name} is degraded: {string.Join("; ", warnings.Concat(findings))}." + GapNote(gaps),
            // With a gap, the first words are always that the state is not known yet. Findings still come before what was not read.
            // A gap is something that was not read, or something that was read and is not a known state (Resource Health "Unknown").
            "FindingsFound (partial coverage)" => $"Can't yet tell whether {name} is healthy: findings were recorded, and not everything is known. " +
                $"Findings: {string.Join("; ", findings)}. Not known or not read: {string.Join("; ", gaps)}.{noHealthNote}",
            "NoIssueFound (no Resource Health for this type)" => $"{noHealthLead} The other sources needed to judge health were all read and show no availability or operations problem: it exists" +
                (state is null ? "" : $", provisioningState is {state}") +
                $", no failed operation or event was recorded in the last {changeText}, and no alert marked Fired can be read as the current state.{resolvedNote}{excludedNote}",
            "FindingsFound (no Resource Health for this type)" => $"{noHealthLead} The other sources needed to judge health were all read, and they recorded: {string.Join("; ", findings)}.{resolvedNote}{excludedNote}",
            // "Problem" here is one of availability or operations. What the security part found is on the next line of the conclusion.
            "Healthy" => $"No availability or operations problem found with {name}: it exists" + (state is null ? "" : $", provisioningState is {state}") +
                $", Resource Health reports Available when read, every source needed to judge health was read, no failed operation or event was recorded in the last {changeText}, and no alert marked Fired can be read as the current state.{resolvedNote}{excludedNote}",
            "AvailableWithFindings" => $"{name} is Available when read, but: {string.Join("; ", findings)}.{resolvedNote}{excludedNote}",
            _ => $"Can't yet tell whether {name} is healthy: {string.Join("; ", gaps.Concat(findings))}. Nothing that was read shows a problem, but that is not a clean result.{noHealthNote}"
        };

        // i. A stopped VM is said first, whatever else was found. Who stopped it is said only when Resource Health names a user's action.
        if (stopped && !byUser && verdict is not ("Unknown" or "NotFound"))
            answer = $"{name} is stopped (power state {power} when read). " + answer;

        var conclusion = new List<string>();
        if (e.SubscriptionName is { Length: > 0 } subscriptionName)
            conclusion.Add($"Subscription: {subscriptionName}.");
        if (arc is not null)
            conclusion.Add($"Azure Arc agent: {arc}, status last changed at {arcAt ?? "a time that is not reported"} (as Resource Graph lists it). " +
                "This is the agent's connection to Azure. It is not proof that the machine is healthy.");
        if (row is not null)
            conclusion.Add($"State when read: type {type}, location {Connectivity.Text(row, "location")}, provisioningState {state ?? "not reported for this type"}" +
                (power is null ? "" : $", power state {power}") + ".");
        if (registrationFact)
            conclusion.Add($"Resource provider registration, read separately: Microsoft.ResourceHealth is {registration} in this subscription. " +
                "The failed Resource Health read does not say that this is the cause (its status and code are under Sources), so the two are reported as separate facts.");
        if (current is not null)
            conclusion.Add($"Resource Health when read: {current.State}{since}" + (current.ReasonType is null ? "" : $", reason type {current.ReasonType}") +
                $".{afterCutOff} " + (history.Ok ? $"{recent.Length} status record(s) started in the last {healthText}, up to {Triage.Tw(e.Now)}."
                    : $"The status records of the last {healthText} could not be read, so earlier states are not known."));
        // Who changed it, in two separate sentences: the newest change record, and the newest write the Activity Log holds.
        // A change record is filed under an account; only an Activity Log operation shows who sent a request. A write
        // close to the record in time is said as that and no more: closeness does not show which request made the change.
        var latestRecord = records.Where(c => c.At is not null).OrderByDescending(c => c.At).FirstOrDefault();
        var latestWrite = writes.FirstOrDefault();
        const string filedNote = "a change that the platform or an agent on the machine reports is also filed under an account.";
        // Records without a resource ID may belong to this resource, so "none" is said only of the rest.
        var readNote = unattributed > 0 ? " among the records that were read and name a resource" : "";
        if (latestRecord is not null)
        {
            // Compared: writes and deletes on the record's own resource. A read, or a write on another resource, is not a match.
            var target = latestRecord.Target.Length > 0 ? latestRecord.Target : e.Id;
            var nearest = writeEvents.Where(ev => ev.ResourceId.Equals(target, StringComparison.OrdinalIgnoreCase))
                .OrderBy(ev => (ev.Time - latestRecord.At!.Value).Duration()).FirstOrDefault();
            var apart = nearest is null ? TimeSpan.Zero : (nearest.Time - latestRecord.At!.Value).Duration();
            string Named(ActivityEvent ev) => $"{ev.OperationName} by {Actor(ev.Caller, ev.ClaimsObjectId)}, status {ev.Status}, at {Triage.Tw(ev.Time)}";
            var filed = latestRecord.ChangedBy is null ? "the record names no account" : $"the record is filed under {Who(latestRecord.ChangedBy)}";
            conclusion.Add($"Latest change record: {latestRecord.ChangedAt}, {latestRecord.ChangeType}" +
                (e.Children && latestRecord.Target.Length > 0 ? $" on {Triage.Last(latestRecord.Target)}" : "") +
                (latestRecord.ChangedProperties.Length == 0 ? "" : $", properties {string.Join(", ", latestRecord.ChangedProperties.Take(5))}" + (latestRecord.ChangedProperties.Length > 5 ? ", ..." : "")) +
                $"; {filed}" + (latestRecord.ClientType is null ? "" : $", client {latestRecord.ClientType}") + "." +
                (operations is null ? " The Activity Log could not be read, so whether an operation matches this record is not known."
                    : nearest is null ? $" No write or delete on this resource was logged within 5 minutes of it{readNote}, and none was read for the period. " +
                        $"So the record does not show that this account made the change itself: {filedNote}"
                    : apart <= MatchWindow ? $" A write or delete on this resource was logged {Apart(apart)} from it: {Named(nearest)}. " +
                        $"Being close in time does not show that this operation made the change, or that the account the record is filed under made it itself: {filedNote}"
                    : $" No write or delete on this resource was logged within 5 minutes of it{readNote}; the nearest one that was read is {Apart(apart)} away ({Named(nearest)}). " +
                        $"So the record does not show that this account made the change itself: {filedNote}"));
        }
        else if (e.Changes.Ok)
            conclusion.Add($"Latest change record: none in the last {changeText}.");
        if (operations is not null)
        {
            // Succeeded, Failed and Canceled are final. Any other status (Accepted, Started, ...) is a request on record, not a completed one.
            conclusion.Add(latestWrite is null
                ? unattributed > 0
                    ? $"Latest write or delete with an Activity Log record: none among the records that were read and name a resource, in the last {changeText}. " +
                      $"{unattributed} record(s) have no resource ID, so this does not show that the resource has none."
                    : $"Latest write or delete with an Activity Log record: none in the last {changeText}."
                : $"Latest write or delete with an Activity Log record: {latestWrite.OperationName} by {Actor(latestWrite.Caller, latestWrite.ObjectId)} at {latestWrite.At}, status {latestWrite.Status}" +
                  (ActivityChanges.Terminal(latestWrite.Status) ? "" : latestWrite.EndedAs is { } ended
                      ? $" (another record with the same correlation ID, for the same operation on this resource, has the status {ended})"
                      : " (whether it completed is not confirmed: this status is not a final one)") +
                  (e.Children ? $", on {Triage.Last(latestWrite.ResourceId)}" : "") + ".");
            if (latestRecord is not null && latestWrite is not null && (latestRecord.At!.Value - latestWrite.Time).Duration() > MatchWindow)
                conclusion.Add(latestRecord.At.Value > latestWrite.Time
                    ? $"These two do not agree: the latest change record ({latestRecord.ChangedAt}) is newer than the latest logged write ({latestWrite.At}). The latest logged write is not the latest change."
                    : $"These two do not agree: the latest logged write ({latestWrite.At}) is newer than the latest change record ({latestRecord.ChangedAt}). A write does not always leave a change record, and a record can arrive late.");
            if (writes.Length > 0)
            {
                // One group per verified ID. Two callers with one display name, or with one caller text, stay two groups.
                var callers = writes.GroupBy(o => ActorKey(o.Caller, o.ObjectId), StringComparer.OrdinalIgnoreCase).OrderByDescending(g => g.Max(o => o.Time)).ToArray();
                conclusion.Add("Logged writes and deletes by caller: " + string.Join("; ", callers.Take(5).Select(g =>
                    {
                        var last = g.MaxBy(o => o.Time)!;
                        return $"{Actor(last.Caller, last.ObjectId)}: {g.Count()}, latest {last.At} ({last.Status})";
                    })) + (callers.Length > 5 ? "; more callers are in Basis or the JSON output (--json)." : "."));
            }
            if (operations.Length == 0)
                conclusion.Add(row is null ? "Zero operations and events for an ID that was not found is not evidence that nothing changed."
                    : unattributed > 0
                        ? $"No operation or event that names this resource was read for that period{(e.Children ? "" : " (child resources were not checked)")}. " +
                          $"{unattributed} record(s) have no resource ID, so this is not evidence that the resource has none. Activity Log entries can arrive up to 20 minutes late."
                        : $"No operation or event was recorded for this resource in that period{(e.Children ? "" : " (child resources were not checked)")}. Activity Log entries can arrive up to 20 minutes late.");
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

        if (actions.FirstOrDefault() is { } latestAction)
            conclusion.Add($"Latest action with an Activity Log record (a restart is one, for example): {latestAction.OperationName} by {Actor(latestAction.Caller, latestAction.ObjectId)} at {latestAction.At}, status {latestAction.Status}" +
                (ActivityChanges.Terminal(latestAction.Status) ? "" : latestAction.EndedAs is { } actionEnded
                    ? $" (another record with the same correlation ID, for the same operation on this resource, has the status {actionEnded})"
                    : " (whether it completed is not confirmed: this status is not a final one)") +
                (e.Children ? $", on {Triage.Last(latestAction.ResourceId)}" : "") + $". {ActionCount(actions)} in the last {changeText}.");
        if (roleChanges.Length > 0)
        {
            // Only what the records say: an operation that failed, was canceled or has no final status changed nothing
            // that is on record, and a succeeded one is said as an operation, not as who has access now.
            string Tally(string verb)
            {
                var rows = roleChanges.Where(o => o.OperationName.EndsWith("/" + verb, StringComparison.OrdinalIgnoreCase)).ToArray();
                var ok = rows.Count(o => o.Outcome == "Succeeded");
                var bad = rows.Count(o => o.Outcome == "Failed");
                return $"roleAssignments/{verb}: {ok} succeeded, {bad} failed, {rows.Length - ok - bad} with no success or failure on record";
            }
            var anySucceeded = roleChanges.Any(o => o.Outcome == "Succeeded");
            conclusion.Add($"Role assignment operations on this resource in the last {changeText}: {Tally("write")}; {Tally("delete")}. " +
                string.Join("; ", roleChanges.Take(3).Select(o => $"{o.OperationName} by {Actor(o.Caller, o.ObjectId)} at {o.At}, status {o.Status}")) +
                (roleChanges.Length > 3 ? $"; {roleChanges.Length - 3} more are in the Activity Log." : ".") +
                (anySucceeded ? "" : " None of them has the status Succeeded on record.") +
                " Which role and which principal is not in these records, and who has access now was not read.");
        }

        if (operations is not null)
        {
            // g. A row that ends in Accepted or Started is not called unfinished: Azure can log the end under another operation ID.
            static string Split(CheckOperation[] rows)
            {
                var open = rows.Where(o => o.Outcome == "Other" && !ActivityChanges.Terminal(o.Status)).ToArray();
                var ended = open.Count(o => o.EndedAs is not null);
                var other = rows.Count(o => o.Outcome == "Other") - open.Length;
                return $"{rows.Count(o => o.Outcome == "Succeeded")} succeeded, {rows.Count(o => o.Outcome == "Failed")} failed" +
                    (ended == 0 ? "" : $", {ended} accepted or started, each with exactly one other record of the same operation, resource and correlation ID that has a final status (under another operation ID)") +
                    (open.Length - ended == 0 ? "" : $", {open.Length - ended} accepted or started with no final status on record, so whether they finished can't be confirmed") +
                    (other == 0 ? "" : $", {other} with another status");
            }
            string Only(string unit) => policyOnly.Count(o => o.Unit == unit) is > 0 and var n ? $", {n} with rows of the Policy category only" : "";
            basis.Add($"Changes in the last {changeText} ({Triage.Tw(from)} to {Triage.Tw(e.Now)}): {withId!.Length} Activity Log operation(s) with an operation ID ({Split(unpolicied.Where(o => o.Unit == "operation").ToArray())}{Only("operation")})" +
                (loose!.Length == 0 ? "" : $"; {loose.Length} Activity Log event(s) without an operation ID ({Split(unpolicied.Where(o => o.Unit == "event").ToArray())}{Only("event")}), which are single log events and not a number of operations") +
                (policyFailed.Length == 0 ? "" : $"; {policyFailed.Length} Activity Log row(s) of the Policy category with the status Failed, which are log rows and not operations, and are not added to the failed operations or events; an operation is counted once for its resource and operation ID, and the outcomes given for operations and events are those of their rows outside the Policy category") +
                (e.Changes.Ok ? $"; {records.Length} Resource Graph change record(s)" : "") + ".");
        }
        foreach (var h in recent.Take(10))
            basis.Add($"Resource Health: {h.State} at {h.OccurredAt ?? "time not reported"}" + (h.ReasonType is null ? "" : $", reason type {h.ReasonType}"));
        foreach (var ev in policyFailed.Take(5))
            basis.Add($"Activity Log row of the Policy category: {ev.OperationName}, status {ev.Status}, by {Actor(ev.Caller ?? ev.ObjectId, ev.ClaimsObjectId)}, at {Triage.Tw(ev.Time)}" +
                (ev.Error is null ? "" : $", error code {Errors.SafeCode(ev.Error.Code)}") +
                (e.Children ? $", resource {Triage.Last(ev.ResourceId)}" : ""));
        if (policyFailed.Length > 5)
            basis.Add($"{policyFailed.Length - 5} more failed row(s) of the Policy category are in the Activity Log.");
        // Failed Policy rows are listed above as rows, so a group of Policy rows that failed is not listed again here.
        var listed = (failed ?? []).Concat(unpolicied).Concat(policyOnly.Where(o => o.Outcome != "Failed")).Distinct().OrderBy(o => failed?.Contains(o) == true ? 0 : 1).ThenByDescending(o => o.Time).ToArray();
        foreach (var o in listed.Take(10))
            basis.Add($"Activity Log {(o.Unit == "event" ? "event without an operation ID" : "operation")}: {o.OperationName}, status {o.Status}, by {Actor(o.Caller, o.ObjectId)}, at {o.At}" +
                (o.ErrorCode is null ? "" : $", error code {o.ErrorCode}") +
                (e.Children ? $", resource {Triage.Last(o.ResourceId)}" : ""));
        if (listed.Length > 10)
            basis.Add($"{listed.Length - 10} more Activity Log row(s) are in the JSON output (--json).");
        foreach (var c in records.Take(10))
            basis.Add($"Resource Graph change: {c.ChangeType} at {c.ChangedAt}" + (e.Children && c.Target.Length > 0 ? $", resource {Triage.Last(c.Target)}" : "") +
                (c.ChangedBy is null ? "" : $", record filed under {Who(c.ChangedBy)}") +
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
        if (noHealth && verdict is not ("Unknown" or "NotFound"))
            unknown.Add("The availability state. Azure has no Resource Health for this resource type, and no other source that was read gives it.");
        if (!e.Health.Ok && !notRegistered && !noHealth && verdict is not ("Unknown" or "NotFound"))
            unknown.Add("Why Resource Health could not be read. Only the service's status and error code are known (see Sources); azops does not guess the cause.");
        if (e.Directory is { Ok: false } namesFailed)
            sources.Add(new("Microsoft Graph (display names)", SourceWords.NotEvaluated, $"Display names could not be read, so callers are shown by ID. Nothing else depends on this read. {namesFailed.Error}"));
        // Said only when IDs were shown without a name on both sides: the Activity Log names an application by object ID, a change record by application ID.
        var unnamedCallers = logged.Select(ev => AsGuid(ev.Caller) ?? ev.ObjectId).OfType<string>().Where(unnamed.Contains).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var unnamedAccounts = records.Select(c => AsGuid(c.ChangedBy)).OfType<string>().Where(unnamed.Contains).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (unnamedCallers.Length > 0 && unnamedAccounts.Except(unnamedCallers, StringComparer.OrdinalIgnoreCase).Any())
            unknown.Add("Callers shown as IDs have no name here. The Activity Log names an application by its object ID and a change record names it by its application ID, " +
                "so two different IDs may be the same application. azops does not guess.");
        if (loose is { Length: > 0 })
            unknown.Add($"{loose.Length} Activity Log event(s) have no operation ID. They are listed one by one and counted as events: several of them can belong to one operation, so their number is not a number of operations.");
        // e. Role assignments made above the resource apply to it too, and changes to them are never read here. That is
        // said in a line that is already there, so the answer does not grow by a line every time. The sentence is about
        // changes only. RunAsync adds where the current assignments are reported; that sentence is fixed and does not say
        // whether they were read, because the health report is final before the security part reads anything.
        if (!e.Children && row is not null)
            unknown.Add($"Changes to child resources (for example VM extensions) were not checked. {RolesAbove} either.");
        unknown.Add("Not checked in this preview: metrics, Service Health events, the guest OS, and anything the resource depends on. Advisor recommendations are not alerts and were not read.");
        if (e.Children)
            unknown.Add($"With --children the change period is at most 1 day ({changeText} here), because reading a whole resource group for longer is slow. Alerts cover {alertText}." +
                (row is null ? "" : $" {RolesAbove}."));

        if (verdict == "NotFound")
        {
            next.Add("Check the resource ID, or search by name by giving the name in place of the ID" +
                (NameResolver.IsPlainName(name) ? $"; a search by name also lists similar names: azops check '{name}'" : "."));
            if (operations is { Length: > 0 })
                next.Add("The Activity Log does have operations for this ID (see Basis), so it may have existed and been deleted.");
        }
        if (registrationFact)
            next.Add("Microsoft.ResourceHealth is not registered in this subscription. A subscription administrator can register it; this read-only tool does not. " +
                "Whether that is why Resource Health could not be read is not confirmed.");
        if (notRegistered)
            next.Add("Ask a subscription administrator to register Microsoft.ResourceHealth for this subscription, then check again. Running the check again does not help until then. Registering is a change that this read-only tool does not make.");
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
                    FailedPolicyRows = operations is null ? null : policyFailed.Length,
                    ActivityRecordsWithoutResourceId = unattributed > 0 ? unattributed : null,
                    ArcAgentStatus = arc, ArcAgentStatusAt = arcAt,
                    Principals = byObject.Count == 0 ? null : byObject.Values.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ThenBy(p => p.ObjectId, StringComparer.Ordinal).ToArray()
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
    /// <summary>
    /// How many actions the rows stand for. A row paired with its end is one action with that end, not two. Rows that
    /// share a correlation ID, resource and operation name and could not be paired may be one action or several, so
    /// then only the number of records is given.
    /// </summary>
    internal static string ActionCount(CheckOperation[] actions)
    {
        var paired = actions.Count(o => o.EndedAs is not null);
        var shared = actions.Where(o => o.CorrelationId is { Length: > 0 })
            .GroupBy(o => $"{o.CorrelationId}|{o.ResourceId}|{o.OperationName}".ToLowerInvariant()).Any(g => g.Count() > (g.Any(o => o.EndedAs is not null) ? 2 : 1));
        return shared
            ? $"{actions.Length} action record(s) are on record; some share a correlation ID, so they may be fewer actions than records"
            : $"{actions.Length - paired} action(s) are on record";
    }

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
                {
                    Time = decisive.Time, ObjectId = decisive.ClaimsObjectId, Unit = decisive.OperationId is { Length: > 0 } ? "operation" : "event"
                };
        })
        .OrderByDescending(o => o.Time).ToArray();

    /// <summary>
    /// For each row that ends in Accepted or Started, finds the one row in <paramref name="all"/> with the same correlation
    /// ID, resource and operation name that has a final status and is not earlier. EndedAs is set only when the match is
    /// one to one: exactly one such final row for this open row, and this open row the only open one for that final row.
    /// Both rows need an operation ID, and two callers that are both known must be the same. A correlation ID covers a
    /// whole larger action, so anything less leaves EndedAs null and the end unknown.
    /// </summary>
    internal static CheckOperation[] Pair(CheckOperation[] rows, CheckOperation[]? all = null)
    {
        var pool = all ?? rows;
        static bool Open(CheckOperation o) => o.Outcome == "Other" && !ActivityChanges.Terminal(o.Status) && o.CorrelationId is { Length: > 0 };
        static bool Same(CheckOperation a, CheckOperation b) =>
            string.Equals(a.CorrelationId, b.CorrelationId, StringComparison.OrdinalIgnoreCase) &&
            a.ResourceId.Equals(b.ResourceId, StringComparison.OrdinalIgnoreCase) &&
            a.OperationName.Equals(b.OperationName, StringComparison.OrdinalIgnoreCase);
        static bool CallersDisagree(CheckOperation a, CheckOperation b) =>
            a.ObjectId is { } x && b.ObjectId is { } y ? !x.Equals(y, StringComparison.OrdinalIgnoreCase) : a.Caller is { } c && b.Caller is { } d && !c.Equals(d, StringComparison.OrdinalIgnoreCase);
        return rows.Select(o =>
        {
            if (!Open(o) || o.Unit != "operation")
                return o;
            // Every final row of the same request counts as a candidate, also one that can't be used: it makes the match ambiguous.
            // Canceled is final too: left out, it would leave the end unknown, or leave a succeeded row as the only candidate.
            var ends = pool.Where(p => (p.Outcome is "Succeeded" or "Failed" || ActivityChanges.Terminal(p.Status)) && !ReferenceEquals(p, o) && !(p.OperationId == o.OperationId && p.Unit == o.Unit) &&
                Same(p, o) && p.Time >= o.Time).ToArray();
            if (ends.Length != 1 || ends[0].Unit != "operation" || CallersDisagree(o, ends[0]))
                return o;
            var opens = pool.Count(p => Open(p) && Same(p, ends[0]) && p.Time <= ends[0].Time);
            return opens == 1 ? o with { EndedAs = ends[0].Outcome == "Other" ? ends[0].Status : ends[0].Outcome } : o;
        }).ToArray();
    }

    /// <summary>
    /// How far apart two times are, in words. Under two hours it is exact to the second, rounded up, so a distance just
    /// over the 5-minute window is never said as "5 minutes". Longer distances are given in hours or days as "about".
    /// </summary>
    internal static string Apart(TimeSpan span)
    {
        var seconds = (long)Math.Ceiling(span.TotalSeconds);
        if (seconds < 60)
            return "less than 1 minute";
        if (seconds < 7200)
            return $"{seconds / 60} minute(s)" + (seconds % 60 == 0 ? "" : $" {seconds % 60} second(s)");
        return span.TotalHours < 48 ? $"about {Math.Round(span.TotalHours):0} hour(s)" : $"about {Math.Round(span.TotalDays):0} day(s)";
    }

    private static string GapNote(List<string> gaps) => gaps.Count == 0 ? "" : $" Not everything was read: {string.Join("; ", gaps)}.";

    // How long before the cut-off time a status time must be to count as a start time and not as the time of the read.
    private static readonly TimeSpan StartMargin = TimeSpan.FromMinutes(1);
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
        return new(state, p.String("reasonType") is { } reason && reason.Trim().Length > 0 ? reason.Trim() : null, occurred is null ? null : Triage.Tw(occurred.Value)) { Occurred = occurred };
    }

    private static ChangeRecord ReadChange(Dictionary<string, JsonElement> row)
    {
        var at = Time(Connectivity.Text(row, "changedAt"));
        return new(at is null ? "time not reported" : Triage.Tw(at.Value), Connectivity.Text(row, "target"), Connectivity.Text(row, "changeType"),
            Empty(Connectivity.Text(row, "changedBy")), Empty(Connectivity.Text(row, "clientType")), Empty(Connectivity.Text(row, "operation")),
            // Azure gives the names in no fixed order. They are put in one, so that two runs over the same record say the same.
            row.TryGetValue("changedProperties", out var keys) ? keys.Items().Select(k => k.GetString() ?? "").Where(k => k.Length > 0).Order(StringComparer.Ordinal).ToArray() : [])
            { At = at };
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
