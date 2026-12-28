using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using Azure;
using Azure.Core;
using Azure.Core.Pipeline;

namespace AzOps;

internal sealed record ActivityError(string? Code, string? Message);
internal sealed record ActivityEvent(string? CorrelationId, string? OperationId, string ResourceId, string? Caller,
    string? ObjectId, string OperationName, string Status, DateTimeOffset Time, ActivityError? Error)
{
    /// <summary>
    /// The appid claim of the event, when it has one. It names the client that sent the request. For a user's request that
    /// is the program the user signed in to, so it says nothing about ObjectId unless AppOnly is true.
    /// </summary>
    [JsonIgnore] public string? AppId { get; init; }
    /// <summary>
    /// The object ID from the event's claims only. ObjectId also falls back to a caller that is a GUID, which azops changes
    /// uses; this one never does, so it is null when the claims hold no object ID.
    /// </summary>
    [JsonIgnore] public string? ClaimsObjectId { get; init; }
    /// <summary>True when the token's idtyp claim is "app": the request was sent by the application itself, with no user.</summary>
    [JsonIgnore] public bool AppOnly { get; init; }
}
internal sealed record ActivityOperation(string? CorrelationId, DateTimeOffset FirstSeen, DateTimeOffset LastSeen,
    DateTimeOffset? StartedAt, DateTimeOffset? EndedAt, string? Caller, string? CallerObjectId, string OperationName,
    string Status, string[] ResourceIds, ActivityError? Error, int EventCount);
internal sealed record ChangeSummary(Dictionary<string, int> ByCaller, Dictionary<string, int> ByStatus,
    Dictionary<string, int> ByErrorCode);
internal sealed record ChangesResult(string ResourceId, DateTimeOffset From, DateTimeOffset To, bool IncludeChildren,
    ActivityOperation[]? Operations, ChangeSummary? Summary, long? ResourceChangesCount, string? ResourceChangesNote)
{
    // Found, Deleted, NotFound, PermissionDenied or Unknown: what the live GET and the 90-day deletion search showed.
    public string Status { get; init; } = "Found";
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? StatusDetail { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ActivityEvent? Deleted { get; init; }
    // The name the profile gives the caller's object ID. The Deleted line itself keeps the caller the event carries.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? DeletedCallerName { get; init; }
    // Raw Activity Log events for the ID when it is NotFound. They do not show whether the resource existed.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ActivityEvent[]? Records { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ChangeCoverage? Coverage { get; init; }
    // Activity Log records that were read but have no resourceId or resourceUri, so they are in no count above.
    // Above zero, the operations are not all of them, and null operations mean "not known", not "none".
    public int UnattributedRecords { get; init; }

    [JsonIgnore]
    public string? Headline => Status switch
    {
        "Found" => null,
        "Deleted" => $"Deleted: {Deleted!.OperationName} by {Deleted.Caller ?? Deleted.ObjectId ?? "Not reported"} at {ActivityChanges.Time(Deleted.Time)}",
        _ => $"{Status}: {StatusDetail}"
    };
}

// What --include-children read when a one-day piece did not finish, and the commands to run next.
internal sealed record ChangeCoverage(int DaysAsked, int DaysRead, DateTimeOffset AskedFrom, DateTimeOffset ReadFrom,
    DateTimeOffset To, string Reason, string? ShorterWindow, string? LongerTimeout, string? Again);

internal static class ActivityChanges
{
    internal static ChangeCoverage Coverage(Cli cli, int read, DateTimeOffset from, DateTimeOffset to, bool timedOut, string reason)
    {
        string? own = cli.TimeoutSpecified ? Duration(cli.Timeout) : null;
        string Command(int days, string? timeout) => string.Join(' ', new[]
        {
            $"azops changes {Output.ShellArg(cli.Targets[0])}", cli.Auth == AuthMode.Sp ? "--auth sp" : $"--subscription {cli.AuthSubscription}",
            $"--days {days}", "--include-children", cli.ProfilePath is { } profile ? $"--profile {Output.ShellArg(profile)}" : null,
            timeout is null ? null : $"--timeout {timeout}", cli.Json ? "--json" : null
        }.Where(part => part is not null));
        // A shorter window only when the newest day was read. --days 0 and a --timeout above one day are never printed.
        var day = TimeSpan.FromDays(1);
        var shorter = read > 0 ? Command(read, own) : null;
        var longer = timedOut && cli.Timeout < day
            ? Command(cli.Days, Duration(cli.Timeout * 2 < day ? cli.Timeout * 2 : day)) : null;
        var again = !timedOut || (shorter is null && longer is null) ? Command(cli.Days, own) : null;
        return new(cli.Days, read, Scenario.Local(from), Scenario.Local(to.AddDays(-read)), Scenario.Local(to), reason, shorter, longer, again);
    }

    private static string Duration(TimeSpan time)
    {
        var seconds = (long)time.TotalSeconds;
        return seconds % 86400 == 0 ? $"{seconds / 86400}d" : seconds % 3600 == 0 ? $"{seconds / 3600}h" :
            seconds % 60 == 0 ? $"{seconds / 60}m" : seconds.ToString(CultureInfo.InvariantCulture);
    }

    // The resource an event belongs to: its own resourceId, or else its resourceUri. Nothing else names it, so null
    // means "not known". authorization.scope is where the permission was checked, which can be a resource group or
    // a parent, and the start of the event's own id is not a documented resource reference.
    internal static string? EventResourceId(JsonElement row) =>
        new[] { row.String("resourceId"), row.String("resourceUri") }.FirstOrDefault(id => !string.IsNullOrWhiteSpace(id));

    internal static string Unattributed(int records) => records == 1
        ? "1 more record has no resource ID, so it is not known whether it belongs to this resource."
        : $"{records} more records have no resource ID, so it is not known whether they belong to this resource.";

    internal static bool InScope(string? id, string target, bool children) =>
        string.Equals(id, target, StringComparison.OrdinalIgnoreCase) ||
        (children && id?.StartsWith(target + "/", StringComparison.OrdinalIgnoreCase) == true);

    internal static ActivityOperation[] Merge(IEnumerable<ActivityEvent> events) => events
        .Select((e, i) => (Event: e, Key: e.CorrelationId is { Length: > 0 } correlation ? "correlation:" + correlation :
            e.OperationId is { Length: > 0 } operation ? "operation:" + operation : $"event:{i}"))
        .GroupBy(e => e.Key, StringComparer.OrdinalIgnoreCase)
        .Select(group =>
        {
            var timeline = group.Select(e => e.Event).OrderBy(e => e.Time).ToArray();
            var start = timeline.FirstOrDefault(e => e.Status.Equals("Started", StringComparison.OrdinalIgnoreCase));
            var end = timeline.LastOrDefault(e => Terminal(e.Status));
            var final = end ?? timeline[^1];
            var caller = final.Caller ?? start?.Caller ?? timeline.LastOrDefault(e => e.Caller is not null)?.Caller;
            var objectId = final.ObjectId ?? start?.ObjectId ?? timeline.LastOrDefault(e => e.ObjectId is not null)?.ObjectId;
            return new ActivityOperation(final.CorrelationId, Scenario.Local(timeline[0].Time), Scenario.Local(timeline[^1].Time),
                start is null ? null : Scenario.Local(start.Time), end is null ? null : Scenario.Local(end.Time),
                caller, objectId, final.OperationName, final.Status,
                timeline.Select(e => e.ResourceId).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
                final.Error, timeline.Length);
        }).OrderByDescending(op => op.LastSeen).ToArray();

    internal static bool Terminal(string status) => status.ToUpperInvariant() is
        "SUCCEEDED" or "FAILED" or "CANCELED" or "CANCELLED";

    internal static ActivityEvent ReadEvent(JsonElement row, string id)
    {
        var timestamp = row.String("eventTimestamp");
        if (!DateTimeOffset.TryParse(timestamp, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var time))
            throw new OperationException("Activity Log didn't return a valid eventTimestamp.");
        var caller = row.String("caller");
        var claims = row.Field("claims");
        var claimed = ObjectId(claims.String("http://schemas.microsoft.com/identity/claims/objectidentifier")) ??
            ObjectId(claims.String("oid"));
        var oid = claimed ?? ObjectId(caller);
        var status = row.Label("status") ?? "Not reported";
        var props = row.Field("properties");
        var error = ParseStatusMessage(props.Field("statusMessage"));
        if (error is null && status.Equals("Failed", StringComparison.OrdinalIgnoreCase) &&
            props.String("statusCode") is { Length: > 0 } code)
            error = new(code, props.String("message"));
        return new(row.String("correlationId"), row.String("operationId"), id, caller, oid,
            row.Label("operationName") ?? "Not reported", status, time, error)
        {
            ClaimsObjectId = claimed,
            AppId = ObjectId(claims.String("appid")),
            AppOnly = string.Equals(claims.String("idtyp"), "app", StringComparison.OrdinalIgnoreCase)
        };
    }

    private static string? ObjectId(string? value) => Guid.TryParse(value, out var guid) && guid != Guid.Empty ? guid.ToString() : null;

    internal static ActivityError? ParseStatusMessage(JsonElement value) => ParseError(value, 0);

    private static ActivityError? ParseError(JsonElement value, int depth)
    {
        if (depth > 12)
            return null;
        switch (value.ValueKind)
        {
            case JsonValueKind.String:
                var text = value.GetString()!.Trim();
                if (text.Length == 0)
                    return null;
                if (text[0] is '{' or '[' or '"')
                {
                    try
                    {
                        using var document = JsonDocument.Parse(text);
                        return ParseError(document.RootElement, depth + 1);
                    }
                    catch (JsonException) { return new(null, text); }
                }
                return new(null, text);
            case JsonValueKind.Array:
                return PreferCode(value.Items().Select(item => ParseError(item, depth + 1)));
            case JsonValueKind.Object:
                var fields = value.EnumerateObject().ToLookup(p => p.Name, p => p.Value, StringComparer.OrdinalIgnoreCase);
                string? Text(string key) => fields[key].FirstOrDefault() is { ValueKind: JsonValueKind.String } s ? s.GetString() : null;
                var code = Text("code");
                var message = Text("message");
                var error = ParseError(fields["error"].FirstOrDefault(), depth + 1);
                var modelState = fields["modelState"].Where(item => item.ValueKind == JsonValueKind.Object)
                    .SelectMany(item => item.EnumerateObject().Select(p => p.Value));
                var nested = PreferCode(modelState.Concat(fields["details"]).Concat(fields["innerError"])
                    .Select(item => ParseError(item, depth + 1)));
                return error is { Code: not null } ? error :
                    nested is { Code: not null } ? nested :
                    code is not null || message is not null ? new(code, message ?? error?.Message ?? nested?.Message) : error ?? nested;
            default:
                return null;
        }
    }

    private static ActivityError? PreferCode(IEnumerable<ActivityError?> errors)
    {
        ActivityError? first = null;
        foreach (var error in errors)
        {
            if (error?.Code is not null)
                return error;
            first ??= error;
        }
        return first;
    }

    internal static ChangeSummary Summarize(ActivityOperation[] operations)
    {
        static Dictionary<string, int> Count(IEnumerable<string> keys) => keys.GroupBy(k => k, StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(g => g.Count()).ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
        return new(Count(operations.Select(o => o.Caller ?? o.CallerObjectId ?? "Not reported")), Count(operations.Select(o => o.Status)),
            Count(operations.Where(o => o.Status.Equals("Failed", StringComparison.OrdinalIgnoreCase))
                .Select(o => o.Error?.Code ?? "Not reported")));
    }

    internal const int DeletionSearchDays = 90;
    internal static string Time(DateTimeOffset time) => Scenario.Local(time).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    // The provider namespace and type of the last resource in the ID, such as Microsoft.Network and firewallPolicies/ruleCollectionGroups.
    internal static (string Namespace, string Type) ResourceType(string id)
    {
        var s = id.Split('/');
        var provider = Array.FindLastIndex(s, s.Length - 3, part => part.Equals("providers", StringComparison.OrdinalIgnoreCase));
        return (s[provider + 1], string.Join('/', s.Skip(provider + 2).Where((_, i) => i % 2 == 0)));
    }

    // The provider's default version for the type, or else its newest stable version, or else its newest version.
    internal static string? ApiVersion(JsonElement provider, string type)
    {
        var entry = provider.Field("resourceTypes").Items().FirstOrDefault(t =>
            string.Equals(t.String("resourceType"), type, StringComparison.OrdinalIgnoreCase));
        // A list that holds anything but version text is not trusted for any of its entries.
        var listed = entry.Field("apiVersions");
        var preferred = entry.Field("defaultApiVersion");
        if (listed.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null or JsonValueKind.Array) ||
            listed.Items().Any(v => v.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(v.GetString())) ||
            preferred.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null or JsonValueKind.String) ||
            (preferred.ValueKind == JsonValueKind.String && string.IsNullOrWhiteSpace(preferred.GetString())))
            return null;
        var versions = listed.Items().Select(v => v.GetString()!).ToArray();
        return entry.String("defaultApiVersion") ??
            versions.FirstOrDefault(v => !v.Contains("preview", StringComparison.OrdinalIgnoreCase)) ?? versions.FirstOrDefault();
    }

    // Only a raw event for the same ID counts. A merged operation can show a child's delete against its parent.
    internal static ActivityEvent? LatestDelete(IEnumerable<ActivityEvent> events) => events
        .Where(e => e.OperationName.EndsWith("/delete", StringComparison.OrdinalIgnoreCase) &&
            e.Status.Equals("Succeeded", StringComparison.OrdinalIgnoreCase))
        .MaxBy(e => e.Time);

    internal static void Write(TextWriter writer, ChangesResult result)
    {
        switch (result.Status)
        {
            case "PermissionDenied":
                writer.WriteLine("The Activity Log and Resource Graph were not read.");
                return;
            case "Unknown":
                writer.WriteLine("No change count is shown, because it would not say whether the resource exists. Run the command again.");
                return;
            case "NotFound":
                // A 404 does not show that the resource never existed, or that it is missing for every identity.
                writer.WriteLine("Possible causes: the ID is mistyped (check the subscription, resource group, type and name); " +
                    $"the resource was deleted more than {DeletionSearchDays} days ago, or in a way that left no delete event for this ID; " +
                    "you are signed in to another tenant, or the subscription is not visible to you.");
                if (result.Records is not { Length: > 0 } records)
                {
                    writer.WriteLine($"The Activity Log of the last {DeletionSearchDays} days holds no record for this ID.");
                    return;
                }
                writer.WriteLine($"Activity Log records for this ID in the last {DeletionSearchDays} days. They do not show whether the resource existed:");
                Output.Table(writer, ["Time", "Operation", "Status", "Caller"], records.Select(e => new object?[]
                    { Time(e.Time), e.OperationName, e.Status, e.Caller ?? e.ObjectId }), width: 120);
                return;
        }
        if (result.DeletedCallerName is { } name)
            writer.WriteLine($"Caller name in the profile: {Output.SafeText(name)}");
        writer.WriteLine($"{Output.SafeText(result.ResourceId)}\n{result.From:O} to {result.To:O}");
        var partial = (result.Coverage is not null || result.UnattributedRecords > 0) && result.Operations is not null ? " (partial)" : "";
        writer.WriteLine($"Activity Log operations: {result.Operations?.Length.ToString() ?? "Unknown"}{partial}; Resource Graph resourcechanges: {result.ResourceChangesCount?.ToString() ?? "Unknown"}");
        if (result.UnattributedRecords > 0)
            writer.WriteLine(Unattributed(result.UnattributedRecords));
        if (result.Coverage is { } coverage)
        {
            writer.WriteLine($"Asked for --days {coverage.DaysAsked}: {coverage.AskedFrom:O} to {coverage.To:O}. " +
                (coverage.DaysRead == 0 ? "Read: nothing. " : $"Read: {coverage.ReadFrom:O} to {coverage.To:O}. ") +
                $"Not read: {coverage.AskedFrom:O} to {coverage.ReadFrom:O}.");
            if (coverage.ShorterWindow is not null)
                writer.WriteLine($"Suggested shorter window: {Output.SafeText(coverage.ShorterWindow)}");
            if (coverage.LongerTimeout is not null)
                writer.WriteLine($"Same window with a longer --timeout: {Output.SafeText(coverage.LongerTimeout)}");
            if (coverage.Again is not null)
                writer.WriteLine($"Run the original command again: {Output.SafeText(coverage.Again)}");
        }
        if (result.ResourceChangesNote is not null)
            writer.WriteLine(result.ResourceChangesNote);
        if (result.Summary is { } summary)
        {
            Output.Table(writer, ["Status", "Count"], summary.ByStatus.Select(g => new object?[] { g.Key, g.Value }));
            Output.Table(writer, ["Caller", "Count"], summary.ByCaller.Select(g => new object?[] { g.Key, g.Value }));
            Output.Table(writer, ["Error code", "Count"], summary.ByErrorCode.Select(g => new object?[] { g.Key, g.Value }), width: 120);
        }
        if (result.Operations is null)
            return;
        static string Resources(ActivityOperation operation) => string.Join(", ", operation.ResourceIds.Select(id => id.Split('/')[^1]));
        if (result.Operations.Length > 20)
            writer.WriteLine("Showing the 20 most recent operations and details for all failures. Use --json for all operations.");
        Output.Table(writer, ["Resource", "Operation", "Caller", "Start", "End", "Final status"],
            result.Operations.Take(20).Select(o => new object?[] { Resources(o),
                o.OperationName, o.Caller ?? o.CallerObjectId, o.StartedAt, o.EndedAt, o.Status }));
        foreach (var operation in result.Operations.Where(o => o.Status.Equals("Failed", StringComparison.OrdinalIgnoreCase)))
            writer.WriteLine($"[{operation.EndedAt:O} {Output.SafeText(operation.CorrelationId ?? "")}] " +
                $"{Output.SafeText(Resources(operation))} {Output.SafeText(operation.OperationName)}, " +
                $"{Output.SafeText(operation.Caller ?? operation.CallerObjectId ?? "Not reported")}, " +
                $"{Output.SafeText(operation.Error?.Code ?? "Not reported")}: {Output.SafeText(operation.Error?.Message ?? "Not reported")}");
    }
}

internal sealed partial class AzureOperations
{
    private async Task<ChangesResult> ChangesAsync(Scenario context)
    {
        var target = context.Cli.Targets[0];
        var id = target.StartsWith('/') ? target : await ResolveChangeResourceAsync(context, target);
        var to = now();
        var from = to.AddDays(-context.Cli.Days);
        var subscription = id.Split('/')[2];
        var children = context.Cli.IncludeChildren;
        // Read the resource first. Without this, a mistyped ID gives zero operations, which reads as "nobody changed it".
        ChangesResult Stop(string status, string detail, ActivityEvent[]? records = null) =>
            new(id, Scenario.Local(from), Scenario.Local(to), children, null, null, null, null)
                { Status = status, StatusDetail = detail, Records = records };
        var (state, detail) = await ReadChangeTargetAsync(context, id);
        ActivityEvent? deleted = null;
        if (state is "PermissionDenied" or "Unknown")
            return Stop(state, detail!);
        if (state == "NotFound")
        {
            var search = await context.CaptureAsync("Activity Log deletion search", () => DeletionSearchAsync(context, id, to));
            var events = search?.Events;
            if (events is null)
                return Stop("Unknown", $"the GET for {id} returned 404, and the {ActivityChanges.DeletionSearchDays}-day Activity Log search " +
                    "for its deletion did not finish. Whether it was deleted is not known.");
            deleted = ActivityChanges.LatestDelete(events);
            // A complete delete of this ID stands. Without one, a record that names no resource could be the delete.
            if (deleted is null && search!.Unattributed > 0)
            {
                var records = search.Unattributed == 1 ? "1 record of the search has" : $"{search.Unattributed} records of the search have";
                context.Issue("Activity Log deletion search", $"{records} no resource ID.");
                return Stop("Unknown", $"the GET for {id} returned 404, and {records} no resource ID, so it is not known whether " +
                    "one of them is the delete of this ID.") with { UnattributedRecords = search.Unattributed };
            }
            if (deleted is null)
                return Stop("NotFound", $"the GET for {id} returned 404, and the Activity Log of the last " +
                    $"{ActivityChanges.DeletionSearchDays} days holds no successful delete of this ID.",
                    events.OrderByDescending(e => e.Time).Select(e => e with { Time = Scenario.Local(e.Time) }).ToArray());
        }
        var scope = children ? $"resourceGroupName eq '{id.Split('/')[4].Replace("'", "''")}'" :
            $"resourceUri eq '{id.Replace("'", "''")}'";
        // The child query returns every event in the resource group, so it is read in one-day pieces, newest first.
        // Both ends of a piece are inclusive (ge and le); an event on a boundary is dropped by eventDataId below.
        (Uri Uri, string Filter) Piece(DateTimeOffset start, DateTimeOffset end)
        {
            var text = $"eventTimestamp ge '{Scenario.Utc(start)}' and eventTimestamp le '{Scenario.Utc(end)}' and {scope}";
            return (ApiUri($"/subscriptions/{subscription}/providers/Microsoft.Insights/eventtypes/management/values" +
                $"?api-version=2015-04-01&$filter={Uri.EscapeDataString(text)}"), text);
        }
        var days = children ? context.Cli.Days : 1;
        var (uri, filter) = Piece(children ? to.AddDays(-1) : from, to);
        context.Add("Activity Log", $"GET {uri.AbsoluteUri}", children
            ? new { filter, resourceId = id, includeChildren = children, plannedDays = $"{days}, one query per day plus its pages, newest first; this is the newest" }
            : new { filter, resourceId = id, includeChildren = children });
        ChangeCoverage? coverage = null;
        var unattributed = 0;

        var condition = $"target =~ {Kusto(id)}" + (children ? $" or target startswith {Kusto(id + "/")}" : "");
        var query = $"""
            resourcechanges
            | extend target=tostring(properties.targetResourceId), changedAt=todatetime(properties.changeAttributes.timestamp)
            | where changedAt between (datetime({Scenario.Utc(from)}) .. datetime({Scenario.Utc(to)}))
            | where {condition}
            | summarize total=count()
            """;
        var graphTask = context.CaptureAsync("Resource Graph resourcechanges",
            () => ScenarioGraphAsync(context, "Resource Graph resourcechanges", query, [subscription]));
        var logTask = context.CaptureAsync("Activity Log", async () =>
        {
            var events = new List<ActivityEvent>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var withoutId = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (var day = 0; day < days && coverage is null; day++)
            {
                try
                {
                    var piece = day == 0 ? uri : Piece(to.AddDays(-day - 1), to.AddDays(-day)).Uri;
                    // A piece is kept only when its last page was read and every row of it could be read.
                    // A record that names no resource is counted, and the records around it and the older days are still read.
                    var fresh = new List<(string? Key, ActivityEvent Event)>();
                    var unnamed = new List<string?>();
                    foreach (var row in await ReadArmListAsync(RequestMethod.Get, piece, context.Token, strict: true))
                    {
                        if (ActivityChanges.EventResourceId(row) is not { } rowId)
                            unnamed.Add(row.String("eventDataId"));
                        else if (ActivityChanges.InScope(rowId, id, children))
                            fresh.Add((row.String("eventDataId"), ActivityChanges.ReadEvent(row, rowId)));
                    }
                    events.AddRange(fresh.Where(e => e.Key is not { Length: > 0 } key || seen.Add(key)).Select(e => e.Event));
                    // Two days can both return a record on their shared boundary.
                    unattributed += unnamed.Count(key => key is not { Length: > 0 } || withoutId.Add(key));
                }
                catch (Exception ex) when (children && Errors.Expected(ex) && ex is not UsageException)
                {
                    var reason = Errors.Describe(ex, context.Cli.Auth, context.Token);
                    context.Issue("Activity Log", $"Read the newest {day} of {days} days. {reason}");
                    coverage = ActivityChanges.Coverage(context.Cli, day, from, to,
                        ex is OperationCanceledException || context.Token.IsCancellationRequested, reason);
                }
            }
            if (unattributed > 0)
                context.Issue("Activity Log", ActivityChanges.Unattributed(unattributed));
            return await ResolveCallersAsync(context, ActivityChanges.Merge(events));
        });
        await Task.WhenAll(logTask, graphTask);
        var graphResult = await graphTask;
        // Exactly one row with a whole number. Anything else is a failed source, not a zero.
        long? count = graphResult is { Rows.Count: 1 } && graphResult.Rows[0].TryGetValue("total", out var total) &&
            total.ValueKind == JsonValueKind.Number && total.TryGetInt64(out var n) ? n : null;
        if (graphResult is not null && count is null)
            context.Issue("Resource Graph resourcechanges", "Resource Graph didn't return a valid resourcechanges count.");
        // With no day read there is no count to show: zero would read as "nobody changed it".
        var operations = coverage is { DaysRead: 0 } ? null : await logTask;
        // Nothing attributable next to records that name no resource is "not known", never "0 operations".
        if (operations is { Length: 0 } && unattributed > 0)
            operations = null;
        var note = count == 0 ? "Check Activity Log for write operations even when resourcechanges returns zero records." : null;
        if (context.Cli.Days > 14)
            note = $"{note} Resource Graph retains changes for only 14 days.".TrimStart();
        // The caller stays the one the delete event carries. A name from another operation is not borrowed.
        deleted = deleted is null ? null : deleted with { Time = Scenario.Local(deleted.Time) };
        return new(id, Scenario.Local(from), Scenario.Local(to), children, operations,
            operations is null ? null : ActivityChanges.Summarize(operations), count, note)
            {
                Status = deleted is null ? "Found" : "Deleted", Deleted = deleted, Coverage = coverage, UnattributedRecords = unattributed,
                DeletedCallerName = deleted?.ObjectId is { } oid ? context.Profile.Identities.GetValueOrDefault(oid) : null
            };
    }

    // The live GET of the resource, with an API version from the provider's resource type list.
    // Only a 404 on the resource itself is NotFound, and only a finished 200 is Found. A provider list that gives
    // no API version says nothing about the resource, so it is Unknown and nothing more is read.
    private async Task<(string State, string? Detail)> ReadChangeTargetAsync(Scenario context, string id)
    {
        var (provider, type) = ActivityChanges.ResourceType(id);
        var subscription = id.Split('/')[2];
        (string, string?) Unknown(string item, string reason)
        {
            context.Issue(item, reason);
            return ("Unknown", $"could not read {id}, so whether it exists is not known. {reason}");
        }
        string? version = null;
        try
        {
            var providerUri = ApiUri($"/subscriptions/{subscription}/providers/{provider}?api-version=2021-04-01");
            context.Add("Resource provider", $"GET {providerUri.AbsoluteUri}");
            var types = Complete(await SendApiAsync(management, RequestMethod.Get, providerUri, context.Token), "The provider list, read for the API version,");
            version = ActivityChanges.ApiVersion(types.Body, type);
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
        }
        catch (RequestFailedException ex) when (ex.Status == 403)
        {
            return ("PermissionDenied", $"the signed-in identity cannot list the resource types of {provider} in subscription {subscription}. " +
                "It lacks Microsoft.Resources/subscriptions/providers/read on the subscription. Without the API version " +
                "azops cannot tell whether the resource exists or whether you can read it.");
        }
        catch (Exception ex) when (Errors.Expected(ex) && ex is not UsageException)
        {
            return Unknown("Resource provider", Errors.Describe(ex, context.Cli.Auth, context.Token));
        }
        if (version is null)
            return Unknown("Resource provider", $"The provider list of subscription {subscription} gave no API version for {provider}/{type}, " +
                "so the resource was not read. Check the resource type in the ID.");
        try
        {
            var uri = ApiUri($"{id}?api-version={Uri.EscapeDataString(version)}");
            context.Add("Resource", $"GET {uri.AbsoluteUri}");
            // Only a complete 200 shows that the resource is there.
            Complete(await SendApiAsync(management, RequestMethod.Get, uri, context.Token), "The GET for the resource");
            return ("Found", null);
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            return ("NotFound", null);
        }
        catch (RequestFailedException ex) when (ex.Status == 403)
        {
            return ("PermissionDenied", $"the signed-in identity cannot read {id}. It lacks {provider}/{type}/read, " +
                "so azops cannot tell whether the resource exists. A role such as Reader on the resource grants it.");
        }
        catch (Exception ex) when (Errors.Expected(ex) && ex is not UsageException)
        {
            return Unknown("Resource", Errors.Describe(ex, context.Cli.Auth, context.Token));
        }
    }

    // One request filtered by resourceUri over the 90 days the Activity Log keeps, whatever --days is.
    private sealed record DeletionSearch(ActivityEvent[] Events, int Unattributed);

    private async Task<DeletionSearch> DeletionSearchAsync(Scenario context, string id, DateTimeOffset to)
    {
        var filter = $"eventTimestamp ge '{Scenario.Utc(to.AddDays(-ActivityChanges.DeletionSearchDays))}' and " +
            $"eventTimestamp le '{Scenario.Utc(to)}' and resourceUri eq '{id.Replace("'", "''")}'";
        var uri = ApiUri($"/subscriptions/{id.Split('/')[2]}/providers/Microsoft.Insights/eventtypes/management/values" +
            $"?api-version=2015-04-01&$filter={Uri.EscapeDataString(filter)}");
        context.Add("Activity Log deletion search", $"GET {uri.AbsoluteUri}", new { filter, resourceId = id });
        var events = new List<ActivityEvent>();
        var unattributed = 0;
        foreach (var row in await ReadArmListAsync(RequestMethod.Get, uri, context.Token, strict: true))
        {
            // A row that names no resource, or cannot be judged as a delete, could be the delete this search looks for.
            if (ActivityChanges.EventResourceId(row) is not { } rowId)
            {
                unattributed++;
                continue;
            }
            if (!rowId.Equals(id, StringComparison.OrdinalIgnoreCase))
                continue;
            if (string.IsNullOrWhiteSpace(row.Label("operationName")) || string.IsNullOrWhiteSpace(row.Label("status")))
                throw new OperationException("Activity Log returned an event for this ID without an operation name or status, so the deletion search cannot be judged.");
            events.Add(ActivityChanges.ReadEvent(row, id));
        }
        return new(events.ToArray(), unattributed);
    }

    private async Task<string> ResolveChangeResourceAsync(Scenario context, string name)
    {
        var query = $"Resources | where name =~ {Kusto(name)} | project id | order by id asc";
        var result = await ScenarioGraphAsync(context, "Resource name", query, context.Profile.SubscriptionIds);
        var ids = result.Rows.Select(r => Text(r, "id")).Where(Cli.IsArmResourceId)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        return ids.Length switch
        {
            1 => ids[0],
            0 => throw new UsageException("Resource Graph found no resource with that name. For a deleted or unindexed resource, provide its ARM resource ID."),
            _ => throw new UsageException("Multiple resources have that name. Provide the ARM resource ID.")
        };
    }

    private const string DirectoryEndpoint = "https://graph.microsoft.com";
    private static readonly Uri DirectoryLookup = new(DirectoryEndpoint + "/v1.0/directoryObjects/getByIds");

    private static async Task<JsonElement[]> DirectoryPageAsync(HttpPipeline directory, Uri uri, object body, CancellationToken ct)
    {
        var page = Complete(await SendApiAsync(directory, RequestMethod.Post, uri, ct, body), "Microsoft Graph");
        if (page.Body.Field("value").ValueKind != JsonValueKind.Array)
            throw new OperationException("Microsoft Graph didn't return a list of directory objects.");
        return page.Body.Field("value").Items().ToArray();
    }

    // The same lookup as azops changes uses for caller names. check uses it for names only.
    private async Task<JsonElement[]> DirectoryObjectsAsync(string[] ids, CancellationToken ct)
    {
        var directory = AuthenticatedPipeline(DirectoryEndpoint);
        var rows = new List<JsonElement>();
        foreach (var batch in ids.Chunk(1000))
            rows.AddRange(await DirectoryPageAsync(directory, DirectoryLookup, new { ids = batch }, ct));
        return rows.ToArray();
    }

    private async Task<ActivityOperation[]> ResolveCallersAsync(Scenario context, ActivityOperation[] operations)
    {
        var mapped = context.Profile.Identities;
        var ids = operations.Where(o => o.CallerObjectId is not null &&
            (string.IsNullOrWhiteSpace(o.Caller) || Guid.TryParse(o.Caller, out _)) && !mapped.ContainsKey(o.CallerObjectId))
            .Select(o => o.CallerObjectId!).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        Dictionary<string, string> resolved = new(StringComparer.OrdinalIgnoreCase);
        if (ids.Length > 0)
        {
            var uri = DirectoryLookup;
            var directory = AuthenticatedPipeline(DirectoryEndpoint);
            foreach (var batch in ids.Chunk(1000))
            {
                var body = new { ids = batch };
                context.Add("Caller directory name", $"POST {uri}", body);
                var reply = await context.CaptureAsync("Caller directory name",
                    () => DirectoryPageAsync(directory, uri, body, context.Token), required: false);
                if (reply is null)
                    break;
                foreach (var row in reply)
                    if (row.String("id") is { } id && row.String("displayName") is { Length: > 0 } name)
                        resolved[id] = name;
            }
            if (ids.Any(id => !resolved.ContainsKey(id)))
                context.Issue("Caller directory name", "Some objects had no display name in the results. Their original IDs are shown.", incomplete: false);
        }
        return operations.Select(o => o.CallerObjectId is { } id
            ? o with { Caller = mapped.GetValueOrDefault(id) ?? resolved.GetValueOrDefault(id) ?? o.Caller ?? id } : o).ToArray();
    }
}
