using System.Globalization;
using System.Text.Json;
using Azure.Core;

namespace AzOps;

internal sealed record ActivityError(string? Code, string? Message);
internal sealed record ActivityEvent(string? CorrelationId, string? OperationId, string ResourceId, string? Caller,
    string? ObjectId, string OperationName, string Status, DateTimeOffset Time, ActivityError? Error);
internal sealed record ActivityOperation(string? CorrelationId, DateTimeOffset FirstSeen, DateTimeOffset LastSeen,
    DateTimeOffset? StartedAt, DateTimeOffset? EndedAt, string? Caller, string? CallerObjectId, string OperationName,
    string Status, string[] ResourceIds, ActivityError? Error, int EventCount);
internal sealed record ChangeSummary(Dictionary<string, int> ByCaller, Dictionary<string, int> ByStatus,
    Dictionary<string, int> ByErrorCode);
internal sealed record ChangesResult(string ResourceId, DateTimeOffset From, DateTimeOffset To, bool IncludeChildren,
    ActivityOperation[]? Operations, ChangeSummary? Summary, long? ResourceChangesCount, string? ResourceChangesNote);

internal static class ActivityChanges
{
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

    private static bool Terminal(string status) => status.ToUpperInvariant() is
        "SUCCEEDED" or "FAILED" or "CANCELED" or "CANCELLED";

    internal static ActivityEvent ReadEvent(JsonElement row, string id)
    {
        var timestamp = row.String("eventTimestamp");
        if (!DateTimeOffset.TryParse(timestamp, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var time))
            throw new OperationException("Activity Log didn't return a valid eventTimestamp.");
        var caller = row.String("caller");
        var claims = row.Field("claims");
        var oid = ObjectId(claims.String("http://schemas.microsoft.com/identity/claims/objectidentifier")) ??
            ObjectId(claims.String("oid")) ?? ObjectId(caller);
        var status = row.Label("status") ?? "Not reported";
        var props = row.Field("properties");
        var error = ParseStatusMessage(props.Field("statusMessage"));
        if (error is null && status.Equals("Failed", StringComparison.OrdinalIgnoreCase) &&
            props.String("statusCode") is { Length: > 0 } code)
            error = new(code, props.String("message"));
        return new(row.String("correlationId"), row.String("operationId"), id, caller, oid,
            row.Label("operationName") ?? "Not reported", status, time, error);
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

    internal static void Write(TextWriter writer, ChangesResult result)
    {
        writer.WriteLine($"{Output.SafeText(result.ResourceId)}\n{result.From:O} to {result.To:O}");
        writer.WriteLine($"Activity Log operations: {result.Operations?.Length.ToString() ?? "Unknown"}; Resource Graph resourcechanges: {result.ResourceChangesCount?.ToString() ?? "Unknown"}");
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
        var to = DateTimeOffset.UtcNow;
        var from = to.AddDays(-context.Cli.Days);
        var subscription = id.Split('/')[2];
        var children = context.Cli.IncludeChildren;
        var scope = children ? $"resourceGroupName eq '{id.Split('/')[4].Replace("'", "''")}'" :
            $"resourceUri eq '{id.Replace("'", "''")}'";
        var filter = $"eventTimestamp ge '{Scenario.Utc(from)}' and eventTimestamp le '{Scenario.Utc(to)}' and {scope}";
        var uri = ApiUri($"/subscriptions/{subscription}/providers/Microsoft.Insights/eventtypes/management/values" +
            $"?api-version=2015-04-01&$filter={Uri.EscapeDataString(filter)}");
        context.Add("Activity Log", $"GET {uri.AbsoluteUri}", new { filter, resourceId = id, includeChildren = children });

        var condition = $"target =~ {Kusto(id)}" + (children ? $" or target startswith {Kusto(id + "/")}" : "");
        var query = $"""
            resourcechanges
            | extend target=tostring(properties.targetResourceId), changedAt=todatetime(properties.changeAttributes.timestamp)
            | where changedAt between (datetime({Scenario.Utc(from)}) .. datetime({Scenario.Utc(to)}))
            | where {condition}
            | summarize total=count()
            """;
        var logTask = context.CaptureAsync("Activity Log", async () =>
        {
            var rows = await ReadArmListAsync(RequestMethod.Get, uri, context.Token);
            var operations = ActivityChanges.Merge(rows.Select(r => (Row: r, Id: r.String("resourceId") ??
                r.String("resourceUri") ?? r.Field("authorization").String("scope")))
                .Where(r => ActivityChanges.InScope(r.Id, id, children)).Select(r => ActivityChanges.ReadEvent(r.Row, r.Id!)));
            return await ResolveCallersAsync(context, operations);
        });
        var graphTask = context.CaptureAsync("Resource Graph resourcechanges",
            () => ScenarioGraphAsync(context, "Resource Graph resourcechanges", query, [subscription]));
        await Task.WhenAll(logTask, graphTask);
        var graphResult = await graphTask;
        long? count = graphResult?.Rows.SingleOrDefault()?.TryGetValue("total", out var total) == true && total.TryGetInt64(out var n)
            ? n : null;
        if (graphResult is not null && count is null)
            context.Issue("Resource Graph resourcechanges", "Resource Graph didn't return a valid resourcechanges count.");
        var operations = await logTask;
        var note = count == 0 ? "Check Activity Log for write operations even when resourcechanges returns zero records." : null;
        if (context.Cli.Days > 14)
            note = $"{note} Resource Graph retains changes for only 14 days.".TrimStart();
        return new(id, Scenario.Local(from), Scenario.Local(to), children, operations,
            operations is null ? null : ActivityChanges.Summarize(operations), count, note);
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

    private async Task<ActivityOperation[]> ResolveCallersAsync(Scenario context, ActivityOperation[] operations)
    {
        var mapped = context.Profile.Identities;
        var ids = operations.Where(o => o.CallerObjectId is not null &&
            (string.IsNullOrWhiteSpace(o.Caller) || Guid.TryParse(o.Caller, out _)) && !mapped.ContainsKey(o.CallerObjectId))
            .Select(o => o.CallerObjectId!).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        Dictionary<string, string> resolved = new(StringComparer.OrdinalIgnoreCase);
        if (ids.Length > 0)
        {
            const string endpoint = "https://graph.microsoft.com";
            var uri = new Uri(endpoint + "/v1.0/directoryObjects/getByIds");
            var directory = AuthenticatedPipeline(endpoint);
            foreach (var batch in ids.Chunk(1000))
            {
                var body = new { ids = batch };
                context.Add("Caller directory name", $"POST {uri}", body);
                var reply = await context.CaptureAsync("Caller directory name", async () =>
                {
                    var page = await SendApiAsync(directory, RequestMethod.Post, uri, context.Token, body);
                    if (page.Body.Field("value").ValueKind != JsonValueKind.Array)
                        throw new OperationException("Microsoft Graph didn't return a list of directory objects.");
                    return page.Body.Field("value").Items().ToArray();
                }, required: false);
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
