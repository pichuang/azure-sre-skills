using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using Azure;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Monitor.Query;

namespace AzOps;

internal sealed record Evidence(string Item, string Request, object? Parameters, string? Kql)
{
    public string EvidenceLevel => "Observed";
    public DateTimeOffset? RequestedAt { get; init; }
}

internal sealed record ScenarioIssue(string Item, string Error, bool Incomplete);

internal sealed record ScenarioResult(string Command, double ElapsedSeconds, object? Result,
    IReadOnlyList<ScenarioIssue> Issues, IReadOnlyList<Evidence> Evidence)
{
    public string TimeZone => "Taiwan time (UTC+8)";
    public string EvidenceLevel => "Observed";
}

internal sealed class Scenario(Cli cli, OpsProfile profile, CancellationToken ct)
{
    internal static readonly TimeZoneInfo Taipei = TimeZoneInfo.CreateCustomTimeZone("UTC+8",
        TimeSpan.FromHours(8), "UTC+8", "UTC+8");
    private readonly ConcurrentQueue<ScenarioIssue> issues = new();
    private readonly ConcurrentQueue<Evidence> evidence = new();
    public Cli Cli => cli;
    public OpsProfile Profile => profile;
    public CancellationToken Token => ct;
    public IReadOnlyList<ScenarioIssue> Issues => issues.ToArray();
    public IReadOnlyList<Evidence> Evidence => evidence.ToArray();

    public static DateTimeOffset Local(DateTimeOffset time) => TimeZoneInfo.ConvertTime(time, Taipei);
    public static string Utc(DateTimeOffset time) => time.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
    public void Add(string item, string request, object? parameters = null, string? kql = null) =>
        evidence.Enqueue(new(item, request, parameters, kql) { RequestedAt = Local(DateTimeOffset.UtcNow) });
    public void Issue(string item, string error, bool incomplete = true) => issues.Enqueue(new(item, error, incomplete));

    public async Task<T?> CaptureAsync<T>(string item, Func<Task<T>> action, bool required = true) where T : class
    {
        try { return await action(); }
        catch (Exception ex) when (Errors.Expected(ex) && ex is not UsageException)
        {
            Issue(item, Errors.Describe(ex, cli.Auth, ct), required);
            return null;
        }
    }
}

internal static class ScenarioOutput
{
    public static void Write(TextWriter writer, ScenarioResult result, bool json, Action details, string? headline = null)
    {
        if (json)
        {
            Output.Json(writer, result);
            return;
        }
        if (headline is not null)
            writer.WriteLine(Output.SafeText(headline));
        writer.WriteLine(FormattableString.Invariant($"{result.Command} | {result.TimeZone} | {result.EvidenceLevel} | {result.ElapsedSeconds:F3} s"));
        details();
        foreach (var issue in result.Issues)
            writer.WriteLine($"[{(issue.Incomplete ? "Incomplete" : "Note")}] {Output.SafeText(issue.Item)}: {Output.SafeText(issue.Error)}");
        writer.WriteLine("\nKQL queries and API requests you can rerun");
        foreach (var item in result.Evidence)
        {
            writer.WriteLine($"[{item.EvidenceLevel}] {Output.SafeText(item.Item)}: {Output.SafeText(item.Request)}" +
                (item.RequestedAt is { } time ? $" (requested at {time:O})" : ""));
            if (item.Parameters is not null)
                Output.Json(writer, item.Parameters);
            if (item.Kql is not null)
                writer.WriteLine(Output.SafeText(item.Kql, multiline: true));
        }
    }
}

internal static class JsonFields
{
    public static JsonElement Field(this JsonElement value, string name) =>
        value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out var property) ? property : default;
    public static string? String(this JsonElement value, string name) => value.Field(name) is { ValueKind: JsonValueKind.String } s
        ? s.GetString() : null;
    public static string? Label(this JsonElement value, string name) => value.String(name) ?? value.Field(name).String("value");
    public static IEnumerable<JsonElement> Items(this JsonElement value) =>
        value.ValueKind == JsonValueKind.Array ? value.EnumerateArray() : Enumerable.Empty<JsonElement>();
}

internal sealed partial class AzureOperations
{
    public async Task<ExitCode> RunScenarioAsync(Cli cli, OpsProfile profile, TextWriter writer, CancellationToken ct)
    {
        var watch = Stopwatch.StartNew();
        var context = new Scenario(cli, profile, ct);
        object? result;
        Action render;
        string command;
        string? headline = null;
        var unreadable = false;
        switch (cli.Command)
        {
            case Command.FwDeny:
                command = "fw-deny";
                var denials = await context.CaptureAsync(command, () => FirewallDenialsAsync(context));
                result = denials;
                render = () => { if (denials is not null) FirewallDiagnostics.Write(writer, denials); };
                break;
            case Command.Changes:
                command = "changes";
                var changes = await context.CaptureAsync(command, () => ChangesAsync(context));
                result = changes;
                headline = changes?.Headline;
                unreadable = changes?.Status is "NotFound" or "PermissionDenied";
                render = () => { if (changes is not null) ActivityChanges.Write(writer, changes); };
                break;
            default:
                command = "net-path";
                var path = await context.CaptureAsync(command, () => NetPathAsync(context));
                result = path;
                render = () => { if (path is not null) NetworkPath.Write(writer, path); };
                break;
        }
        var envelope = new ScenarioResult(command, Seconds(watch), result, context.Issues, context.Evidence);
        ScenarioOutput.Write(writer, envelope, cli.Json, render, headline);
        // A main target that cannot be read is 2. A result with a failed source is 1.
        return unreadable ? ExitCode.Validation : envelope.Issues.Any(i => i.Incomplete) ? ExitCode.Failure : ExitCode.Success;
    }

    private async Task<GraphResult> ScenarioGraphAsync(Scenario context, string item, string query, string[] subscriptions)
    {
        context.Add(item, $"POST {GraphEndpoint}", new { subscriptions, options = new { resultFormat = "objectArray" } }, query);
        var result = await GraphAsync(query, subscriptions, context.Token);
        if (result.Warning is { } warning)
            throw new OperationException(warning);
        return result;
    }

    private static async Task<IReadOnlyList<Dictionary<string, object?>>> ScenarioLogsAsync(Scenario context,
        LogsQueryClient client, string item, string query, DateTimeOffset from, DateTimeOffset to)
    {
        var workspace = context.Profile.SocWorkspace;
        context.Add(item, $"POST https://api.loganalytics.io/v1/workspaces/{workspace.CustomerId}/query",
            new { workspace.ResourceId, timespan = $"{Scenario.Utc(from)}/{Scenario.Utc(to)}" }, query);
        var result = await QueryLogsAsync(client, workspace.CustomerId, query, new QueryTimeRange(from, to),
            context.Cli.Timeout, Scenario.Taipei, context.Token);
        return CompleteRows(result);
    }

    // The rows of a log query, only when all of them are there.
    // Part of the rows is not a result: an empty or short table would read as "nothing matched".
    internal static IReadOnlyList<Dictionary<string, object?>> CompleteRows(LogsResult result)
    {
        if (result.Partial || result.Error is not null)
            throw new OperationException(result.Error ?? "Log Analytics returned partial data.");
        if (result.Tables.Count == 0)
            throw new OperationException("Log Analytics didn't return a results table.");
        return result.Tables[0].Rows;
    }

    private static Uri ApiUri(string path) => new(ManagementEndpoint + path);

    private static Uri Continuation(Uri origin, string link)
    {
        if (!Uri.TryCreate(origin, link, out var location) || location.Scheme != Uri.UriSchemeHttps ||
            !location.Authority.Equals(origin.Authority, StringComparison.OrdinalIgnoreCase) || location.UserInfo.Length != 0)
            throw new OperationException("Azure returned a pagination or polling link on a different API host.");
        return location;
    }

    private sealed record ApiReply(JsonElement Body, string? Location, bool Pending, TimeSpan RetryAfter, int Status = 200);

    // For a read whose answer decides a verdict: only a complete 200 is an answer. A 202, 206 or any other 2xx is not,
    // and no Location is followed.
    private static ApiReply Complete(ApiReply reply, string what) => reply.Status == 200 ? reply :
        throw new OperationException($"{what} returned HTTP {reply.Status} instead of a complete reply.");

    private static async Task<ApiReply> SendApiAsync(HttpPipeline pipeline, RequestMethod method,
        Uri uri, CancellationToken ct, object? body = null)
    {
        using var message = pipeline.CreateMessage();
        message.Request.Method = method;
        message.Request.Uri.Reset(uri);
        if (body is not null)
        {
            message.Request.Headers.SetValue("Content-Type", "application/json");
            message.Request.Content = RequestContent.Create(JsonSerializer.SerializeToUtf8Bytes(body));
        }
        await pipeline.SendAsync(message, ct);
        var response = message.Response;
        if (response.Status is < 200 or >= 300)
            throw new RequestFailedException(response);
        if (response.Status == 202)
        {
            response.Headers.TryGetValue("Location", out var location);
            var seconds = response.Headers.TryGetValue("Retry-After", out var retry) &&
                int.TryParse(retry, NumberStyles.None, CultureInfo.InvariantCulture, out var wait) ? Math.Clamp(wait, 1, 60) : 2;
            return new(default, location, true, TimeSpan.FromSeconds(seconds), 202);
        }
        // A 204 or another reply without a body has no JSON to read.
        if (response.Status != 200 && response.Content.ToMemory().Length == 0)
            return new(default, null, false, TimeSpan.Zero, response.Status);
        using var doc = JsonDocument.Parse(response.Content.ToMemory());
        return new(doc.RootElement.Clone(), null, false, TimeSpan.Zero, response.Status);
    }

    // strict, for the Activity Log reads: every page must be a complete 200, so a 202 is not polled, and a next link
    // must stay on the path of the first request, because the request limit is counted by path.
    private async Task<JsonElement[]> ReadArmListAsync(RequestMethod method, Uri uri, CancellationToken ct, bool strict = false)
    {
        var reply = await SendApiAsync(management, method, uri, ct);
        if (strict)
            Complete(reply, "The list request");
        var page = uri;
        while (reply.Pending)
        {
            if (reply.Location is not null)
                page = Continuation(uri, reply.Location);
            else if (page == uri)
                throw new OperationException("Azure returned HTTP 202 without a polling location.");
            await Task.Delay(reply.RetryAfter, ct);
            reply = await SendApiAsync(management, RequestMethod.Get, page, ct);
        }
        var rows = new List<JsonElement>();
        var seen = new HashSet<Uri> { page };
        while (true)
        {
            var value = reply.Body.Field("value");
            if (value.ValueKind != JsonValueKind.Array)
                throw new OperationException("The Azure list response didn't contain a value array.");
            rows.AddRange(value.Items());
            var link = reply.Body.Field("nextLink");
            // A next link in another form may still mean more pages, so the list is not complete.
            if (link.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null or JsonValueKind.String))
                throw new OperationException("The Azure list response held a nextLink that is not text, so the list may not be complete.");
            if (reply.Body.String("nextLink") is not { Length: > 0 } next)
                return rows.ToArray();
            page = Continuation(page, next);
            if (strict && !page.AbsolutePath.Equals(uri.AbsolutePath, StringComparison.OrdinalIgnoreCase))
                throw new OperationException("Azure returned a pagination link to a different API path.");
            if (!seen.Add(page))
                throw new OperationException("Azure returned the same pagination link more than once.");
            reply = await SendApiAsync(management, RequestMethod.Get, page, ct);
            if (strict)
                Complete(reply, "The list request");
        }
    }
}
