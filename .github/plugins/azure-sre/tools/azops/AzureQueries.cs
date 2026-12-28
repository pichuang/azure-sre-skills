using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Monitor.Query;
using Azure.ResourceManager;
using Azure.ResourceManager.OperationalInsights;

namespace AzOps;

internal sealed partial class AzureOperations : ISecurityReader
{
    private const string ManagementEndpoint = "https://management.azure.com";
    private static readonly Uri GraphEndpoint = new($"{ManagementEndpoint}/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01");
    private readonly ArmClient arm;
    private readonly HttpPipeline management;
    private readonly TokenCredential credential;
    private readonly HttpPipelineTransport? transport;
    private readonly int maxRetries;
    private readonly Func<DateTimeOffset> now;
    private readonly ActivityLogGate activityLogGate;
    private readonly Func<TimeSpan> elapsed;
    private readonly Func<TimeSpan, CancellationToken, Task> delay;
    private readonly Lazy<HttpPipeline> securityPipeline;
    // The request quota that the last Resource Graph reply of the health reads reported: what was left, and when it is
    // full again as a reading of elapsed. -1 when no reply said.
    private int graphQuota = -1;
    private long graphQuotaResetTicks = -1;

    public AzureOperations(TokenCredential credential, AppHost? host = null)
    {
        host ??= new AppHost();
        this.credential = credential;
        transport = host.Transport;
        maxRetries = host.MaxRetries;
        now = host.Now;
        activityLogGate = new(host.Elapsed, host.Delay);
        elapsed = host.Elapsed;
        delay = host.Delay;
        securityPipeline = new(BuildSecurityPipeline);
        var options = new ArmClientOptions();
        Configure(options);
        options.RetryPolicy = new ArmRetryPolicy(options.Retry.MaxRetries);
        arm = new ArmClient(credential, defaultSubscriptionId: null, options);
        management = AuthenticatedPipeline(ManagementEndpoint);
    }

    private sealed class RestClientOptions : ClientOptions;

    private HttpPipeline AuthenticatedPipeline(string endpoint)
    {
        var options = new RestClientOptions();
        Configure(options);
        // The gate is the last step before the transport, so it runs once per attempt, retries included,
        // and after the token is there: the time it counts is the time the request is sent.
        options.AddPolicy(activityLogGate, HttpPipelinePosition.BeforeTransport);
        return HttpPipelineBuilder.Build(options, new BearerTokenAuthenticationPolicy(credential, endpoint + "/.default"));
    }

    private void Configure(ClientOptions options)
    {
        if (transport is not null)
            options.Transport = transport;
        Quiet(options);
        options.Retry.Mode = RetryMode.Exponential;
        options.Retry.MaxRetries = maxRetries;
        options.Retry.NetworkTimeout = TimeSpan.FromSeconds(45);
    }

    // The Azure SDK writes each request to an event source and to a trace, with the path of the request, and the path
    // holds the subscription ID and the names of the resource group and the resource. azops has its own output and
    // never reads those, so both are off: a listener in the same process gets no request of azops.
    private static void Quiet(ClientOptions options)
    {
        options.Diagnostics.IsLoggingEnabled = false;
        options.Diagnostics.IsLoggingContentEnabled = false;
        options.Diagnostics.IsDistributedTracingEnabled = false;
    }

    // The Activity Log API allows 50 queries per 30 seconds. Every attempt counts: each day, each page and each retry.
    // Before the 51st, wait until the oldest of the 50 is 30 seconds old, so no 30-second span holds more than 50.
    internal sealed class ActivityLogGate(Func<TimeSpan> elapsed, Func<TimeSpan, CancellationToken, Task> delay) : HttpPipelinePolicy
    {
        private const int Limit = 50;
        private static readonly TimeSpan Span = TimeSpan.FromSeconds(30);
        private readonly SemaphoreSlim turn = new(1, 1);
        private readonly Queue<TimeSpan> sent = new();

        public override ValueTask ProcessAsync(HttpMessage message, ReadOnlyMemory<HttpPipelinePolicy> pipeline) =>
            Counts(message.Request.Uri.Path) ? SendInTurnAsync(message, pipeline) : ProcessNextAsync(message, pipeline);

        // True for an Activity Log request. The limit is counted by this path.
        internal static bool Counts(string path) =>
            path.Contains("/providers/Microsoft.Insights/eventtypes/management/values", StringComparison.OrdinalIgnoreCase);

        public override void Process(HttpMessage message, ReadOnlyMemory<HttpPipelinePolicy> pipeline) =>
            ProcessAsync(message, pipeline).AsTask().GetAwaiter().GetResult();

        // Waiting for a free slot, starting the send and counting it happen under one lock. The send is counted after it was
        // started, at a new reading of the time: a count that is late only makes the next wait longer, while an early one
        // lets 51 requests into 30 seconds when time passes between the reading and the send. A send that fails at once is
        // counted too, because the request may have left. The reply is awaited outside the lock, so requests run side by side.
        private async ValueTask SendInTurnAsync(HttpMessage message, ReadOnlyMemory<HttpPipelinePolicy> pipeline)
        {
            var ct = message.CancellationToken;
            ValueTask sending;
            await turn.WaitAsync(ct);
            try
            {
                while (true)
                {
                    // One reading per pass, so the wait below is never zero or negative.
                    var at = elapsed();
                    while (sent.Count > 0 && at - sent.Peek() >= Span)
                        sent.Dequeue();
                    if (sent.Count < Limit)
                        break;
                    await delay(sent.Peek() + Span - at, ct);
                }
                try
                {
                    sending = ProcessNextAsync(message, pipeline);
                }
                finally
                {
                    sent.Enqueue(elapsed());
                }
            }
            finally
            {
                turn.Release();
            }
            await sending;
        }
    }

    private sealed class ArmRetryPolicy(int maxRetries) : RetryPolicy(maxRetries)
    {
        protected override ValueTask<bool> ShouldRetryAsync(HttpMessage message, Exception? exception)
        {
            var path = message.Request.Uri.Path;
            var submission = (message.Request.Method == RequestMethod.Post &&
                path.EndsWith("/runCommand", StringComparison.OrdinalIgnoreCase)) ||
                (message.Request.Method == RequestMethod.Put &&
                path.Contains("/runCommands/", StringComparison.OrdinalIgnoreCase));
            // A lost submission reply does not mean the guest script did not run.
            return submission && (exception is not null || message.Response.Status != 429)
                ? ValueTask.FromResult(false) : base.ShouldRetryAsync(message, exception);
        }
    }

    public async Task<Subscription[]> SubscriptionsAsync(CancellationToken ct)
    {
        var subscriptions = new List<Subscription>();
        await foreach (var sub in arm.GetSubscriptions().GetAllAsync(ct))
            subscriptions.Add(new(sub.Data.SubscriptionId, sub.Data.DisplayName, sub.Data.TenantId?.ToString()));
        return subscriptions.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ThenBy(s => s.Id).ToArray();
    }

    private sealed record GraphPage(JsonElement Data, string? SkipToken, bool Truncated)
    {
        public long? TotalRecords { get; init; }
        public bool ScopeLimited { get; init; }
    }

    public async Task<GraphResult> GraphAsync(string query, string[] subscriptions, CancellationToken ct)
    {
        var rows = new List<Dictionary<string, JsonElement>>();
        var tokens = new HashSet<string>(StringComparer.Ordinal);
        string? skipToken = null;
        do
        {
            var page = await GraphPageAsync(query, subscriptions, skipToken, ct);
            if (page.Data.ValueKind != JsonValueKind.Array)
                throw new OperationException("Resource Graph did not return an object array.");
            foreach (var row in page.Data.EnumerateArray())
                rows.Add(row.EnumerateObject().ToDictionary(p => p.Name, p => p.Value));

            skipToken = page.SkipToken;
            if (string.IsNullOrEmpty(skipToken))
                return page.Truncated ? new(rows, true,
                    "Resource Graph returned truncated results without a continuation token. Project a scalar column (preferably id), order by a unique key, and avoid limit/take/sample for complete paging.") :
                    new(rows, false, null);
            if (!tokens.Add(skipToken))
                return new(rows, true, "Resource Graph repeated a continuation token; stopped pagination.");
        } while (true);
    }

    private async Task<GraphPage> GraphPageAsync(string query, string[] subscriptions, string? skipToken, CancellationToken ct)
    {
        var options = new Dictionary<string, object?> { ["resultFormat"] = "objectArray", ["$top"] = 1000 };
        if (skipToken is not null)
            options["$skipToken"] = skipToken;
        var body = new Dictionary<string, object?> { ["query"] = query, ["options"] = options };
        if (subscriptions.Length > 0)
            body["subscriptions"] = subscriptions;

        using var message = management.CreateMessage();
        message.Request.Method = RequestMethod.Post;
        message.Request.Uri.Reset(GraphEndpoint);
        message.Request.Headers.SetValue("Content-Type", "application/json");
        message.Request.Content = RequestContent.Create(JsonSerializer.SerializeToUtf8Bytes(body));
        await management.SendAsync(message, ct);
        NoteGraphQuota(message.Response);
        if (message.Response.Status != 200)
            throw new RequestFailedException(message.Response);
        using var json = JsonDocument.Parse(message.Response.Content.ToMemory());
        var page = json.RootElement;
        // A reply in another form can't be paged, so nothing is known about how complete it is.
        const string unexpected = "Resource Graph returned a reply in an unexpected format, so the result may be incomplete.";
        if (page.ValueKind != JsonValueKind.Object)
            throw new OperationException(unexpected);
        if (!page.TryGetProperty("data", out var data))
            throw new OperationException("Resource Graph response is missing its data field.");
        var next = page.TryGetProperty("$skipToken", out var token) ? token : default;
        if (next.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null or JsonValueKind.String))
            throw new OperationException(unexpected);
        return new(data.Clone(),
            next.ValueKind == JsonValueKind.String ? next.GetString() : null,
            page.TryGetProperty("resultTruncated", out var truncated) &&
                string.Equals(truncated.ToString(), "true", StringComparison.OrdinalIgnoreCase))
        {
            TotalRecords = page.TryGetProperty("totalRecords", out var total) && total.ValueKind == JsonValueKind.Number &&
                total.TryGetInt64(out var count) ? count : null,
            // The tenant has more subscriptions than one query covers, so a query without a subscription list missed some.
            ScopeLimited = message.Response.Headers.TryGetValue("x-ms-tenant-subscription-limit-hit", out var hit) &&
                string.Equals(hit, "true", StringComparison.OrdinalIgnoreCase)
        };
    }

    public async Task<LogsResult> LogsAsync(Cli cli, string query, CancellationToken ct)
    {
        var workspace = cli.Workspace!;
        if (workspace.StartsWith('/'))
        {
            var result = await arm.GetOperationalInsightsWorkspaceResource(new ResourceIdentifier(workspace)).GetAsync(ct);
            workspace = result.Value.Data.CustomerId?.ToString()
                ?? throw new OperationException("The workspace resource did not return a customer ID.");
        }
        var range = cli.Since is { } since ? new QueryTimeRange(since) : new QueryTimeRange(cli.From!.Value, cli.To!.Value);
        return await QueryLogsAsync(CreateLogsClient(), workspace, query, range, cli.Timeout, cli.Zone, ct);
    }

    private LogsQueryClient CreateLogsClient()
    {
        var options = new LogsQueryClientOptions();
        Configure(options);
        return new LogsQueryClient(credential, options);
    }

    private static async Task<LogsResult> QueryLogsAsync(LogsQueryClient client, string workspace, string query,
        QueryTimeRange range, TimeSpan timeout, TimeZoneInfo? zone, CancellationToken ct)
    {
        var resultOptions = new LogsQueryOptions { ServerTimeout = timeout < TimeSpan.FromMinutes(10)
            ? timeout : TimeSpan.FromMinutes(10) };
        var response = await client.QueryWorkspaceAsync(workspace, query, range, resultOptions, ct);
        var logs = response.Value;
        var tables = logs.AllTables.Select(t =>
        {
            var names = t.Columns.Select(c => c.Name).ToArray();
            var rows = t.Rows.Select(row => names.Select((name, i) => (name, Value: Output.LogValue(row[i], zone)))
                .ToDictionary(c => c.name, c => c.Value)).ToArray();
            return new QueryTable(t.Name, names, rows);
        }).ToArray();
        return new(tables, logs.Error is not null, logs.Error is null ? null :
            $"Log Analytics returned partial data ({Errors.SafeCode(logs.Error.Code)}).");
    }

    // ---- The reads of the security part of check ----
    // They share the user's request quota with the health reads, so they start after those are final, and they have
    // their own settings: one retry at most, a 15-second network timeout, a request limit of their own, and results that
    // say how complete they are. They never write the state that the health reads share.

    private const int SecurityAttempts = 2;
    private static readonly TimeSpan SecurityNetworkTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan SecurityRetryWait = TimeSpan.FromSeconds(1);
    private const string RoleAssignmentsPath = "/providers/Microsoft.Authorization/roleAssignments";

    ISecurityReader? IAzureReader.Security => this;

    private void NoteGraphQuota(Response response)
    {
        var (left, after) = SecurityGate.Quota(response);
        if (left is not { } remaining)
            return;
        Volatile.Write(ref graphQuota, remaining);
        Interlocked.Exchange(ref graphQuotaResetTicks, after is { } span ? (elapsed() + span).Ticks : -1);
    }

    private HttpPipeline BuildSecurityPipeline()
    {
        var options = new RestClientOptions();
        if (transport is not null)
            options.Transport = transport;
        Quiet(options);
        // The one retry is made by SecuritySendAsync, which knows the budget. The pipeline itself never retries.
        options.Retry.MaxRetries = 0;
        options.Retry.NetworkTimeout = SecurityNetworkTimeout;
        var quota = Volatile.Read(ref graphQuota);
        var reset = Interlocked.Read(ref graphQuotaResetTicks);
        var gate = new SecurityGate(quota >= 0 ? quota : null, reset >= 0 ? TimeSpan.FromTicks(reset) : null, elapsed, delay);
        // Last before the transport, like the Activity Log limit: once per request that is sent, pages and the retry included.
        options.AddPolicy(new SecurityGatePolicy(gate), HttpPipelinePosition.BeforeTransport);
        return HttpPipelineBuilder.Build(options, new BearerTokenAuthenticationPolicy(credential, ManagementEndpoint + "/.default"));
    }

    private sealed class SecurityGatePolicy(SecurityGate gate) : HttpPipelinePolicy
    {
        // Azure Resource Manager GETs of the security part: at most two at a time.
        private readonly SemaphoreSlim arm = new(2, 2);

        public override async ValueTask ProcessAsync(HttpMessage message, ReadOnlyMemory<HttpPipelinePolicy> pipeline)
        {
            var ct = message.CancellationToken;
            if (!message.Request.Uri.Path.StartsWith(GraphEndpoint.AbsolutePath, StringComparison.OrdinalIgnoreCase))
            {
                await arm.WaitAsync(ct);
                try
                {
                    await ProcessNextAsync(message, pipeline);
                }
                finally
                {
                    arm.Release();
                }
                return;
            }
            var ticket = await gate.EnterAsync(ct);
            (int? Left, TimeSpan? After) quota = (null, null);
            try
            {
                await ProcessNextAsync(message, pipeline);
                if (message.HasResponse)
                    quota = SecurityGate.Quota(message.Response);
            }
            finally
            {
                gate.Exit(ticket, quota.Left, quota.After);
            }
        }

        public override void Process(HttpMessage message, ReadOnlyMemory<HttpPipelinePolicy> pipeline) =>
            ProcessAsync(message, pipeline).AsTask().GetAwaiter().GetResult();
    }

    // The ID of one policy definition: built in, of a subscription, or of a management group. Nothing after the name.
    [GeneratedRegex(@"^(?:/subscriptions/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|/providers/microsoft\.management/managementgroups/[a-z0-9][a-z0-9._()-]{0,89})?/providers/microsoft\.authorization/policydefinitions/[a-z0-9][a-z0-9._-]{0,127}$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PolicyDefinitionPath();

    /// <summary>True when the text is the ID of one policy definition and nothing else.</summary>
    internal static bool IsPolicyDefinitionId(string id) => PolicyDefinitionPath().IsMatch(id);

    /// <summary>
    /// The only requests the security part may send: a Resource Graph query, a GET of role assignments, a GET of
    /// one policy definition (for its display name), and the two lists of the setting checks, each matched as a whole
    /// path (SecurityRules.IsSettingsRead). No path that lists keys, app settings, connection strings or secrets is
    /// among them, and neither is a GET whose documented reply has a field for a secret (config/web of a site, the
    /// auditing settings of a SQL server).
    /// </summary>
    internal static bool SecurityAllowed(RequestMethod method, Uri uri) =>
        uri.Scheme == Uri.UriSchemeHttps && uri.Authority.Equals(new Uri(ManagementEndpoint).Authority, StringComparison.OrdinalIgnoreCase) &&
        ((method == RequestMethod.Post && uri == GraphEndpoint) ||
         (method == RequestMethod.Get && (uri.AbsolutePath.EndsWith(RoleAssignmentsPath, StringComparison.OrdinalIgnoreCase) ||
            IsPolicyDefinitionId(uri.AbsolutePath) || SecurityRules.IsSettingsRead(uri.AbsolutePath))));

    private static readonly HashSet<string> ContinuationParameters = new(StringComparer.OrdinalIgnoreCase) { "$skiptoken", "skiptoken", "continuationtoken" };

    private static Dictionary<string, string>? QueryParameters(Uri uri)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var pair = part.Split('=', 2);
            // A name given twice has no single meaning.
            if (!result.TryAdd(Uri.UnescapeDataString(pair[0]), pair.Length == 2 ? Uri.UnescapeDataString(pair[1]) : ""))
                return null;
        }
        return result;
    }

    /// <summary>
    /// The next page of a security list, or null when the link is not followed: it must use HTTPS, the same host and
    /// port and the same path as the first request, keep every query parameter of that request as it was, and add
    /// nothing but a continuation token.
    /// </summary>
    internal static Uri? SecurityNextLink(Uri origin, string link)
    {
        if (link.Contains('\\') || !Uri.TryCreate(link, UriKind.Absolute, out var next) || next.Scheme != Uri.UriSchemeHttps ||
            next.UserInfo.Length != 0 || next.Fragment.Length != 0 || next.Port != origin.Port ||
            !next.Host.Equals(origin.Host, StringComparison.OrdinalIgnoreCase))
            return null;
        // Uri has already resolved "." and ".." segments. An escaped slash stays escaped, so it can't pass as the same path.
        if (!next.AbsolutePath.Equals(origin.AbsolutePath, StringComparison.OrdinalIgnoreCase))
            return null;
        if (QueryParameters(origin) is not { } asked || QueryParameters(next) is not { } given)
            return null;
        foreach (var (name, value) in asked)
            if (!given.TryGetValue(name, out var now) || !string.Equals(now, value, StringComparison.Ordinal))
                return null;
        return given.Keys.All(name => asked.ContainsKey(name) || ContinuationParameters.Contains(name)) ? next : null;
    }

    private sealed record SecurityReply(JsonElement Body, bool ScopeLimited);

    // One request of the security part, sent at most twice. A reply that is not a complete 200 with JSON is a problem
    // with a status and a code from the closed set; the body of an error is never kept.
    private async Task<(SecurityReply? Reply, SecurityRead Problem)> SecuritySendAsync(RequestMethod method, Uri uri, object? body, SecurityBudget budget,
        int attempts = SecurityAttempts)
    {
        if (!SecurityAllowed(method, uri))
            throw new InvalidOperationException("Only the reads of the security part are allowed here.");
        static SecurityRead Problem(ReadProblem problem, int? status = null, ErrorCode? code = null) =>
            SecurityRead.Failure(problem) with { HttpStatus = status, Code = code };
        for (var attempt = 1; ; attempt++)
        {
            int? status = null;
            ErrorCode? code = null;
            TimeSpan? retryAfter = null;
            try
            {
                var pipeline = securityPipeline.Value;
                using var message = pipeline.CreateMessage();
                message.Request.Method = method;
                message.Request.Uri.Reset(uri);
                if (body is not null)
                {
                    message.Request.Headers.SetValue("Content-Type", "application/json");
                    message.Request.Content = RequestContent.Create(JsonSerializer.SerializeToUtf8Bytes(body));
                }
                await pipeline.SendAsync(message, budget.Token);
                var response = message.Response;
                status = response.Status;
                if (status == 200)
                {
                    using var json = JsonDocument.Parse(response.Content.ToMemory());
                    return (new(json.RootElement.Clone(), response.Headers.TryGetValue("x-ms-tenant-subscription-limit-hit", out var hit) &&
                        string.Equals(hit, "true", StringComparison.OrdinalIgnoreCase)), Problem(ReadProblem.None));
                }
                code = TextSafety.Closed<ErrorCode>(new RequestFailedException(response).ErrorCode);
                if (status is 401 or 403)
                    return (null, Problem(ReadProblem.Denied, status, code));
                if (status is not (408 or 429 or 500 or 502 or 503 or 504))
                    return (null, Problem(ReadProblem.Failed, status, code));
                if (response.Headers.TryGetValue("Retry-After", out var retry))
                    retryAfter = RetryAfter(retry, now());
            }
            catch (OperationCanceledException) when (budget.UserCancel.IsCancellationRequested)
            {
                throw;
            }
            catch (OperationCanceledException) when (budget.Token.IsCancellationRequested)
            {
                return (null, Problem(ReadProblem.Timeout));
            }
            catch (JsonException)
            {
                return (null, Problem(ReadProblem.Failed, status));
            }
            // The network failed or the 15-second network timeout passed. It is tried once more, like a 429.
            catch (Exception ex) when (ex is not InvalidOperationException)
            {
            }
            if (attempt >= attempts)
                return (null, Problem(ReadProblem.Failed, status, code));
            // Retry-After is followed. When it is longer than what is left of the budget, there is no second attempt.
            var wait = retryAfter ?? SecurityRetryWait;
            if (wait >= budget.Remaining())
                return (null, Problem(ReadProblem.Timeout, status, code));
            try
            {
                await delay(wait, budget.Token);
            }
            catch (OperationCanceledException) when (!budget.UserCancel.IsCancellationRequested)
            {
                return (null, Problem(ReadProblem.Timeout, status, code));
            }
        }
    }

    /// <summary>
    /// The wait a Retry-After header asks for, in either of its two forms: a number of seconds, or an HTTP date, which
    /// is measured from the given time (a date that has passed is no wait). Null when the value is neither.
    /// </summary>
    internal static TimeSpan? RetryAfter(string value, DateTimeOffset now)
    {
        if (!System.Net.Http.Headers.RetryConditionHeaderValue.TryParse(value, out var parsed))
            return null;
        if (parsed.Delta is { } delta)
            return delta;
        return parsed.Date is { } date ? date > now ? date - now : TimeSpan.Zero : null;
    }

    // Rows that were read stay in the result. A problem on a later page means the list is not complete, whatever the problem was.
    private static SecurityRead Stopped(List<JsonElement> rows, int pages, SecurityRead problem, int bad) => pages == 0
        ? problem : new(rows, pages, ReadProblem.PagingIncomplete) { HttpStatus = problem.HttpStatus, Code = problem.Code, BadRows = bad };

    // A list that was read to the end. A row that is not an object (null, a number, a text, a list) is not a row of
    // the answer: it is counted, the objects beside it are kept, and the list is then not complete.
    private static SecurityRead Ended(List<JsonElement> rows, int pages, ReadProblem problem, int bad) =>
        new(rows, pages, problem == ReadProblem.None && bad > 0 ? ReadProblem.RowsRejected : problem) { BadRows = bad };

    private static int AddObjects(List<JsonElement> rows, JsonElement list)
    {
        var bad = 0;
        foreach (var row in list.EnumerateArray())
            if (row.ValueKind == JsonValueKind.Object)
                rows.Add(row);
            else
                bad++;
        return bad;
    }

    async Task<SecurityRead> ISecurityReader.GraphAsync(KqlQuery query, string[] subscriptions, SecurityBudget budget)
    {
        var rows = new List<JsonElement>();
        var tokens = new HashSet<string>(StringComparer.Ordinal);
        var pages = 0;
        var bad = 0;
        var scopeLimited = false;
        var counted = true;
        string? skipToken = null;
        while (true)
        {
            var options = new Dictionary<string, object?> { ["resultFormat"] = "objectArray", ["$top"] = 1000 };
            if (skipToken is not null)
                options["$skipToken"] = skipToken;
            var body = new Dictionary<string, object?> { ["query"] = query.Text, ["options"] = options, ["subscriptions"] = subscriptions };
            var (reply, problem) = await SecuritySendAsync(RequestMethod.Post, GraphEndpoint, body, budget);
            if (reply is null)
                return Stopped(rows, pages, problem, bad);
            var page = reply.Body;
            var data = page.Field("data");
            var next = page.Field("$skipToken");
            // A reply in another form can't be paged, so nothing is known about how complete it is.
            if (data.ValueKind != JsonValueKind.Array || next.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null or JsonValueKind.String))
                return Stopped(rows, pages, SecurityRead.Failure(ReadProblem.Failed), bad);
            bad += AddObjects(rows, data);
            pages++;
            scopeLimited |= reply.ScopeLimited;
            // Each page says how many rows it holds. A page that says another number, or none, is not a page that can be trusted to be whole.
            counted &= Whole(page.Field("count")) == data.GetArrayLength();
            skipToken = next.ValueKind == JsonValueKind.String ? next.GetString() : null;
            if (string.IsNullOrEmpty(skipToken))
                // The read is complete only when the reply proves it: the service says the result was not cut short, every
                // page held the rows it said it held, and the rows that were read are as many as the total. Anything
                // else, a missing or unknown value included, leaves the rows as they are and the read not complete.
                return counted && Truncated(page.Field("resultTruncated")) == false && Whole(page.Field("totalRecords")) == rows.Count + bad
                    ? Ended(rows, pages, scopeLimited ? ReadProblem.ScopePartial : ReadProblem.None, bad)
                    : Ended(rows, pages, ReadProblem.PagingIncomplete, bad);
            if (!tokens.Add(skipToken))
                return Ended(rows, pages, ReadProblem.PagingIncomplete, bad);
        }
    }

    // resultTruncated of a Resource Graph reply: the text "true" or "false". A JSON boolean means the same. Anything else is not known.
    private static bool? Truncated(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        JsonValueKind.String when string.Equals(value.GetString(), "true", StringComparison.OrdinalIgnoreCase) => true,
        JsonValueKind.String when string.Equals(value.GetString(), "false", StringComparison.OrdinalIgnoreCase) => false,
        _ => null
    };

    private static long? Whole(JsonElement value) => value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var number) && number >= 0 ? number : null;

    /// <summary>
    /// One object, asked for once. Null when it was not read, whatever the reason: the caller has a fallback and the
    /// result is never part of how complete a source is.
    /// </summary>
    async Task<JsonElement?> ISecurityReader.ArmObjectAsync(ArmRead request, SecurityBudget budget)
    {
        if (request.Method != "GET")
            throw new InvalidOperationException("The security part sends GET requests only.");
        var (reply, _) = await SecuritySendAsync(RequestMethod.Get, ApiUri(request.Path), null, budget, attempts: 1);
        return reply?.Body;
    }

    async Task<SecurityRead> ISecurityReader.ArmFieldsAsync(ArmRead request, IReadOnlyList<string> keep, SecurityBudget budget)
    {
        var all = await ((ISecurityReader)this).ArmListAsync(request, budget);
        return all with { Rows = all.Rows.Select(r => FieldAllowList.Keep(r, keep)).ToArray() };
    }

    async Task<SecurityRead> ISecurityReader.ArmListAsync(ArmRead request, SecurityBudget budget)
    {
        if (request.Method != "GET")
            throw new InvalidOperationException("The security part sends GET requests only.");
        var origin = ApiUri(request.Path);
        var rows = new List<JsonElement>();
        var seen = new HashSet<Uri> { origin };
        var pages = 0;
        var bad = 0;
        var page = origin;
        while (true)
        {
            var (reply, problem) = await SecuritySendAsync(RequestMethod.Get, page, null, budget);
            if (reply is null)
                return Stopped(rows, pages, problem, bad);
            var value = reply.Body.Field("value");
            if (value.ValueKind != JsonValueKind.Array)
                return Stopped(rows, pages, SecurityRead.Failure(ReadProblem.Failed), bad);
            bad += AddObjects(rows, value);
            pages++;
            var link = reply.Body.Field("nextLink");
            if (link.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null || link is { ValueKind: JsonValueKind.String } && link.GetString()!.Length == 0)
                return Ended(rows, pages, ReadProblem.None, bad);
            // A link that is not followed is never requested: the list is then not complete.
            if (link.ValueKind != JsonValueKind.String || SecurityNextLink(origin, link.GetString()!) is not { } next || !seen.Add(next))
                return Ended(rows, pages, ReadProblem.PagingIncomplete, bad);
            page = next;
        }
    }
}

/// <summary>
/// The request limit of the security reads against Resource Graph. It keeps a number of requests that may still be
/// sent. A request takes one under the lock before it is sent, so requests that wait together can't all see the same
/// number and all go.
///
/// It works in one of two ways. Until any reply has reported a quota, the number is only a limit on how many requests
/// are on their way at once: a reply gives its place back. From the first quota header on (one from the health reads
/// counts), the number is what the service said is left: a reply's header can only lower it, a reply without a header
/// gives nothing back, and it goes up again only after the time at which the service says the quota is full. A reply
/// to a request that was sent before one already counted, or before that time, is not used.
/// </summary>
internal sealed class SecurityGate
{
    /// <summary>Kept back from what the last health reply reported.</summary>
    public const int Reserve = 2;
    /// <summary>The start when no reply has reported a quota.</summary>
    public const int WithoutHeader = 3;
    public static readonly TimeSpan DefaultWindow = TimeSpan.FromSeconds(5);

    internal readonly record struct Ticket(long Sequence, int Window);

    private readonly object sync = new();
    private readonly Func<TimeSpan> elapsed;
    private readonly Func<TimeSpan, CancellationToken, Task> delay;
    private TaskCompletionSource changed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int available, inFlight, window;
    private long sequence, applied;
    private TimeSpan? reset;
    // The first reply of a new quota period sets the number; the later ones can only lower it. The first quota header
    // ever seen does the same: until then the number was not a quota.
    private bool fresh;
    // A reply has reported a quota, in the health reads or here.
    private bool known;

    public SecurityGate(int? remaining, TimeSpan? resetAt, Func<TimeSpan> elapsed, Func<TimeSpan, CancellationToken, Task> delay)
    {
        available = remaining is { } left ? Math.Max(0, left - Reserve) : WithoutHeader;
        known = remaining is not null;
        fresh = !known;
        reset = resetAt;
        this.elapsed = elapsed;
        this.delay = delay;
    }

    // Every way into the gate (a request that enters, a reply that leaves, a reading of its state) starts with Advance
    // under the lock, so none of them sees a period that has already ended.
    public int Available { get { lock (sync) { Advance(); return available; } } }
    public int InFlight { get { lock (sync) { Advance(); return inFlight; } } }
    /// <summary>The number of the quota period. It goes up by one each time a reset time has passed.</summary>
    internal int Window { get { lock (sync) { Advance(); return window; } } }
    /// <summary>When the service said the quota is full again, as a reading of elapsed. Null when no reply of this period has said.</summary>
    internal TimeSpan? ResetAt { get { lock (sync) { Advance(); return reset; } } }

    public static (int? Left, TimeSpan? After) Quota(Response response)
    {
        if (!response.Headers.TryGetValue("x-ms-user-quota-remaining", out var left) ||
            !int.TryParse(left, NumberStyles.None, CultureInfo.InvariantCulture, out var remaining))
            return (null, null);
        return (remaining, response.Headers.TryGetValue("x-ms-user-quota-resets-after", out var after) &&
            TimeSpan.TryParse(after, CultureInfo.InvariantCulture, out var span) && span >= TimeSpan.Zero && span <= TimeSpan.FromHours(1) ? span : null);
    }

    // Called under the lock, first, by every entry point. Once the reset time has passed, a new period starts: one
    // request may go and its reply sets the number. Tickets of the period before stay marked with its number.
    private void Advance()
    {
        if (reset is not { } at || elapsed() < at)
            return;
        reset = null;
        window++;
        fresh = true;
        available = Math.Max(available, 1);
    }

    // Called under the lock, after Advance. A reply counts only when its request was sent in the period that is current
    // now. A reply of a period that has ended changes neither the number nor the reset time, with or without a header.
    private void Apply(Ticket ticket, int? remaining, TimeSpan? resetsAfter)
    {
        if (ticket.Window != window)
            return;
        if (remaining is not { } left)
        {
            // No quota was ever reported: the place this request took is free again, so the reads go on. Once a
            // quota is known, a reply without the header says nothing about it and gives nothing back.
            if (!known)
                available++;
            return;
        }
        known = true;
        // A reply to a request that was sent before one already counted is older news.
        if (ticket.Sequence <= applied)
            return;
        applied = ticket.Sequence;
        var now = Math.Max(0, left - inFlight);
        available = fresh ? now : Math.Min(available, now);
        fresh = false;
        if (resetsAfter is { } after)
            reset = elapsed() + after;
    }

    public async Task<Ticket> EnterAsync(CancellationToken ct)
    {
        while (true)
        {
            Task wait;
            lock (sync)
            {
                Advance();
                if (available > 0)
                {
                    available--;
                    inFlight++;
                    return new(++sequence, window);
                }
                // Nothing is in flight and no reset time is known, so no reply will ever say: wait one usual period.
                if (reset is null && inFlight == 0)
                    reset = elapsed() + DefaultWindow;
                var reply = changed.Task.WaitAsync(ct);
                wait = reset is { } at ? Task.WhenAny(delay(at - elapsed() is var left && left > TimeSpan.Zero ? left : TimeSpan.Zero, ct), reply).Unwrap() : reply;
            }
            await wait;
        }
    }

    public void Exit(Ticket ticket, int? remaining, TimeSpan? resetsAfter)
    {
        TaskCompletionSource signal;
        lock (sync)
        {
            Advance();
            inFlight--;
            Apply(ticket, remaining, resetsAfter);
            signal = changed;
            changed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        signal.TrySetResult();
    }
}
