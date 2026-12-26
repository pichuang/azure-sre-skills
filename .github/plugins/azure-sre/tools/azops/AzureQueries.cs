using System.Text.Json;
using Azure;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Monitor.Query;
using Azure.ResourceManager;
using Azure.ResourceManager.OperationalInsights;

namespace AzOps;

internal sealed partial class AzureOperations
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

    public AzureOperations(TokenCredential credential, AppHost? host = null)
    {
        host ??= new AppHost();
        this.credential = credential;
        transport = host.Transport;
        maxRetries = host.MaxRetries;
        now = host.Now;
        activityLogGate = new(host.Elapsed, host.Delay);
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
        options.Diagnostics.IsLoggingContentEnabled = false;
        options.Retry.Mode = RetryMode.Exponential;
        options.Retry.MaxRetries = maxRetries;
        options.Retry.NetworkTimeout = TimeSpan.FromSeconds(45);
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
}
