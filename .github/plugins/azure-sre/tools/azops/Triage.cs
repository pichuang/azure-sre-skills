using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Azure;
using Azure.Core;
using Azure.Identity;
using Azure.Monitor.Query;

namespace AzOps;

// Shared parts of the preview commands conn, check and run: arguments, the read-only
// Azure surface, embedded KQL, the report shape and its two renderings.

internal sealed record KqlQuery(string Name, string Text);

internal static class Kql
{
    private const string Prefix = "AzOps.Kql.";

    public static IEnumerable<string> Names => typeof(Kql).Assembly.GetManifestResourceNames()
        .Where(n => n.StartsWith(Prefix, StringComparison.Ordinal) && n.EndsWith(".kql", StringComparison.Ordinal))
        .Select(n => n[Prefix.Length..^4]);

    public static string Template(string name)
    {
        using var stream = typeof(Kql).Assembly.GetManifestResourceStream($"{Prefix}{name}.kql")
            ?? throw new InvalidOperationException($"Missing embedded query {name}.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    // Values are inserted as Kusto literals built by Str, Int and Time, or as clauses built
    // from such literals. Raw user text never reaches a template.
    public static KqlQuery Load(string name, params (string Key, string Value)[] values)
    {
        var text = string.Join('\n', Template(name).Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n')
            .Where(line => !line.TrimStart().StartsWith("//", StringComparison.Ordinal))).Trim();
        foreach (var (key, value) in values)
        {
            var slot = "{{" + key + "}}";
            if (!text.Contains(slot, StringComparison.Ordinal))
                throw new InvalidOperationException($"Query {name} has no parameter {key}.");
            text = text.Replace(slot, value, StringComparison.Ordinal);
        }
        if (text.Contains("{{", StringComparison.Ordinal))
            throw new InvalidOperationException($"Query {name} has an unbound parameter.");
        return new(name, text);
    }

    public static string Str(string value)
    {
        if (value.Length > 2048 || value.Any(c => c is '"' or '\'' or '\\' or '{' or '}' || char.IsControl(c)))
            throw new UsageException("A value contains characters that azops does not place in a query.");
        return "\"" + value + "\"";
    }

    public static string Int(int value) => value.ToString(CultureInfo.InvariantCulture);
    public static string Time(DateTimeOffset time) =>
        $"datetime({time.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffffff", CultureInfo.InvariantCulture)}Z)";
}

/// <summary>One read request to Azure Resource Manager. Only these shapes can be built.</summary>
internal sealed class ArmRead
{
    internal const string NetworkApiVersion = "2024-05-01";
    public string Method { get; }
    public string Path { get; }

    // The Run Command child path of a VM or scale set. A VM whose name contains "runcommand" is not matched.
    private static readonly Regex ActionPath = new(@"/virtualMachines?(ScaleSets)?/[^/?]+(/[^?]*)?/runCommands?([/?]|\z)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private ArmRead(string method, string path)
    {
        Method = method;
        Path = path;
    }

    /// <summary>True for a Run Command child resource of a VM or scale set. The preview commands do not read these.</summary>
    public static bool IsActionPath(string path) => ActionPath.IsMatch(path);

    public static ArmRead Get(string path)
    {
        if (!path.StartsWith('/') || ActionPath.IsMatch(path))
            throw new InvalidOperationException("Only read requests are allowed here.");
        return new("GET", path);
    }

    // Both are POST actions that only read the NIC's effective configuration.
    public static ArmRead EffectiveRoutes(string nicId) => NicAction(nicId, "effectiveRouteTable");
    public static ArmRead EffectiveNsgs(string nicId) => NicAction(nicId, "effectiveNetworkSecurityGroups");

    private static ArmRead NicAction(string nicId, string action) =>
        Cli.IsResourceId(nicId, "Microsoft.Network", "networkInterfaces")
            ? new("POST", $"{nicId}/{action}?api-version={NetworkApiVersion}")
            : throw new InvalidOperationException("Effective settings are read from a NIC resource ID.");
}

internal sealed record GraphFirstPage(IReadOnlyList<Dictionary<string, JsonElement>> Rows, long TotalRecords, bool Truncated,
    bool ScopeLimited = false);
internal sealed record LogRows(IReadOnlyList<Dictionary<string, object?>> Rows, bool Partial);

/// <summary>The read-only Azure surface that conn, check and run may use.</summary>
internal interface IAzureReader
{
    Task<Subscription[]> SubscriptionsAsync(CancellationToken ct);
    Task<GraphFirstPage> GraphFirstPageAsync(KqlQuery query, string[] subscriptions, CancellationToken ct);
    Task<IReadOnlyList<Dictionary<string, JsonElement>>> GraphAllAsync(KqlQuery query, string[] subscriptions, CancellationToken ct);
    Task<LogRows> LogsAsync(string workspaceCustomerId, KqlQuery query, DateTimeOffset from, DateTimeOffset to, CancellationToken ct);
    Task<JsonElement[]> ArmListAsync(ArmRead request, CancellationToken ct);
    /// <summary>One GET whose reply is a single object, not a list.</summary>
    Task<JsonElement> ArmGetAsync(ArmRead request, CancellationToken ct);
    /// <summary>Directory objects for these IDs, for display names only. IDs the directory does not know are left out.</summary>
    Task<JsonElement[]> DirectoryObjectsAsync(string[] ids, CancellationToken ct);
    /// <summary>
    /// True once any Resource Graph reply in this run said the tenant has more subscriptions than one
    /// query covers. Results without an explicit subscription list are then incomplete.
    /// </summary>
    bool GraphScopeLimited { get; }
    /// <summary>
    /// The reads of the security part of check, which have their own request settings. Null for a reader that has
    /// none; check then prints no security part.
    /// </summary>
    ISecurityReader? Security => null;
}

internal sealed partial class AzureOperations : IAzureReader
{
    private LogsQueryClient? triageLogs;

    private int graphScopeLimited;
    bool IAzureReader.GraphScopeLimited => Volatile.Read(ref graphScopeLimited) > 0;

    // The same request as azops arg sends. A reply that says the tenant has more subscriptions than one query
    // covers is remembered for the whole run.
    private async Task<GraphPage> TriageGraphPageAsync(KqlQuery query, string[] subscriptions, string? skipToken, CancellationToken ct)
    {
        var page = await GraphPageAsync(query.Text, subscriptions, skipToken, ct);
        if (page.ScopeLimited)
            Interlocked.Increment(ref graphScopeLimited);
        if (page.Data.ValueKind != JsonValueKind.Array)
            throw new OperationException("Resource Graph did not return an object array.");
        return page;
    }

    private static IEnumerable<Dictionary<string, JsonElement>> GraphRows(GraphPage page) =>
        page.Data.EnumerateArray().Select(row => row.EnumerateObject().ToDictionary(p => p.Name, p => p.Value));

    async Task<GraphFirstPage> IAzureReader.GraphFirstPageAsync(KqlQuery query, string[] subscriptions, CancellationToken ct)
    {
        var page = await TriageGraphPageAsync(query, subscriptions, null, ct);
        var rows = GraphRows(page).ToArray();
        return new(rows, page.TotalRecords ?? rows.Length, page.Truncated, page.ScopeLimited);
    }

    async Task<IReadOnlyList<Dictionary<string, JsonElement>>> IAzureReader.GraphAllAsync(KqlQuery query,
        string[] subscriptions, CancellationToken ct)
    {
        var rows = new List<Dictionary<string, JsonElement>>();
        var tokens = new HashSet<string>(StringComparer.Ordinal);
        string? skipToken = null;
        do
        {
            var page = await TriageGraphPageAsync(query, subscriptions, skipToken, ct);
            rows.AddRange(GraphRows(page));
            skipToken = page.SkipToken;
            // A cut-short listing is a failure of this source, never a shorter list.
            if (string.IsNullOrEmpty(skipToken))
                return page.Truncated
                    ? throw new OperationException("Resource Graph returned a truncated result without a way to read the rest.") : rows;
            if (!tokens.Add(skipToken))
                throw new OperationException("Resource Graph repeated a continuation token, so the result is incomplete.");
        } while (true);
    }

    async Task<LogRows> IAzureReader.LogsAsync(string workspaceCustomerId, KqlQuery query, DateTimeOffset from,
        DateTimeOffset to, CancellationToken ct)
    {
        triageLogs ??= CreateLogsClient();
        var result = await QueryLogsAsync(triageLogs, workspaceCustomerId, query.Text, new QueryTimeRange(from, to),
            TimeSpan.FromMinutes(3), null, ct);
        if (result.Tables.Count == 0)
            throw new OperationException("Log Analytics didn't return a results table.");
        return new(result.Tables[0].Rows, result.Partial);
    }

    // An Activity Log read is strict, as it is for azops changes: every page is a complete 200 and stays on the
    // first request's path, so each request passes the limit of 50 in 30 seconds.
    Task<JsonElement[]> IAzureReader.ArmListAsync(ArmRead request, CancellationToken ct) =>
        ReadArmListAsync(request.Method == "POST" ? RequestMethod.Post : RequestMethod.Get, ApiUri(request.Path), ct,
            strict: ActivityLogGate.Counts(request.Path));

    async Task<JsonElement> IAzureReader.ArmGetAsync(ArmRead request, CancellationToken ct) =>
        Complete(await SendApiAsync(management, RequestMethod.Get, ApiUri(request.Path), ct), "The GET request").Body;

    Task<JsonElement[]> IAzureReader.DirectoryObjectsAsync(string[] ids, CancellationToken ct) => DirectoryObjectsAsync(ids, ct);
}

/// <summary>Asks for the first token once, before the first read, so a sign-in failure is never one unread source.</summary>
internal sealed class SignedInReader(IAzureReader inner, Func<Task> signIn) : IAzureReader
{
    private readonly Lazy<Task> ready = new(signIn);
    public bool GraphScopeLimited => inner.GraphScopeLimited;
    // The security reads start after the health reads, so the sign-in was already checked.
    public ISecurityReader? Security => inner.Security;

    private async Task<T> AfterSignIn<T>(Func<Task<T>> read)
    {
        await ready.Value;
        return await read();
    }

    public Task<Subscription[]> SubscriptionsAsync(CancellationToken ct) => AfterSignIn(() => inner.SubscriptionsAsync(ct));
    public Task<GraphFirstPage> GraphFirstPageAsync(KqlQuery query, string[] subscriptions, CancellationToken ct) =>
        AfterSignIn(() => inner.GraphFirstPageAsync(query, subscriptions, ct));
    public Task<IReadOnlyList<Dictionary<string, JsonElement>>> GraphAllAsync(KqlQuery query, string[] subscriptions, CancellationToken ct) =>
        AfterSignIn(() => inner.GraphAllAsync(query, subscriptions, ct));
    public Task<LogRows> LogsAsync(string workspaceCustomerId, KqlQuery query, DateTimeOffset from, DateTimeOffset to, CancellationToken ct) =>
        AfterSignIn(() => inner.LogsAsync(workspaceCustomerId, query, from, to, ct));
    public Task<JsonElement[]> ArmListAsync(ArmRead request, CancellationToken ct) => AfterSignIn(() => inner.ArmListAsync(request, ct));
    public Task<JsonElement> ArmGetAsync(ArmRead request, CancellationToken ct) => AfterSignIn(() => inner.ArmGetAsync(request, ct));
    public Task<JsonElement[]> DirectoryObjectsAsync(string[] ids, CancellationToken ct) => AfterSignIn(() => inner.DirectoryObjectsAsync(ids, ct));
}

/// <summary>Result of one source. Status uses the shared words in <see cref="SourceWords"/>.</summary>
internal sealed record Outcome<T>(string Status, T? Value, string? Error) where T : class
{
    [JsonIgnore] public bool Ok => Status == SourceWords.Queried && Value is not null;
    /// <summary>The service's error code when the request failed with one. Error is text for people; this is compared.</summary>
    [JsonIgnore] public string? Code { get; init; }
    /// <summary>The HTTP status of a failed request. "Not applicable" needs the status and the code together.</summary>
    [JsonIgnore] public int? HttpStatus { get; init; }
    public static Outcome<T> NotRun(string status, string reason) => new(status, null, reason);
}

internal static class SourceWords
{
    public const string Queried = "Queried";
    public const string NotLogged = "NotLogged";
    public const string NotEvaluated = "NotEvaluated";
    public const string QueryFailed = "QueryFailed";
    public const string PermissionDenied = "PermissionDenied";
    /// <summary>The service said this source does not exist for the resource type. It is not a gap.</summary>
    public const string NotApplicable = "NotApplicable";
    public const string DeadlineReason = "Stopped at the time limit before this source returned.";
}

internal sealed record SourceStatus(string Source, string Status, string Detail);
internal sealed record TriageTiming(double ElapsedSeconds, double TimeLimitSeconds, bool DeadlineHit);

internal sealed record TriageReport(string Command, string Status, string Verdict, string Answer)
{
    public const string Complete = "Complete";
    public const string Partial = "Partial";
    public const string NeedsInput = "NeedsInput";

    public string SchemaVersion => "0.1-preview";
    public string TimeZone => "Taiwan time (UTC+8)";
    public object? Query { get; init; }
    public IReadOnlyList<Resolution> Resolved { get; init; } = [];
    public IReadOnlyList<string> Conclusion { get; init; } = [];
    public IReadOnlyList<string> Basis { get; init; } = [];
    public IReadOnlyList<SourceStatus> Sources { get; init; } = [];
    public IReadOnlyList<string> Unknown { get; init; } = [];
    public IReadOnlyList<string> NextSteps { get; init; } = [];
    public NameIssue? Issue { get; init; }
    public object? Details { get; init; }
    public TriageTiming? Timing { get; init; }
    /// <summary>check only. Added after everything above is final; nothing above depends on it.</summary>
    public SecurityReport? Security { get; init; }
    [JsonIgnore] public int ExitCode { get; init; }
}

internal sealed record TriageArgs(string Command, string[] Positional, bool Json, string? Subscription, TimeSpan Timeout,
    string? Type, string? ResourceGroup, string? Sub, string? Since, string? Script, string? ScriptFile, bool Children)
{
    /// <summary>conn only: TCP, UDP or ICMP when the user named a protocol.</summary>
    public string? Protocol { get; init; }

    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(150);

    public const string Help = """
        Preview commands (read-only; they need no profile):
          conn <src> <dst> [port] [window]   Was traffic between two ends blocked, and do the two routes differ?
               src, dst: IPv4 address (preferred), or a VM or NIC resource ID or name.
               port: 1-65535 (TCP for the NSG check). window: 30m, 2h, 24h (default), 7d.
               --proto tcp|udp|icmp answers from records of that protocol only.
          check <resource ID or name> [window] [--children]
               State of one resource: whether Resource Graph has a row for it, provisioning state,
               Resource Health (24h), changes and alerts (7d), diagnostic settings. window overrides both periods.
               Every source is read at the same time; without a row, the rest is listed and is not evidence.
               Then a Security part is added from read-only security sources: Defender for Cloud assessments
               and alerts, Azure Policy states and role assignments at or above the resource. It takes at
               most 30 s more and never changes the conclusion, the status or the exit code above it.
          run <VM resource ID or name>[,...] (--script "<text>" | --file <path>)
               Preview only: targets, script size and hash, risks and expected time. It never runs anything.
          preview-capability   Prints the capability ID of these commands, for callers that must not use an older build.
          Names: [--type <namespace/type>] [--rg <resource group>] [--sub <subscription ID>]
               --sub must match the subscription of a resource ID given with it.
          All three: [--subscription <ID of the Azure CLI sign-in to use>] [--timeout 150s] [--json]
          Status and exit code say how the run went, not what was found. Read the conclusion.
                      Complete means every planned read finished. It does not mean healthy or not blocked.
                      0 every planned source finished (the verdict can still be Inconclusive or Unhealthy);
                      1 the run is incomplete: a source failed, was cut short, was skipped or hit the time
                        limit. A report is printed when there is one; before discovery finishes there is only an error;
                      2 no result for what was asked: bad input, a name that needs a choice or was
                        not found, a sign-in problem, the resource to check was not found or not readable,
                        or run found none of the VMs that were named.
        """;

    /// <summary>Printed by "azops preview-capability". Callers compare it exactly; raise it when the output contract changes.</summary>
    public const string Capability = "azure-sre-preview-7";
    public const string CapabilityCommand = "preview-capability";

    public static bool Handles(string[] args) => args.Length > 0 && args[0] is "conn" or "check" or "run" or CapabilityCommand;

    public static TriageArgs? Parse(string[] args)
    {
        var command = args[0];
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        var positional = new List<string>();
        bool json = false, children = false, ended = false;
        for (var i = 1; i < args.Length; i++)
        {
            var arg = args[i];
            if (!ended && arg == "--")
            {
                ended = true;
                continue;
            }
            if (ended || !arg.StartsWith("--", StringComparison.Ordinal))
            {
                // The text of an unknown option is never repeated: it can be a mistyped secret.
                Require(ended || !arg.StartsWith('-') || arg.Length == 1, $"Unknown option for {command}. See azops {command} --help.");
                positional.Add(arg);
                continue;
            }
            switch (arg)
            {
                case "--help": return null;
                case "--json": json = true; continue;
                case "--children" when command == "check": children = true; continue;
            }
            var key = arg.Split('=', 2)[0];
            var allowed = key is "--subscription" or "--timeout" or "--type" or "--rg" or "--sub" ||
                (key == "--since" && command is "conn" or "check") || (key is "--script" or "--file" && command == "run") ||
                (key == "--proto" && command == "conn");
            Require(allowed, $"Unknown option for {command}. See azops {command} --help.");
            Require(!values.ContainsKey(key), $"{key} can only be specified once.");
            var value = arg.Length > key.Length ? arg[(key.Length + 1)..] : i + 1 < args.Length ? args[++i] : "";
            Require(!string.IsNullOrWhiteSpace(value), $"{key} requires a value.");
            values.Add(key, value);
        }
        string? Get(string key) => values.GetValueOrDefault(key);
        var timeout = Get("--timeout") is { } t
            ? Duration(t, allowBareSeconds: true) ?? throw new UsageException("--timeout takes a duration such as 150s or 10m.")
            : DefaultTimeout;
        Require(timeout <= TimeSpan.FromHours(1), "--timeout can be at most 1h.");
        foreach (var key in new[] { "--subscription", "--sub" })
            Require(Get(key) is not { } id || IsGuid(id), $"{key} requires a subscription ID (GUID).");
        var protocol = Get("--proto")?.ToUpperInvariant();
        Require(protocol is null or "TCP" or "UDP" or "ICMP", "--proto takes tcp, udp or icmp.");
        return new(command, positional.ToArray(), json, Get("--subscription"), timeout, Get("--type"), Get("--rg"),
            Get("--sub"), Get("--since"), Get("--script"), Get("--file"), children) { Protocol = protocol };
    }

    internal static bool IsGuid(string value) => Guid.TryParseExact(value, "D", out var id) && id != Guid.Empty;

    internal static TimeSpan? Duration(string value, bool allowBareSeconds = false)
    {
        var m = Regex.Match(value, allowBareSeconds ? @"\A([0-9]{1,6})([smhd]?)\z" : @"\A([0-9]{1,6})([mhd])\z");
        if (!m.Success)
            return null;
        var n = long.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture);
        var seconds = n * m.Groups[2].Value switch { "m" => 60, "h" => 3600, "d" => 86400, _ => 1 };
        return seconds > 0 ? TimeSpan.FromSeconds(seconds) : null;
    }

    internal static void Require(bool condition, string message)
    {
        if (!condition)
            throw new UsageException(message);
    }
}

internal sealed class TriageContext(IAzureReader azure, TriageArgs args, DateTimeOffset now, CancellationToken deadline,
    Func<NameIssue, Candidate?>? choose = null, CancellationToken userCancel = default)
{
    private int deadlineHits;
    public IAzureReader Azure => azure;
    public TriageArgs Args => args;
    /// <summary>
    /// The cut-off time: one instant taken before the command's first Azure read. It is the shared end of every
    /// period of records (changes, alerts, health history), and a record that started after it is left out. It is not
    /// a snapshot of the past: the Resource Health current status, the provisioning state and the power state are the
    /// state when they were read, and are used even when they started after this time.
    /// </summary>
    public DateTimeOffset Now => now;
    public CancellationToken Deadline => deadline;
    public bool DeadlineHit => Volatile.Read(ref deadlineHits) > 0;
    public Func<NameIssue, Candidate?>? Choose => choose;
    public CancellationToken UserCancel => userCancel;

    // For the security part of check, which starts after the health report is final and has its own time budget.
    /// <summary>Time that only moves forward, as the host counts it.</summary>
    public Func<TimeSpan> Elapsed { get; init; } = () => Stopwatch.GetElapsedTime(0);
    /// <summary>The reading of Elapsed at which the command's time limit ends. Null when no limit is known.</summary>
    public TimeSpan? DeadlineAt { get; init; }
    public Func<DateTimeOffset> Clock { get; init; } = () => DateTimeOffset.UtcNow;
    public Action<CancellationTokenSource, TimeSpan> StartSecurityBudget { get; init; } = (source, time) => source.CancelAfter(time);
    /// <summary>What is left of the command's time limit.</summary>
    public TimeSpan TimeLeft() => DeadlineAt is { } end ? end - Elapsed() : TimeSpan.MaxValue;

    /// <summary>Runs one source. A failure or the time limit becomes a status, never an empty result.</summary>
    public async Task<Outcome<T>> CaptureAsync<T>(Func<CancellationToken, Task<T>> action) where T : class
    {
        try
        {
            return new(SourceWords.Queried, await action(deadline), null);
        }
        // Ctrl-C stops the command. It is not a source that reached the time limit.
        catch (OperationCanceledException) when (userCancel.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested)
        {
            Interlocked.Increment(ref deadlineHits);
            return new(SourceWords.QueryFailed, null, SourceWords.DeadlineReason);
        }
        catch (RequestFailedException ex) when (ex.Status is 401 or 403)
        {
            return new(SourceWords.PermissionDenied, null, Triage.Describe(ex)) { Code = Errors.SafeCode(ex.ErrorCode), HttpStatus = ex.Status };
        }
        catch (RequestFailedException ex)
        {
            return new(SourceWords.QueryFailed, null, Triage.Describe(ex)) { Code = Errors.SafeCode(ex.ErrorCode), HttpStatus = ex.Status };
        }
        // A sign-in failure fails the command; it is never reported as one unread source.
        catch (Exception ex) when (Errors.Expected(ex) && ex is not (UsageException or AuthenticationFailedException or TokenFailureException))
        {
            return new(SourceWords.QueryFailed, null, Errors.Describe(ex, AuthMode.Cli));
        }
    }

    public const string OptionalDeadlineReason = "Stopped at the time limit before this read, which is for names only, returned.";

    /// <summary>
    /// Runs a read that only adds names to the text: display names, a subscription name, similar names. Whatever
    /// happens to it, the report is printed with the IDs it already has, and the time limit reached here is not
    /// counted as a gap. Ctrl-C still stops the command, and so does a sign-in failure before any data was read.
    /// </summary>
    public async Task<Outcome<T>> OptionalAsync<T>(Func<CancellationToken, Task<T>> action) where T : class
    {
        try
        {
            return new(SourceWords.Queried, await action(deadline), null);
        }
        catch (Exception) when (userCancel.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested)
        {
            return new(SourceWords.NotEvaluated, null, OptionalDeadlineReason);
        }
        catch (RequestFailedException ex)
        {
            return new(SourceWords.NotEvaluated, null, Triage.Describe(ex)) { Code = Errors.SafeCode(ex.ErrorCode), HttpStatus = ex.Status };
        }
        // A token for another service (Microsoft Graph) that could not be had, after the command's own sign-in worked.
        catch (TokenFailureException ex) when (!ex.BeforeData)
        {
            return new(SourceWords.NotEvaluated, null, Errors.Describe(ex, AuthMode.Cli));
        }
        catch (Exception ex) when (Errors.Expected(ex) && ex is not (UsageException or AuthenticationFailedException or TokenFailureException))
        {
            return new(SourceWords.NotEvaluated, null, Errors.Describe(ex, AuthMode.Cli));
        }
    }
}

internal static class Triage
{
    public static string Tw(DateTimeOffset time) =>
        Scenario.Local(time).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    public static string Span(TimeSpan span) => span.TotalDays >= 2 && span.TotalHours % 24 == 0 ? $"{span.TotalDays:0}d" :
        span.TotalHours >= 1 && span.TotalMinutes % 60 == 0 ? $"{span.TotalHours:0}h" : $"{span.TotalMinutes:0}m";

    public static string Last(string id) => id.Split('/')[^1];

    /// <summary>Status and the service's error code only. The service's message text is never copied.</summary>
    public static string Describe(RequestFailedException ex)
    {
        var code = Errors.SafeCode(ex.ErrorCode);
        var hint = (ex.Status, code) switch
        {
            (_, "MissingSubscriptionRegistration") => " The subscription is not registered for this resource provider.",
            // A 401 or 403 can be a missing role or a network rule such as Private Link. Only the service's code is given.
            (404, _) => " The source was not found in this scope.",
            (429, _) => " Azure throttled the request.",
            _ => ""
        };
        return $"Azure request failed (HTTP {ex.Status}, {code}).{hint}";
    }

    /// <summary>
    /// How the text report names the subscriptions searched: the number, and the first three names when every
    /// name is known. IDs are not put in the sentence; they are in the JSON output.
    /// </summary>
    public static string SubscriptionList(int? count, string[]? names)
    {
        if (count is not { } n)
            return "the subscriptions you can read (their number could not be listed)";
        var text = $"the {n} subscription{(n == 1 ? "" : "s")} you can read";
        if (names is null || names.Length != n || n == 0)
            return text;
        return $"{text} ({string.Join(", ", names.Take(3))}{(n > 3 ? $" and {n - 3} more" : "")})";
    }

    /// <summary>The display names of a subscription list, or null when any is missing.</summary>
    public static string[]? Names(Subscription[]? subscriptions) =>
        subscriptions is { Length: > 0 } list && list.All(s => s?.Name is { Length: > 0 }) ? list.Select(s => s.Name).ToArray() : null;

    public const string RunAgain = "Run the same command again with the same arguments and --timeout 10m added, or use a shorter time range.";

    /// <summary>Exit code per the UX contract: 0 when every planned source finished, 1 when the run is incomplete.</summary>
    public static int Exit(IEnumerable<SourceStatus> sources, bool deadlineHit) =>
        Incomplete(sources, deadlineHit) ? (int)ExitCode.Failure : (int)ExitCode.Success;

    /// <summary>The one test for "this run is incomplete". Status Partial and exit code 1 both come from it.</summary>
    /// <summary>
    /// For a task that is started before another await and awaited after it. If that other await throws, nobody awaits
    /// this task; when it fails too, its exception would be reported later as unobserved. This marks it as seen.
    /// </summary>
    internal static Task<T> Observed<T>(Task<T> task)
    {
        _ = task.ContinueWith(static t => _ = t.Exception, CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        return task;
    }

    public static bool Incomplete(IEnumerable<SourceStatus> sources, bool deadlineHit, bool skipped = false) =>
        deadlineHit || skipped || sources.Any(s => s.Status is SourceWords.QueryFailed or SourceWords.PermissionDenied);

    public const string DeniedNote = "PermissionDenied means the service answered HTTP 401 or 403. The cause can be a missing role or a " +
        "network rule such as Private Link; the service's error code is under Sources.";

    public static Task<int> RunAsync(string[] args, TextWriter writer, CancellationToken cancel) =>
        RunAsync(args, new AppHost { Out = writer }, cancel);

    // The sign-in, the token check, the time limit, the request limits and the output are the host's, as for every other command.
    // onParsed tells the caller the output mode once the arguments are parsed, so a later error is printed in that mode.
    public static async Task<int> RunAsync(string[] args, AppHost host, CancellationToken cancel, Action<TriageArgs>? onParsed = null)
    {
        var writer = host.Out;
        if (args[0] == TriageArgs.CapabilityCommand)
        {
            TriageArgs.Require(args.Length == 1, $"Use: azops {TriageArgs.CapabilityCommand}");
            writer.WriteLine(TriageArgs.Capability);
            return (int)ExitCode.Success;
        }
        var parsed = TriageArgs.Parse(args);
        if (parsed is null)
        {
            writer.WriteLine(TriageArgs.Help);
            return (int)ExitCode.Success;
        }
        onParsed?.Invoke(parsed);
        var watch = Stopwatch.StartNew();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        var deadlineAt = host.Elapsed() + parsed.Timeout;
        host.StartDeadline(deadline, parsed.Timeout);
        using var auth = await host.Authenticate(Cli.ForSignIn(parsed.Subscription, parsed.Json, parsed.Timeout), deadline.Token);
        var credential = new CommandCredential(auth.Credential, AuthMode.Cli, cancel, host.CliSignIn, parsed.Subscription, host.Delay);
        // The token is asked for at the first read, after the input was checked, and once for all sources.
        var azure = new SignedInReader(new AzureOperations(credential, host), async () =>
        {
            if (await TokenCheck.RunAsync(credential, TokenCheck.ManagementScope, deadline.Token) is { } failure)
                throw new TokenFailureException(failure, beforeData: true);
        });
        // The prompt is for a person at a terminal: never when the output goes anywhere else.
        var interactive = !parsed.Json && ReferenceEquals(writer, Console.Out) && !Console.IsInputRedirected && !Console.IsOutputRedirected;
        var context = new TriageContext(azure, parsed, host.Now(), deadline.Token,
            interactive ? issue => TriageOutput.Prompt(writer, Console.In, issue) : null, cancel)
        {
            Elapsed = host.Elapsed, DeadlineAt = deadlineAt, Clock = host.Now, StartSecurityBudget = host.StartSecurityBudget
        };
        try
        {
            var report = await DispatchAsync(context);
            // A cancelled command prints no report, whatever its sources returned before the cancel.
            cancel.ThrowIfCancellationRequested();
            report = report with
            {
                Timing = new(AzureOperations.Seconds(watch), parsed.Timeout.TotalSeconds, context.DeadlineHit)
            };
            TriageOutput.Write(writer, report, parsed.Json);
            return report.ExitCode;
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested && !cancel.IsCancellationRequested)
        {
            throw new OperationException($"The time limit of {parsed.Timeout.TotalSeconds:0} s passed before azops found the " +
                "resources to query, so there is no result. Nothing was concluded. " + RunAgain);
        }
        // A request that the read-only surface refuses is reported as an error line, never as a stack trace.
        catch (InvalidOperationException)
        {
            throw new OperationException("azops stopped before sending a request that is outside its read-only surface. Nothing was concluded.");
        }
    }

    // One partial match is still not used. The user gets its resource ID to copy, so the command reads that resource and
    // no other with the same name, whatever --sub, --rg or --type narrowed the search. The ID is shown only when it passes
    // the same character check as a typed ID, so nothing else can reach a command line.
    private static string[] OnlyCandidate(string command, NameIssue issue) =>
        issue is { Reason: "PartialOnly", TotalCandidates: 1, Candidates: [var only] } && NameResolver.LooksLikeId(only.Id) &&
        NameResolver.Validate(only.Id, new NameFilter()) is null
            ? [command == "check"
                ? $"Only one resource name contains what you typed ({only.Name}), and azops did not choose it. If you mean it, run: azops check '{only.Id}'"
                : $"Only one resource name contains what you typed ({only.Name}), and azops did not choose it. If you mean it, run the same command again with the resource ID '{only.Id}' in its place."]
            : [];

    internal static Task<TriageReport> DispatchAsync(TriageContext context) => context.Args.Command switch
    {
        "conn" => Connectivity.RunAsync(context),
        "check" => ResourceCheck.RunAsync(context),
        _ => RunPreview.RunAsync(context)
    };

    /// <summary>The same report for every name problem, so each command answers it the same way.</summary>
    public static TriageReport NameProblem(string command, NameIssue issue, string? retry = null) =>
        new(command, TriageReport.NeedsInput, issue.Code, issue.Message)
        {
            Issue = issue,
            NextSteps = issue.Code == NameResolver.Ambiguous
                ? [.. OnlyCandidate(command, issue), retry ?? $"Choose one candidate and run again with its resource ID: azops {command} '<resource-id>'",
                   .. issue.Candidates.Any(c => NameResolver.Validate(c.Id, new NameFilter()) is not null)
                       ? new[] { "A candidate whose name has a space, or another character outside letters, digits and . _ - ( ), can't be given to this preview, by name or by resource ID." } : []]
                : issue.Code == NameResolver.NotFound
                    ? [.. issue.Similar is { Length: > 0 } similar
                           ? new[] { $"These names are only similar to what you typed, and none was used: {string.Join(", ", similar.Select(s => s.Name))}. If you mean one of them, give its full name or resource ID." }
                           : [],
                       "Check the spelling, or give the resource ID.",
                       "List what this sign-in can read: azops whoami --subscription '<subscription-id>'"]
                    : [],
            ExitCode = (int)ExitCode.Validation
        };
}

internal static class TriageOutput
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static string Json(TriageReport report) => JsonSerializer.Serialize(report, Options);

    public static void Write(TextWriter writer, TriageReport report, bool json)
    {
        if (json)
        {
            writer.WriteLine(Json(report));
            return;
        }
        writer.WriteLine($"azops {report.Command} | {report.Status} | {report.TimeZone}");
        if (report.Status == TriageReport.Partial)
            writer.WriteLine("PARTIAL: at least one source failed, was cut short, was skipped or did not return before the time limit. " +
                "The conclusion covers only what was read and is not final.");
        else if (report.Status == TriageReport.Complete)
            writer.WriteLine("COMPLETE: every planned read finished. That describes the run, not the result; read the conclusion.");
        foreach (var r in report.Resolved.Where(r => r.InputKind == "Name"))
            writer.WriteLine($"Resolved name {Safe(r.Input)} ({r.Match} match): {Safe(r.ResourceId)} | type {Safe(r.Type ?? "-")} | " +
                $"resource group {Safe(r.ResourceGroup ?? "-")} | subscription {Safe(r.SubscriptionId ?? "-")}");
        // The security line comes right after the answer of the health part, so that "no problem found" is not read
        // as covering security. It is printed with the conclusion and is not part of the health report.
        Section(writer, "Conclusion", [report.Answer, .. report.Security is { } s ? SecurityOutput.Conclusion(s) : [], .. report.Conclusion], bullets: false);
        if (report.Issue is { Candidates.Length: > 0 } issue)
        {
            writer.WriteLine($"\nCandidates (showing {issue.Candidates.Length} of {issue.TotalCandidates})");
            WriteCandidates(writer, issue);
        }
        if (report.Issue is { Similar.Length: > 0 } near)
        {
            writer.WriteLine("\nSimilar names (not matches; none was used)");
            foreach (var c in near.Similar)
                writer.WriteLine($"  - {Safe(c.Name)} | {Safe(c.Type)} | resource group {Safe(c.ResourceGroup)} | subscription {Safe(c.SubscriptionId)}");
        }
        Section(writer, "Basis", report.Basis);
        if (report.Sources.Count > 0)
        {
            writer.WriteLine(report.Basis.Count == 0 ? "\nBasis" : "  Sources");
            foreach (var source in report.Sources)
                writer.WriteLine($"  - {Safe(source.Source)}: {source.Status}. {Safe(source.Detail)}");
        }
        Section(writer, "Still unknown", report.Unknown);
        if (report.Security is { } security)
        {
            writer.WriteLine("\nSecurity");
            foreach (var line in SecurityOutput.Lines(security))
                writer.WriteLine($"  {Safe(line)}");
        }
        Section(writer, "Next steps", [.. report.NextSteps, .. report.Security is { } sec ? SecurityOutput.NextSteps(sec) : []]);
        if (report.Timing is { } timing)
            writer.WriteLine(FormattableString.Invariant(
                $"\nTotal time\n  {timing.ElapsedSeconds:0.0} s (time limit {timing.TimeLimitSeconds:0} s{(timing.DeadlineHit ? ", reached" : "")})"));
    }

    private static void Section(TextWriter writer, string title, IReadOnlyList<string> lines, bool bullets = true)
    {
        if (lines.Count == 0)
            return;
        writer.WriteLine($"\n{title}");
        foreach (var line in lines)
            writer.WriteLine($"  {(bullets ? "- " : "")}{Safe(line)}");
    }

    private static void WriteCandidates(TextWriter writer, NameIssue issue)
    {
        for (var i = 0; i < issue.Candidates.Length; i++)
        {
            var c = issue.Candidates[i];
            writer.WriteLine($"  {i + 1}. {Safe(c.Name)} | {Safe(c.Type)} | resource group {Safe(c.ResourceGroup)} | " +
                $"subscription {Safe(c.SubscriptionId)} | {Safe(c.Location)} | {c.Match}");
            writer.WriteLine($"     {Safe(c.Id)}");
        }
    }

    /// <summary>Interactive terminals only: the user picks a candidate by number and does not retype the ID.</summary>
    public static Candidate? Prompt(TextWriter writer, TextReader reader, NameIssue issue)
    {
        if (issue.Candidates.Length == 0)
            return null;
        writer.WriteLine(Safe(issue.Message));
        writer.WriteLine($"Candidates (showing {issue.Candidates.Length} of {issue.TotalCandidates})");
        WriteCandidates(writer, issue);
        writer.Write($"Choose 1-{issue.Candidates.Length}, or press Enter to stop: ");
        return int.TryParse(reader.ReadLine()?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var n) &&
            n >= 1 && n <= issue.Candidates.Length ? issue.Candidates[n - 1] : null;
    }

    private static string Safe(string text) => Output.SafeText(text);
}
