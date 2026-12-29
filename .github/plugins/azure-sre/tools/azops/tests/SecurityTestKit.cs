using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzOps.Tests;

// Synthetic data for the security part of check. No name, ID or address here belongs to a real environment.
internal static class Sec
{
    public const string Vm = $"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-app-01";
    public const string VmType = "microsoft.compute/virtualmachines";
    public static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-01-15T02:00:00Z");
    public const string Owner = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
    public const string Contributor = "b24988ac-6180-42a0-ab88-20f7382dd24c";
    public const string UserAccessAdministrator = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9";

    private static string J(object value) => JsonSerializer.Serialize(value);

    public static string Assessment(string key, string name, string code = "Unhealthy", string severity = "High", string risk = "",
        string cause = "", string changed = "2026-01-10T00:00:00Z", string definition = "", string? resource = null) => J(new
        {
            id = $"{resource ?? Vm}/providers/Microsoft.Security/assessments/{key}", resourceId = (resource ?? Vm).ToLowerInvariant(), key, displayName = name, statusCode = code, statusCause = cause,
            severity, riskLevel = risk, firstEvaluated = "2026-01-01T00:00:00Z", statusChanged = changed, policyDefinitionId = definition
        });

    public static string Alert(string id, string name, string severity = "High", string status = "Active", string? start = "2026-01-14T00:00:00Z",
        string? resource = null) => J(new { id, resourceId = (resource ?? Vm).ToLowerInvariant(), displayName = name, severity, status, startTime = start });

    public static string Policy(string state = "NonCompliant", string assignment = "/assignments/a1", string definition = "/definitions/d1",
        string reference = "ref1", string at = "2026-01-14T00:00:00Z", string assignmentName = "example-assignment", string definitionName = "example-definition",
        string? resource = null) =>
        J(new { id = "/policystates/latest", resourceId = (resource ?? Vm).ToLowerInvariant(), assignmentId = assignment, definitionId = definition, referenceId = reference, complianceState = state,
            evaluatedAt = at, assignmentName, definitionName });

    public static string Role(int n, string scope, string type = "User", string role = "00000000-0000-0000-0000-0000000000aa") => J(new
    {
        id = $"{scope.TrimEnd('/')}/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-{n:000000000000}", type = "Microsoft.Authorization/roleAssignments",
        properties = new { scope, principalType = type, principalId = "00000000-0000-0000-0000-00000000beef",
            roleDefinitionId = $"/subscriptions/{Azops.Sub}/providers/Microsoft.Authorization/roleDefinitions/{role}" }
    });

    public static string Plan(string plan, string tier) => J(new { id = $"/subscriptions/{Azops.Sub}/providers/Microsoft.Security/pricings/{plan}", plan, tier });

    public static JsonElement[] Elements(IEnumerable<string> objects)
    {
        using var doc = JsonDocument.Parse("[" + string.Join(",", objects) + "]");
        return doc.RootElement.Clone().EnumerateArray().ToArray();
    }

    public static SecurityRead Rows(params string[] objects) => new(Elements(objects), 1, ReadProblem.None);
    public static SecurityRead Rows(ReadProblem problem, params string[] objects) => new(Elements(objects), objects.Length == 0 ? 0 : 1, problem);
    public static SecurityRead Zero => new([], 1, ReadProblem.None);

    public static SecurityEvidence Ev(SecurityRead? plans = null, SecurityRead? assessments = null, SecurityRead? alerts = null,
        SecurityRead? policy = null, SecurityRead? roles = null, SettingResult[]? settings = null, string? type = VmType) =>
        new(Vm, type, Now, TimeSpan.FromDays(7), Now, plans ?? Zero, assessments ?? Zero, alerts ?? Zero, policy ?? Zero, roles ?? Zero)
        {
            Settings = settings ?? []
        };

    // The three examples of the az-check skill (security-examples.md). The skill file must show exactly what these give.
    private const string Mg = "/providers/Microsoft.Management/managementGroups/mg-example";
    private const string Subscription = $"/subscriptions/{Azops.Sub}";
    private const string Other = "00000000-0000-0000-0000-0000000000aa";

    /// <summary>
    /// A VM with risk: 20 assessments (9 unhealthy), 15 policy states (2 not compliant), 12 role assignments, no alert.
    /// Its one network interface has a public IP, and the NSG of its subnet has one rule that denies everything.
    /// </summary>
    public static SecurityEvidence Example1() => SecurityRules.ApplyNetwork(Example1Sources(), SecurityRules.Plan(Vm, VmType)!, Net.Vm(subnet: [Net.DenyAll()]).Reads());

    private static SecurityEvidence Example1Sources() => Ev(
        Rows(Plan("VirtualMachines", "Standard"), Plan("StorageAccounts", "Standard"), Plan("KeyVaults", "Free")),
        Rows([
            Assessment("h1", "Example high severity recommendation A", severity: "High", changed: "2026-01-10T00:00:00Z"),
            Assessment("h2", "Example high severity recommendation B", severity: "High", changed: "2026-01-03T00:00:00Z"),
            Assessment("m1", "Example medium severity recommendation A", severity: "Medium", changed: "2026-01-12T00:00:00Z"),
            Assessment("m2", "Example medium severity recommendation B", severity: "Medium", changed: "2026-01-08T00:00:00Z"),
            Assessment("m3", "Example medium severity recommendation C", severity: "Medium", changed: "2026-01-05T00:00:00Z"),
            .. Enumerable.Range(1, 4).Select(i => Assessment($"l{i}", $"Example low severity recommendation {i}", severity: "Low")),
            .. Enumerable.Range(1, 8).Select(i => Assessment($"g{i}", $"Example healthy recommendation {i}", "Healthy")),
            .. Enumerable.Range(1, 3).Select(i => Assessment($"n{i}", $"Example not applicable recommendation {i}", "NotApplicable"))]),
        null,
        Rows([.. Enumerable.Range(1, 13).Select(i => Policy("Compliant", $"/assignments/c{i}")),
            Policy("NonCompliant", "/assignments/n1", "/definitions/x1", assignmentName: "example-assignment-a", definitionName: "example-definition-a"),
            Policy("NonCompliant", "/assignments/n2", "/definitions/x2", assignmentName: "example-assignment-b", definitionName: "example-definition-b")]),
        Rows([.. Enumerable.Range(1, 5).Select(i => Role(i, Mg, i <= 2 ? "User" : i <= 4 ? "Group" : "ServicePrincipal", i <= 3 ? Owner : Contributor)),
            .. Enumerable.Range(6, 4).Select(i => Role(i, Subscription, i <= 7 ? "User" : "ServicePrincipal", i == 7 ? UserAccessAdministrator : Other)),
            Role(10, $"{Subscription}/resourceGroups/rg-example", "Group"), Role(11, $"{Subscription}/resourceGroups/rg-example", "ServicePrincipal"),
            Role(12, Vm, "ServicePrincipal")]));

    /// <summary>
    /// A storage account read by a sign-in that sees almost nothing: four queries return no rows and role assignments
    /// are denied. Its own row was read: shared key access is allowed, and the other settings meet no rule.
    /// </summary>
    public static SecurityEvidence Example2() => Cfg.Apply(Ev(roles: Rows(ReadProblem.Denied) with { HttpStatus = 403, Code = ErrorCode.AuthorizationFailed }),
        Cfg.Storage, Rows(Cfg.Row(Cfg.Storage, Cfg.StorageType, ("allowSharedKeyAccess", true))));

    // A built-in policy definition is named by a GUID, which is masked. The example shows the display name that was read for it.
    private const string PurgeDefinition = "/providers/microsoft.authorization/policydefinitions/00000000-0000-0000-0000-0000000000d1";

    /// <summary>
    /// A key vault in a subscription whose plan for key vaults is Free: 6 assessments (1 unhealthy, with the key of
    /// rule K1), 8 policy states (1 not compliant, same definition), 7 role assignments. The vault's row came without
    /// enablePurgeProtection; the other settings meet no rule, and an audit log is enabled.
    /// </summary>
    public static SecurityEvidence Example3() => Cfg.Apply(Ev(
        Rows(Plan("KeyVaults", "Free"), Plan("VirtualMachines", "Standard")),
        Rows([Assessment(SecurityRules.For(Cfg.VaultType)[0].AssessmentKey!, "Key vaults should have deletion protection enabled", severity: "Medium", changed: "2026-01-02T00:00:00Z", definition: PurgeDefinition, resource: Cfg.Vault),
            .. Enumerable.Range(1, 4).Select(i => Assessment($"g{i}", $"Example healthy recommendation {i}", "Healthy", resource: Cfg.Vault)),
            Assessment("n1", "Example not applicable recommendation", "NotApplicable", resource: Cfg.Vault)]),
        null,
        Rows([.. Enumerable.Range(1, 7).Select(i => Policy("Compliant", $"/assignments/c{i}", resource: Cfg.Vault)),
            Policy("NonCompliant", "/assignments/n1", PurgeDefinition, assignmentName: "example-assignment", definitionName: PurgeDefinition.Split('/')[^1], resource: Cfg.Vault)]),
        Rows([.. Enumerable.Range(1, 3).Select(i => Role(i, Mg, i == 1 ? "User" : i == 2 ? "Group" : "ServicePrincipal", i <= 2 ? Owner : Other)),
            .. Enumerable.Range(4, 3).Select(i => Role(i, Subscription, i == 4 ? "User" : i == 5 ? "Group" : "ServicePrincipal", i == 4 ? Contributor : Other)),
            Role(7, $"{Subscription}/resourceGroups/rg-example", "ServicePrincipal")])),
        Cfg.Vault, Rows(Cfg.Row(Cfg.Vault, Cfg.VaultType, ("enablePurgeProtection", Cfg.Absent)))) with
        {
            PolicyNames = new Dictionary<string, SafeText> { [PurgeDefinition] = SafeText.From("Key vaults should have deletion protection enabled") }
        };

    /// <summary>What azops prints for the security part of a report: the conclusion line, the Security section and the next steps.</summary>
    public static string Printed(SecurityReport report) => string.Join('\n',
        ["Conclusion (the line azops adds, the second of the conclusion)", .. SecurityOutput.Conclusion(report).Select(l => "  " + l), "", "Security", .. SecurityOutput.Lines(report).Select(l => "  " + l),
         "", "Next steps (the lines azops adds)", .. SecurityOutput.NextSteps(report).Select(l => "  - " + l)]);

    public static string Text(SecurityReport report) => string.Join('\n', SecurityOutput.Lines(report));

    /// <summary>Everything the security part can print for a report: the text, the conclusion lines, the next steps and the JSON.</summary>
    public static string Everything(SecurityReport report) => string.Join('\n',
        [.. SecurityOutput.Lines(report), .. SecurityOutput.Conclusion(report), .. SecurityOutput.NextSteps(report), SecurityOutput.Json(report)]);

    public static SettingRule Rule(string id, string name, Severity severity, string? key = null, bool canContradict = false) =>
        new(id, name, severity, key, canContradict);

    public static NotCheckedItem? NotChecked(SecurityReport r, NotCheckedWhat what, NotCheckedWhy why) =>
        r.NotChecked.FirstOrDefault(n => n.What == what && n.Why == why);

    /// <summary>One page of a result that has more rows than this page: total is the number of rows of all its pages.</summary>
    public static HttpResponseMessage Graph(IEnumerable<string> rows, int total, string? skipToken = null) => Page(rows, total, skipToken, false, []);

    /// <summary>A Resource Graph reply as the service sends it: the rows, their number, the total, and whether the result was cut short.</summary>
    public static HttpResponseMessage Graph(IEnumerable<string> rows, string? skipToken = null, bool truncated = false, params (string Name, string Value)[] headers) =>
        Page(rows, null, skipToken, truncated, headers);

    private static HttpResponseMessage Page(IEnumerable<string> rows, int? total, string? skipToken, bool truncated, (string Name, string Value)[] headers)
    {
        var data = rows.ToArray();
        var reply = RecordingHandler.Ok($$"""{"totalRecords":{{total ?? data.Length}},"count":{{data.Length}},"data":[{{string.Join(",", data)}}],"resultTruncated":"{{(truncated ? "true" : "false")}}"{{(skipToken is null ? "" : $",\"$skipToken\":{J(skipToken)}")}}}""");
        foreach (var (name, value) in headers)
            reply.Headers.TryAddWithoutValidation(name, value);
        return reply;
    }

    public static HttpResponseMessage List(IEnumerable<string> rows, string? nextLink = null) =>
        RecordingHandler.Ok($$"""{"value":[{{string.Join(",", rows)}}]{{(nextLink is null ? "" : $",\"nextLink\":{J(nextLink)}")}}}""");

    /// <summary>The report without the security part, so two runs can be compared on the health part alone.</summary>
    public static string HealthPart(string output)
    {
        var lines = output.Split('\n').Select(l => l.TrimEnd('\r')).ToList();
        var start = lines.IndexOf("Security");
        if (start >= 0)
        {
            var end = lines.FindIndex(start, l => l is "Next steps" or "Total time");
            lines.RemoveRange(start - 1, (end < 0 ? lines.Count : end) - start);
        }
        return string.Join('\n', lines.Where(l => !l.StartsWith("  Security, a separate part:", StringComparison.Ordinal) &&
            !l.StartsWith("  Security", StringComparison.Ordinal) && !l.StartsWith("  - Security:", StringComparison.Ordinal) &&
            !Regex.IsMatch(l, @"^  [0-9.]+ s \(time limit")));
    }

    public static string HealthJson(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return string.Join(",", doc.RootElement.EnumerateObject().Where(p => p.Name is not ("security" or "timing")).Select(p => p.Name + ":" + p.Value.GetRawText()));
    }
}

/// <summary>
/// Answers every request of "azops check" for one VM. The health replies are the same every time; On decides the
/// replies of the security sources (plans, assessments, alerts, policy, roles) and of a policy definition ("definition"),
/// and null from it means the default: no rows, and 404 for a definition.
/// </summary>
internal sealed class SecAzure
{
    public Func<string, Recorded, int, CancellationToken, Task<HttpResponseMessage?>>? OnAsync { get; set; }
    public Func<string, Recorded, int, HttpResponseMessage?>? On { get; set; }
    /// <summary>Decides a health reply. Null means the default. The kinds are resource, changes, alerts, health, activity, diagnostics.</summary>
    public Func<string, Recorded, int, HttpResponseMessage?>? Health { get; set; }
    /// <summary>Changes a health reply before it is returned, for example to add a quota header.</summary>
    public Action<string, HttpResponseMessage>? Stamp { get; set; }
    public bool Exists { get; set; } = true;
    /// <summary>The resource that is checked: its ID and its type in lowercase. A VM unless a test says otherwise.</summary>
    public (string Id, string Type) Target { get; set; } = (Sec.Vm, Sec.VmType);
    /// <summary>Each request and each reply, in order: (source, "sent" or "replied").</summary>
    public ConcurrentQueue<(string Source, string What)> Events { get; } = new();
    private readonly ConcurrentDictionary<string, int> calls = new();

    /// <summary>The replies to the three queries of the network checks ("config", "nics", "related") of a machine. Null gives no row.</summary>
    public Func<string, Recorded, int, HttpResponseMessage?>? NetworkOn { get; set; }
    /// <summary>True sends those three queries to On or OnAsync like every other source: for a scenario where every request fails the same way.</summary>
    public bool NetworkAsOthers { get; set; }

    public static bool IsSecurity(string source) => source is "plans" or "assessments" or "alerts" or "policy" or "roles" or "definition"
        or "config" or "siteconfig" or "firewall" or "auditlogs" or "nics" or "related";

    public static JsonElement SourceOf(RunOutput run, string source) =>
        run.Json().GetProperty("security").GetProperty("sources").EnumerateArray().Single(x => x.GetProperty("source").GetString() == source);

    public static int Sent(RunOutput run, string source) => run.Requests.Count(r => Source(r) == source);

    public static string Source(Recorded r)
    {
        if (r.Path.EndsWith("/providers/Microsoft.ResourceGraph/resources", StringComparison.Ordinal))
        {
            var query = r.Json().GetProperty("query").GetString()!;
            return query.Contains("microsoft.security/assessments", StringComparison.Ordinal) ? "assessments"
                : query.Contains("microsoft.security/locations/alerts", StringComparison.Ordinal) ? "alerts"
                : query.Contains("microsoft.security/pricings", StringComparison.Ordinal) ? "plans"
                : query.Contains("microsoft.policyinsights/policystates", StringComparison.Ordinal) ? "policy"
                : query.Contains("appserviceresources", StringComparison.Ordinal) ? "siteconfig"
                : query.Contains("| project id, type = tolower(type), resourceKind = ", StringComparison.Ordinal) ? "config"
                : query.Contains("| project id, type = tolower(type), nicCount", StringComparison.Ordinal) ? "config"
                : query.Contains("| project id, type = tolower(type), ipConfigurationCount", StringComparison.Ordinal) ? "nics"
                : query.Contains("| project id, type = tolower(type), itemCount", StringComparison.Ordinal) ? "related"
                : query.Contains("resourcechanges", StringComparison.OrdinalIgnoreCase) ? "changes"
                : query.Contains("alertsmanagementresources", StringComparison.OrdinalIgnoreCase) ? "healthalerts"
                : query.Contains("resourcecontainers", StringComparison.OrdinalIgnoreCase) ? "subscription" : "resource";
        }
        return r.Path.EndsWith("/providers/Microsoft.Authorization/roleAssignments", StringComparison.OrdinalIgnoreCase) ? "roles"
            : r.Path.Contains("/providers/Microsoft.Authorization/policyDefinitions", StringComparison.OrdinalIgnoreCase) ? "definition"
            : r.Path.EndsWith("/firewallRules", StringComparison.OrdinalIgnoreCase) ? "firewall"
            : r.Path.Contains("/Microsoft.ResourceHealth/", StringComparison.Ordinal) ? "health"
            : r.Path.Contains("/eventtypes/management/values", StringComparison.OrdinalIgnoreCase) ? "activity"
            : r.Path.EndsWith("/diagnosticSettings", StringComparison.Ordinal) ? "diagnostics" : "other";
    }

    public RecordingHandler Handler() => new(async (r, ct) =>
    {
        var source = Source(r);
        // The health part reads the diagnostic settings once, before the security part starts. For a key vault the
        // security part reads them again, on its own: that second read is "auditlogs".
        if (source == "diagnostics" && Target.Type == "microsoft.keyvault/vaults" && calls.ContainsKey("diagnostics"))
            source = "auditlogs";
        var n = calls.AddOrUpdate(source, 1, (_, v) => v + 1);
        Events.Enqueue((source, "sent"));
        try
        {
            if (IsSecurity(source))
            {
                // The network checks of a machine have their own replies, so that a scenario that answers "every other
                // source" with one reply does not answer them too. Without NetworkOn the machine's own row does not
                // come back, which ends the chain after one request.
                if (source is "config" or "nics" or "related" && Target.Type == Sec.VmType && !NetworkAsOthers)
                    return NetworkOn?.Invoke(source, r, n) ?? Sec.Graph([]);
                var custom = OnAsync is null ? On?.Invoke(source, r, n) : await OnAsync(source, r, n, ct);
                return custom ?? (source is "roles" or "firewall" or "auditlogs" ? Sec.List([])
                    : source == "definition" ? RecordingHandler.Error(HttpStatusCode.NotFound, "PolicyDefinitionNotFound") : Sec.Graph([]));
            }
            var reply = Health?.Invoke(source, r, n) ?? Default(source, r);
            Stamp?.Invoke(source, reply);
            return reply;
        }
        finally
        {
            Events.Enqueue((source, "replied"));
        }
    });

    private HttpResponseMessage Default(string source, Recorded r) => source switch
            {
                "resource" when Target.Id != Sec.Vm => Sec.Graph(Exists ? [$$"""{"id":"{{Target.Id}}","name":"{{Target.Id.Split('/')[^1]}}","type":"{{Target.Type}}","location":"japaneast","provisioningState":"Succeeded"}"""] : []),
                "resource" => Sec.Graph(Exists ? [$$"""{"id":"{{Sec.Vm}}","name":"vm-app-01","type":"microsoft.compute/virtualmachines","location":"japaneast","provisioningState":"Succeeded","powerState":"PowerState/running"}"""] : []),
                "changes" or "healthalerts" or "subscription" => Sec.Graph([]),
                "health" when r.Path.EndsWith("/current", StringComparison.Ordinal) =>
                    RecordingHandler.Ok("""{"name":"current","properties":{"availabilityState":"Available","occuredTime":"2026-01-14T01:00:00Z"}}"""),
                "health" => RecordingHandler.Ok("""{"value":[{"name":"current","properties":{"availabilityState":"Available","occurredTime":"2026-01-14T01:00:00Z"}}]}"""),
                "activity" or "diagnostics" => RecordingHandler.Ok("""{"value":[]}"""),
                _ => RecordingHandler.Error(HttpStatusCode.NotFound, "UnexpectedTestRequest")
            };

    public Task<RunOutput> RunAsync(bool json = false, TestClock? clock = null, int retries = 0, CancellationToken userCancel = default,
        Action<CancellationTokenSource, TimeSpan>? securityBudget = null) =>
        Azops.RunAsync(json ? ["check", Target.Id, "--json"] : ["check", Target.Id], Handler(), clock: clock ?? new TestClock(Sec.Now), retries: retries,
            userCancel: userCancel, securityBudget: securityBudget);
}
