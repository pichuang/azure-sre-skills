using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzOps;

/// <summary>One ARM list of the setting checks: what it reads, and the only fields of each row that are kept.</summary>
internal sealed record SettingsArmRead(SourceKind Source, ArmRead Request, IReadOnlyList<string> Keep);

/// <summary>One Resource Graph query of the setting checks. It projects named fields only.</summary>
internal sealed record SettingsGraphRead(SourceKind Source, KqlQuery Query);

/// <summary>
/// What the setting checks read for one resource. TargetId is the resource whose settings are read: the resource
/// itself, or the logical server of a SQL database. Unusable means the type has setting checks and the ID does not
/// have the form of the type, so no request is made from it.
/// </summary>
internal sealed record SettingsPlan(string TargetId, string TargetType, IReadOnlyList<SettingsGraphRead> Graph, IReadOnlyList<SettingsArmRead> Arm)
{
    public bool Unusable => Graph.Count == 0;
    /// <summary>The resource that was asked about is a SQL database, and the target is its server.</summary>
    public bool OfDatabase { get; init; }
    /// <summary>Set for a virtual machine, a network interface and a public IP: the reads follow one another (see SecurityNetwork.cs).</summary>
    public NetworkStart Network { get; init; }
}

/// <summary>The reads of the setting checks that were started. Fault: they could not be planned or started at all.</summary>
internal sealed record SettingsRun(SettingsPlan? Plan, (SourceKind Source, Task<SecurityRead> Read)[] Reads, bool Fault)
{
    /// <summary>The reads of the network checks, which follow one another and so are one task.</summary>
    public Task<IReadOnlyDictionary<SourceKind, SecurityRead>>? Network { get; init; }
    /// <summary>Every task that was started.</summary>
    public IEnumerable<Task> Pending => [.. Reads.Select(r => r.Read), .. Network is null ? Array.Empty<Task>() : [Network]];
}

/// <summary>
/// The setting checks: the table of rules, what is read for each resource type, and how a value is judged.
///
/// A field has one of three states. Known: it holds a value of the rule's closed set (a boolean, or one of the listed
/// words, compared without regard to case, as Azure Policy compares them). Not returned: it is missing or null.
/// Unrecognized: anything else. Only a known value can be a hit or a no-hit. azops never fills in a default for a
/// field that is missing, so a missing field is never called safe and never called a risk.
///
/// Nothing here reads a secret: no key, connection string, app setting or secret value is asked for. A setting is
/// read only from a reply whose documented form has no field for a secret, or from a Resource Graph query that
/// projects named fields, so that nothing else leaves the service. Of an ARM reply only the fields named in the plan
/// are kept. A rule whose setting can't be read in one of these two ways is not read: see Withheld.
/// </summary>
internal static partial class SecurityRules
{
    internal const string SqlApiVersion = "2021-11-01";
    internal const string DiagnosticsApiVersion = "2021-05-01-preview";

    private const string StorageType = "microsoft.storage/storageaccounts";
    private const string VaultType = "microsoft.keyvault/vaults";
    private const string SiteType = "microsoft.web/sites";
    private const string SlotType = "microsoft.web/sites/slots";
    private const string ServerType = "microsoft.sql/servers";
    private const string DatabaseType = "microsoft.sql/servers/databases";

    // The forms of the IDs that may be placed in a request path. ASCII only: a name with any other character is not sent.
    private const string Group = @"/subscriptions/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/resourceGroups/[a-z0-9_.()-]{0,89}[a-z0-9_()-]/providers";
    private const string Name = @"[a-z0-9][a-z0-9._-]{0,89}";
    private const string StorageId = Group + @"/Microsoft\.Storage/storageAccounts/" + Name;
    private const string VaultId = Group + @"/Microsoft\.KeyVault/vaults/" + Name;
    private const string SiteId = Group + @"/Microsoft\.Web/sites/" + Name;
    private const string SlotId = SiteId + "/slots/" + Name;
    private const string ServerId = Group + @"/Microsoft\.Sql/servers/" + Name;
    private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    // Without regard to case, a pattern also takes characters outside ASCII that have an ASCII letter as their other
    // case (the Kelvin sign for "k"). This is put at the start of each pattern: every character is ASCII, compared as it is.
    private const string Ascii = @"\A(?=(?-i:[\x00-\x7F]*)\z)";
    // The name of a SQL database is not sent, so it may hold any character; everything before it is ASCII.
    private const string AsciiBeforeDatabase = @"\A(?=(?-i:[\x00-\x7F]*)/databases/[^/]{1,128}\z)";

    [GeneratedRegex(Ascii + StorageId + @"\z", Options)] private static partial Regex StoragePath();
    [GeneratedRegex(Ascii + VaultId + @"\z", Options)] private static partial Regex VaultPath();
    [GeneratedRegex(Ascii + SiteId + @"\z", Options)] private static partial Regex SitePath();
    [GeneratedRegex(Ascii + SlotId + @"\z", Options)] private static partial Regex SlotPath();
    [GeneratedRegex(Ascii + ServerId + @"\z", Options)] private static partial Regex ServerPath();
    [GeneratedRegex(AsciiBeforeDatabase + "(" + ServerId + @")/databases/[^/]{1,128}\z", Options)] private static partial Regex DatabasePath();
    // The two lists whose documented rows hold no secret: diagnostic settings (categories and the IDs of where the
    // logs go) and SQL firewall rules (two addresses). Not here, because the documented reply has a field for a secret:
    // config/web of a site or slot (azureStorageAccounts[].accessKey, and app settings, connection strings and the
    // publishing password in the same model) and auditingSettings of a SQL server (storageAccountAccessKey).
    [GeneratedRegex(Ascii + "(?:" + VaultId + @"/providers/Microsoft\.Insights/diagnosticSettings|" + ServerId + @"/firewallRules)\z", Options)]
    private static partial Regex SettingsReadPath();

    /// <summary>True when the path is one of the GETs of the setting checks and nothing else.</summary>
    internal static bool IsSettingsRead(string path) => SettingsReadPath().IsMatch(path);

    // ---- the table ----

    private const string Storage = "https://learn.microsoft.com/azure/storage/common/";
    private const string KeyVault = "https://learn.microsoft.com/azure/key-vault/general/";
    private const string AppService = "https://learn.microsoft.com/azure/app-service/";
    private const string Sql = "https://learn.microsoft.com/azure/azure-sql/database/";

    private static SettingRule Rule(string id, string name, Severity severity, string? key, bool contradicts, string doc, params string[] reads) =>
        new(id, name, severity, key, contradicts) { Reads = reads, Doc = doc };

    private const string ConfirmSiteConfig = "To check it yourself: in the portal, open the app (or the slot) > Settings > Configuration > General settings, and look at the minimum TLS versions, the FTP state and remote debugging.";
    private const string ConfirmSqlAuditing = "To check it yourself: in the portal, open the SQL server > Security > Auditing.";

    // The assessment key is the name of the Defender for Cloud assessment of the same check. "Contradicts" is set only
    // where the built-in policy definition behind that assessment is not compliant exactly when the field read here
    // has the value azops calls a hit, so that the opposite value disagrees with an Unhealthy verdict.
    private static readonly SettingRule[] StorageRules =
    [
        Rule("S1", "Secure transfer to storage accounts should be enabled", Severity.High, "1c5de8e1-f68d-6a17-e0d2-ec259c42768c", true,
            Storage + "storage-require-secure-transfer", "supportsHttpsTrafficOnly"),
        Rule("S2", "Storage account public access should be disallowed", Severity.Medium, "51fd8bb1-0db4-bbf1-7e2b-cfcba7eb66a6", true,
            "https://learn.microsoft.com/azure/storage/blobs/anonymous-read-access-prevent", "allowBlobPublicAccess"),
        Rule("S3", "Storage accounts should restrict network access using virtual network rules", Severity.Medium, "ad4f3ff1-30eb-5042-16ed-27198f640b8d", false,
            Storage + "storage-network-security", "publicNetworkAccess", "networkAcls.defaultAction"),
        Rule("S4", "Storage accounts should have the specified minimum TLS version", Severity.NotRated, "54bb9d74-fb09-c933-8249-91d5b36310c3", false,
            Storage + "transport-layer-security-configure-minimum-version", "minimumTlsVersion"),
        Rule("S5", "Storage accounts should prevent shared key access", Severity.Medium, "3b363842-30f5-4056-980d-3a40fa5de8b3", true,
            Storage + "shared-key-authorization-prevent", "allowSharedKeyAccess")
    ];

    private static readonly SettingRule[] VaultRules =
    [
        Rule("K1", "Key vaults should have deletion protection enabled", Severity.Medium, "4ed62ae4-5072-f9e7-8d94-51c76c48159a", true,
            KeyVault + "soft-delete-overview", "enablePurgeProtection"),
        Rule("K2", "Key vaults should have soft delete enabled", Severity.High, "78211c00-15a9-336e-17c4-0b48613dadf4", true,
            KeyVault + "soft-delete-overview", "enableSoftDelete"),
        Rule("K3", "Firewall should be enabled on Key Vault", Severity.Medium, "52f7826a-ace7-3107-dd0d-4875853c1576", false,
            KeyVault + "network-security", "publicNetworkAccess", "networkAcls.defaultAction"),
        Rule("K4", "Role-Based Access Control should be used on Azure Keyvault Services (AKV)", Severity.High, "55ed2823-a834-42bd-96ec-d3d5c97d9c6b", true,
            KeyVault + "rbac-guide", "enableRbacAuthorization"),
        Rule("K5", "Diagnostic logs in Key Vault should be enabled", Severity.NotRated, "88bbc99c-e5af-ddd7-6105-6150b2bfa519", false,
            KeyVault + "logging", "diagnostic settings: logs[].category, logs[].categoryGroup, logs[].enabled")
    ];

    private enum AppKind { Web, Function, NotKnown }

    // App Service checks come from Azure Policy and have no severity of their own. A web app and a function app have
    // separate Defender assessments. A slot has none in the table, and neither has a site whose kind was not read.
    private static SettingRule[] AppRules(AppKind kind, bool keys)
    {
        string? Key(string web, string function) => !keys ? null : kind switch { AppKind.Web => web, AppKind.Function => function, _ => null };
        string Named(string web, string function, string neither) => kind switch { AppKind.Web => web, AppKind.Function => function, _ => neither };
        return
        [
            Rule("A1", Named("Web Application should only be accessible over HTTPS", "Function App should only be accessible over HTTPS", "App Service app should only be accessible over HTTPS"),
                Severity.NotRated, Key("1b351b29-41ca-6df5-946c-c190a56be5fe", "cb0acdc6-0846-fd48-debe-9905af151b6d"), false,
                AppService + "configure-ssl-bindings", "httpsOnly"),
            // Defender names its check "TLS should be updated to the latest version". The condition here is a fixed one,
            // below 1.2, so the rule is named after it; Defender's own name is printed on Defender's line of the item.
            Rule("A2", Named("Web app should use TLS 1.2 or newer", "Function app should use TLS 1.2 or newer", "App Service app should use TLS 1.2 or newer"),
                Severity.NotRated, Key("2a54c352-7ca4-4bae-ad46-47ecd9595bd2", "15be5f3c-e0a4-c0fa-fbff-8e50339b4b22"), false,
                AppService + "overview-tls", "appserviceresources (Resource Graph): properties.MinTlsVersion") with { Confirm = ConfirmSiteConfig },
            Rule("A2s", "The SCM (deployment) site should use TLS 1.2 or newer", Severity.NotRated, null, false,
                AppService + "overview-tls", "appserviceresources (Resource Graph): properties.ScmMinTlsVersion") with { Confirm = ConfirmSiteConfig },
            Rule("A3", Named("FTPS should be required in web apps", "FTPS should be required in function apps", "App Service app should require FTPS"),
                Severity.NotRated, Key("19beaa2a-a126-b4dd-6d35-617f6cc83fca", "972a6579-f38f-c0b9-1b4b-a5bbeba3ab5b"), false,
                AppService + "deploy-ftp", "appserviceresources (Resource Graph): properties.FtpsState") with { Confirm = ConfirmSiteConfig },
            Rule("A4", Named("Remote debugging should be turned off for Web Applications", "Remote debugging should be turned off for Function App", "App Service app should have remote debugging turned off"),
                Severity.NotRated, Key("64b8637e-4e1d-76a9-0fc9-c1e487a97ed8", "093c685b-56dd-13a3-8ed5-887a001837a2"), false,
                AppService + "configure-common", "appserviceresources (Resource Graph): properties.RemoteDebuggingEnabled") with { Confirm = ConfirmSiteConfig },
            Rule("A5", Named("Managed identity should be enabled on web apps", "Managed identity should be enabled on function apps", "App Service app should use a managed identity"),
                Severity.NotRated, Key("4a3d7cd3-f17c-637a-1ffc-614a01dd03cf", "23aa9cbe-c2fb-6a2f-6c97-885a6d48c4d1"), false,
                AppService + "overview-managed-identity", "identity.type")
        ];
    }

    private static readonly SettingRule[] WebRules = AppRules(AppKind.Web, true);
    private static readonly SettingRule[] FunctionRules = AppRules(AppKind.Function, true);
    private static readonly SettingRule[] WebSlotRules = AppRules(AppKind.Web, false);
    private static readonly SettingRule[] FunctionSlotRules = AppRules(AppKind.Function, false);
    private static readonly SettingRule[] AppRulesKindNotKnown = AppRules(AppKind.NotKnown, false);

    // Q3a has the key of its assessment and is never a hit and never a contradiction: the policy behind the assessment
    // looks at a child resource of the server, which azops does not read. Q3b has no key, because two assessments exist
    // for it. Database-level firewall rules and auditing are not read. Q5 is in the table and is never read: the
    // documented reply of GET auditingSettings has storageAccountAccessKey.
    private static readonly SettingRule[] SqlRules =
    [
        Rule("Q1", "Public network access on Azure SQL Database should be disabled", Severity.Medium, "22e93e92-4a31-b4cd-d640-3ef908430aa6", true,
            Sql + "connectivity-settings", "publicNetworkAccess", "firewallRules (counts only)"),
        Rule("Q3a", "SQL servers should have an Azure Active Directory administrator provisioned", Severity.High, "f0553104-cfdb-65e6-759c-002812e38500", false,
            Sql + "authentication-aad-configure", "administrators.administratorType", "administrators.sid (present or not)"),
        Rule("Q3b", "Azure SQL Database should have Microsoft Entra-only authentication enabled", Severity.NotRated, null, false,
            Sql + "authentication-azure-ad-only-authentication", "administrators.azureADOnlyAuthentication"),
        Rule("Q4", "Azure SQL Database should be running TLS version 1.2 or newer", Severity.Medium, "8e9a37b9-2828-4c8f-a24e-7b0ab0e89c78", false,
            Sql + "connectivity-settings", "minimalTlsVersion"),
        Rule("Q5", "Auditing on SQL server should be enabled", Severity.Low, "94208a8b-16e8-4e5b-abbd-4e81c9d02bee", false,
            Sql + "auditing-overview", "auditingSettings (not read)") with { Confirm = ConfirmSqlAuditing }
    ];

    private static readonly SettingRule[] DatabaseRules = SqlRules.Select(r => r with { AssessmentKey = null, CanContradict = false }).ToArray();

    /// <summary>Every rule of the table. A rule with an assessment key is listed once.</summary>
    internal static IEnumerable<SettingRule> All => [.. StorageRules, .. VaultRules, .. WebRules, .. FunctionRules, .. AppRulesKindNotKnown, .. SqlRules, .. NetworkRules];

    /// <summary>The rules of a resource type, in the lowercase form of the type. A site gives the rules of a web app.</summary>
    internal static IReadOnlyList<SettingRule> For(string? type) => type switch
    {
        StorageType => StorageRules, VaultType => VaultRules, SiteType => WebRules, SlotType => WebSlotRules,
        ServerType => SqlRules, DatabaseType => DatabaseRules,
        VmType => NetworkRules, NicType => NetworkRulesFor(NetworkStart.NetworkInterface), PublicIpType => NetworkRulesFor(NetworkStart.PublicIp), _ => []
    };

    // ---- what is read ----

    /// <summary>The reads of the setting checks for a resource, or null when its type has no setting checks.</summary>
    internal static SettingsPlan? Plan(string id, string? type)
    {
        var kind = type?.ToLowerInvariant();
        if (kind is VmType or NicType or PublicIpType)
            return NetworkPlan(id, kind);
        if (kind is not (StorageType or VaultType or SiteType or SlotType or ServerType or DatabaseType))
            return null;
        var unusable = new SettingsPlan(id, kind, [], []);
        var literal = id.ToLowerInvariant();
        static SettingsGraphRead Row(string query, string literal) => new(SourceKind.ResourceSettings, Kql.Load(query, ("id", Kql.Str(literal))));
        switch (kind)
        {
            case StorageType when StoragePath().IsMatch(id):
                return new(id, kind, [Row("check-sec-config-storage", literal)], []);
            case VaultType when VaultPath().IsMatch(id):
                return new(id, kind, [Row("check-sec-config-keyvault", literal)],
                [
                    new(SourceKind.DiagnosticSettings, ArmRead.Get($"{id}/providers/Microsoft.Insights/diagnosticSettings?api-version={DiagnosticsApiVersion}"),
                        ["id", "type", "properties.logs[].category", "properties.logs[].categoryGroup", "properties.logs[].enabled"])
                ]);
            case SiteType when SitePath().IsMatch(id):
            case SlotType when SlotPath().IsMatch(id):
                // The web configuration comes from Resource Graph, which returns only the four fields the query names.
                // GET config/web is not used: its reply is the whole configuration.
                return new(id, kind,
                [
                    Row("check-sec-config-web", literal),
                    new(SourceKind.SiteConfig, Kql.Load("check-sec-config-webconfig", ("id", Kql.Str(literal + ConfigWeb))))
                ], []);
            case ServerType when ServerPath().IsMatch(id):
                return Server(id, false);
            case DatabaseType when DatabasePath().Match(id) is { Success: true } match:
                return Server(match.Groups[1].Value, true);
            default:
                return unusable;
        }
    }

    private const string ConfigWeb = "/config/web";
    private const string SiteConfigType = "microsoft.web/sites/config";
    private const string SlotConfigType = "microsoft.web/sites/slots/config";
    private const string DiagnosticSettingType = "Microsoft.Insights/diagnosticSettings";
    private const string FirewallRuleType = "Microsoft.Sql/servers/firewallRules";

    private static SettingsPlan Server(string server, bool ofDatabase) =>
        new(server, ServerType, [new(SourceKind.ResourceSettings, Kql.Load("check-sec-config-sql", ("id", Kql.Str(server.ToLowerInvariant()))))],
        [
            new(SourceKind.SqlFirewallRules, ArmRead.Get($"{server}/firewallRules?api-version={SqlApiVersion}"),
                ["id", "type", "properties.startIpAddress", "properties.endIpAddress"])
        ]) { OfDatabase = ofDatabase };

    // One read of the setting checks. Whatever it throws, but for a cancel by the user, is that read having failed.
    private static async Task<SecurityRead> Safely(Func<Task<SecurityRead>> read, SecurityBudget budget)
    {
        try
        {
            return await read();
        }
        catch (OperationCanceledException) when (budget.UserCancel.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return SecurityRead.Failure(ReadProblem.Failed);
        }
    }

    /// <summary>Starts every read of the plan. The tasks return what was read and never throw, except when the user cancels.</summary>
    internal static (SourceKind Source, Task<SecurityRead> Read)[] Start(SettingsPlan plan, ISecurityReader reader, SecurityBudget budget)
    {
        string[] scope = [plan.TargetId.Split('/')[2]];
        return
        [
            .. plan.Graph.Select(read => (read.Source, Safely(() => reader.GraphAsync(read.Query, scope, budget), budget))),
            .. plan.Arm.Select(read => (read.Source, Safely(() => reader.ArmFieldsAsync(read.Request, read.Keep, budget), budget)))
        ];
    }

    /// <summary>
    /// Plans and starts the setting checks. A fault here costs only the setting checks: it is returned as Fault, and
    /// the other sources of the security part are read and reported as usual.
    /// </summary>
    internal static SettingsRun Begin(string id, string? type, ISecurityReader reader, SecurityBudget budget)
    {
        try
        {
            var plan = Plan(id, type);
            if (plan is { Network: not NetworkStart.None, Unusable: false })
                return new(plan, [], false) { Network = ReadNetworkAsync(plan, reader, budget) };
            return new(plan, plan is null || plan.Unusable ? [] : Start(plan, reader, budget), false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new(null, [], true);
        }
    }

    /// <summary>Waits for the reads that Begin started and puts the results of the setting checks into the evidence.</summary>
    internal static async Task<SecurityEvidence> FinishAsync(SecurityEvidence e, SettingsRun run)
    {
        if (run.Fault)
            return Faulted(e);
        if (run.Plan is not { } plan)
            return e;
        if (plan.Network != NetworkStart.None)
        {
            IReadOnlyDictionary<SourceKind, SecurityRead> network = run.Network is null ? new Dictionary<SourceKind, SecurityRead>() : await run.Network;
            return Guarded(e, x => ApplyNetwork(x, plan, network));
        }
        var read = new Dictionary<SourceKind, SecurityRead>();
        foreach (var (source, task) in run.Reads)
            read[source] = await task;
        return Guarded(e, x => Apply(x, plan, read));
    }

    private static SecurityEvidence Faulted(SecurityEvidence e) =>
        e with { SettingsSupported = true, SettingNotes = [new(NotCheckedWhat.TypeSettings, NotCheckedWhy.Failed)] };

    // ---- how a value is judged ----

    private enum Known { Yes, NotReturned, No }

    // A known value is a boolean, or a place in the program's own list of words. The text that was read is not kept.
    private readonly record struct Value(Known State, bool Flag = false, Fixed[]? Words = null, int Index = -1)
    {
        public string Text => Words is null || Index < 0 ? "" : Words[Index].Text;
        public bool Is(string word) => State == Known.Yes && Text == word;
    }

    private static Value Flag(JsonElement row, string field) => row.Field(field).ValueKind switch
    {
        JsonValueKind.True => new(Known.Yes, true),
        JsonValueKind.False => new(Known.Yes, false),
        JsonValueKind.Undefined or JsonValueKind.Null => new(Known.NotReturned),
        _ => new(Known.No)
    };

    // A boolean that the query computes. Resource Graph returns such a value as 1 or 0 (seen in the lab), not as true or false.
    private static Value Computed(JsonElement row, string field) => row.Field(field) is { ValueKind: JsonValueKind.Number } n && n.TryGetInt32(out var bit) && bit is 0 or 1
        ? new(Known.Yes, bit == 1) : Flag(row, field);

    private static Value Word(JsonElement row, string field, Fixed[] words)
    {
        var value = row.Field(field);
        if (value.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null)
            return new(Known.NotReturned);
        var index = value.ValueKind == JsonValueKind.String ? Array.FindIndex(words, w => w.Text.Equals(value.GetString(), StringComparison.OrdinalIgnoreCase)) : -1;
        return index >= 0 ? new(Known.Yes, false, words, index) : new(Known.No);
    }

    private static int? Number(JsonElement row, string field) =>
        row.Field(field) is { ValueKind: JsonValueKind.Number } n && n.TryGetInt32(out var count) && count >= 0 ? count : null;

    private static SettingField Shown(Fixed name, Value value) => value.State switch
    {
        Known.Yes => value.Words is null ? SettingField.Flag(name, value.Flag) : SettingField.Listed(name, value.Words, value.Index),
        Known.NotReturned => SettingField.Missing(name),
        _ => SettingField.Unknown(name)
    };

    private static SettingResult Result(SettingRule rule, SettingOutcome outcome, params SettingField[] fields) => new(rule, outcome) { Fields = fields };

    /// <summary>A rule on one boolean: a hit on one value, and the plain opposite on the other.</summary>
    private static SettingResult OnFlag(SettingRule rule, Fixed name, Value value, bool hit, params SettingField[] more) =>
        Result(rule, value.State != Known.Yes ? SettingOutcome.FieldUnknown : value.Flag == hit ? SettingOutcome.Hit : SettingOutcome.OppositeRead,
            [Shown(name, value), .. more]);

    /// <summary>A rule on one word of a closed set: a hit on some of the words, no hit on the others.</summary>
    private static SettingResult OnWord(SettingRule rule, Fixed name, Value value, params string[] hits) =>
        Result(rule, value.State != Known.Yes ? SettingOutcome.FieldUnknown : hits.Contains(value.Text) ? SettingOutcome.Hit : SettingOutcome.NoHit,
            Shown(name, value));

    // The closed sets. A value is known only when it is one of these words.
    private static readonly Fixed[] TlsVersions = [Fixed.Of("1.0"), Fixed.Of("1.1"), Fixed.Of("1.2"), Fixed.Of("1.3")];
    private static readonly Fixed[] SqlTlsVersions = [Fixed.Of("1.0"), Fixed.Of("1.1"), Fixed.Of("1.2"), Fixed.Of("1.3"), Fixed.Of("None")];
    private static readonly Fixed[] StorageTlsVersions = [Fixed.Of("TLS1_0"), Fixed.Of("TLS1_1"), Fixed.Of("TLS1_2"), Fixed.Of("TLS1_3")];
    private static readonly Fixed[] BypassWords = [Fixed.Of("None"), Fixed.Of("Logging"), Fixed.Of("Metrics"), Fixed.Of("AzureServices")];
    private static readonly Fixed[] AccessWithPerimeter = [Fixed.Of("Enabled"), Fixed.Of("Disabled"), Fixed.Of("SecuredByPerimeter")];
    private static readonly Fixed[] DefaultActions = [Fixed.Of("Allow"), Fixed.Of("Deny")];
    private static readonly Fixed[] FtpsStates = [Fixed.Of("AllAllowed"), Fixed.Of("FtpsOnly"), Fixed.Of("Disabled")];
    private static readonly Fixed[] IdentityTypes = [Fixed.Of("None"), Fixed.Of("SystemAssigned"), Fixed.Of("UserAssigned"), Fixed.Of("SystemAssigned, UserAssigned")];
    private static readonly Fixed[] AdministratorTypes = [Fixed.Of("ActiveDirectory")];
    private static readonly Fixed[] VaultLogCategories = [Fixed.Of("AuditEvent"), Fixed.Of("AzurePolicyEvaluationDetails")];
    private static readonly Fixed[] AuditLogGroups = [Fixed.Of("audit"), Fixed.Of("allLogs")];

    // networkAcls.bypass is a list in one text ("Logging, Metrics"). It is shown only when every part is a known word.
    private static SettingField Bypass(JsonElement row)
    {
        var name = Fixed.Of("networkAcls.bypass");
        var value = row.Field("bypass");
        if (value.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null)
            return SettingField.Missing(name);
        if (value.ValueKind != JsonValueKind.String)
            return SettingField.Unknown(name);
        var parts = value.GetString()!.Split(',').Select(p => Array.FindIndex(BypassWords, w => w.Text.Equals(p.Trim(), StringComparison.OrdinalIgnoreCase))).ToArray();
        return parts.Any(p => p < 0) ? SettingField.Unknown(name) : SettingField.Listed(name, BypassWords, parts);
    }

    private const string Perimeter = "SecuredByPerimeter";

    /// <summary>
    /// Public network access with a firewall that allows by default. Both fields must be known. SecuredByPerimeter is
    /// a known value that is neither a hit nor a no-hit: a network security perimeter decides, and its rules are not
    /// read here, so the rule needs confirmation whatever the firewall of the resource says.
    /// For a key vault two more forms are judged, both from Key Vault's own documentation:
    /// - Public network access is Disabled: not flagged, whatever the firewall fields hold or lack. The documentation
    ///   says that this setting overrides the firewall rules; trusted Microsoft services can still be let through.
    /// - Public network access is Enabled and the row has no firewall setting at all (no default action and neither
    ///   list): the firewall is off by default, so it is probably off. No value was read, so it needs confirmation.
    /// </summary>
    private static SettingResult OpenNetwork(SettingRule rule, JsonElement row, bool vault, params SettingField[] more)
    {
        var network = Word(row, "publicNetworkAccess", AccessWithPerimeter);
        var action = Word(row, "defaultAction", DefaultActions);
        SettingField[] fields = [Shown(Fixed.Of("publicNetworkAccess"), network), Shown(Fixed.Of("networkAcls.defaultAction"), action),
            SettingField.Count(Fixed.Of("networkAcls.ipRules (count)"), Number(row, "ipRuleCount")),
            SettingField.Count(Fixed.Of("networkAcls.virtualNetworkRules (count)"), Number(row, "virtualNetworkRuleCount")), .. more];
        if (network.Is(Perimeter))
            return Result(rule, SettingOutcome.Unconfirmed, fields) with { Note = SettingNote.PerimeterRulesNotRead };
        static bool Gone(JsonElement row, string field) => row.Field(field).ValueKind is JsonValueKind.Undefined or JsonValueKind.Null;
        if (vault && network.Is("Disabled"))
            return Result(rule, SettingOutcome.NoHit, fields) with { Note = SettingNote.PublicAccessOff };
        if (vault && network.Is("Enabled") && action.State == Known.NotReturned && Gone(row, "ipRuleCount") && Gone(row, "virtualNetworkRuleCount"))
            return Result(rule, SettingOutcome.Unconfirmed, fields) with { Note = SettingNote.FirewallNotReturned };
        var outcome = network.State != Known.Yes || action.State != Known.Yes ? SettingOutcome.FieldUnknown
            : network.Is("Enabled") && action.Is("Allow") ? SettingOutcome.Hit : SettingOutcome.NoHit;
        // Said beside Defender's verdict when it has one: Defender also reports on the default action.
        return Result(rule, outcome, fields) with { Note = !vault && network.Is("Disabled") && action.Is("Allow") ? SettingNote.PublicAccessOffDefaultAllows : null };
    }

    private static IEnumerable<SettingResult> StorageResults(JsonElement row) =>
    [
        OnFlag(StorageRules[0], Fixed.Of("supportsHttpsTrafficOnly"), Flag(row, "supportsHttpsTrafficOnly"), hit: false),
        OnFlag(StorageRules[1], Fixed.Of("allowBlobPublicAccess"), Flag(row, "allowBlobPublicAccess"), hit: true),
        OpenNetwork(StorageRules[2], row, false, Bypass(row)),
        OnWord(StorageRules[3], Fixed.Of("minimumTlsVersion"), Word(row, "minimumTlsVersion", StorageTlsVersions), "TLS1_0", "TLS1_1"),
        OnFlag(StorageRules[4], Fixed.Of("allowSharedKeyAccess"), Flag(row, "allowSharedKeyAccess"), hit: true)
    ];

    private static IEnumerable<SettingResult> VaultResults(JsonElement row)
    {
        var purge = Flag(row, "enablePurgeProtection");
        var softDelete = Flag(row, "enableSoftDelete");
        // The policy behind K1 is also not compliant when soft delete is off. So purge protection that is on disagrees
        // with an Unhealthy verdict only when soft delete is known to be on as well.
        var k1 = OnFlag(VaultRules[0], Fixed.Of("enablePurgeProtection"), purge, hit: false);
        // Key Vault doesn't accept false for this field, and purge protection is off by default. A row of this vault
        // (the caller has checked that) that has soft delete as a boolean and no purge protection field at all most
        // likely means it is off. No value was read, so it needs confirmation and is not a hit. A field of another
        // type, or a row without a readable soft delete field, stays unknown.
        if (purge.State == Known.NotReturned && softDelete.State == Known.Yes)
            k1 = k1 with { Outcome = SettingOutcome.Unconfirmed, Note = SettingNote.PurgeProtectionNotReturned, Fields = [.. k1.Fields, Shown(Fixed.Of("enableSoftDelete"), softDelete)] };
        if (k1.Outcome == SettingOutcome.OppositeRead)
            k1 = softDelete is { State: Known.Yes, Flag: true } ? k1 with { Fields = [.. k1.Fields, Shown(Fixed.Of("enableSoftDelete"), softDelete)] }
                : k1 with { Outcome = SettingOutcome.NoHit };
        return
        [
            k1,
            OnFlag(VaultRules[1], Fixed.Of("enableSoftDelete"), softDelete, hit: false),
            OpenNetwork(VaultRules[2], row, true),
            // Who is in the access policies is not read: only how many there are.
            OnFlag(VaultRules[3], Fixed.Of("enableRbacAuthorization"), Flag(row, "enableRbacAuthorization"), hit: false,
                SettingField.Count(Fixed.Of("accessPolicies (count)"), Number(row, "accessPolicyCount")))
        ];
    }

    private static AppKind KindOf(JsonElement? row) => row?.Field("resourceKind") is { ValueKind: JsonValueKind.String } kind
        ? kind.GetString()!.Contains("functionapp", StringComparison.OrdinalIgnoreCase) ? AppKind.Function : AppKind.Web
        : AppKind.NotKnown;

    private static SettingRule[] AppTable(AppKind kind, bool slot) => (kind, slot) switch
    {
        (AppKind.Web, false) => WebRules, (AppKind.Function, false) => FunctionRules,
        (AppKind.Web, true) => WebSlotRules, (AppKind.Function, true) => FunctionSlotRules,
        _ => AppRulesKindNotKnown
    };

    private static SettingResult NotRead(SettingRule rule, Unread why, params SettingField[] fields) =>
        new(rule, SettingOutcome.NotRead) { Why = why.Why, HttpStatus = why.HttpStatus, Code = why.Code, Fields = fields };

    private sealed record Unread(NotCheckedWhy Why, int? HttpStatus = null, ErrorCode? Code = null);

    private static Unread WhyNot(SecurityRead read) => new(read.Problem switch
    {
        ReadProblem.None => NotCheckedWhy.ZeroRows, ReadProblem.PagingIncomplete => NotCheckedWhy.PagingIncomplete,
        ReadProblem.ScopePartial => NotCheckedWhy.ScopePartial, ReadProblem.Denied => NotCheckedWhy.Denied,
        ReadProblem.Timeout => NotCheckedWhy.Timeout, ReadProblem.RowsRejected => NotCheckedWhy.NotThisResource, _ => NotCheckedWhy.Failed
    }, read.HttpStatus, read.Code);

    private static bool Same(JsonElement row, string field, string expected) =>
        row.Field(field) is { ValueKind: JsonValueKind.String } value && value.GetString()!.Equals(expected, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The one row of a query that is the target's, and how far it can be trusted. The order is fixed: first the rows
    /// whose id and type are the expected ones, then the same row read twice counts once, then the rest.
    /// - Row is null when no row is the target's, or when two rows of the target differ: Why says which.
    /// - Gap is set when there is a row and the read was not complete (a page is missing, the scope was limited, a row
    ///   was not an object, or a row of something else came with it). Such a row can show that a rule is met. It can
    ///   never show that a rule is not met, and never disagree with Defender.
    /// - NotUsed is the number of rows that were not used.
    /// </summary>
    private sealed record Picked(JsonElement? Row, int NotUsed, Unread? Why, NotCheckedWhy? Gap);

    private static Picked Pick(SecurityRead? read, string id, string type)
    {
        if (read is null)
            return new(null, 0, new(NotCheckedWhy.Failed), null);
        var own = read.Rows.Where(r => Same(r, "id", id) && Same(r, "type", type)).ToArray();
        var strangers = read.Rows.Count - own.Length;
        // Key: the ID and the type, without regard to case. Compared: every other field of the row, which are the
        // fields the query projects for the rules and nothing else, in one form (see SecurityCheck.Canon): the order
        // of the fields and the case of a word change nothing; true, false, null and a missing field stay apart.
        if (own.Select(Fields).Distinct(StringComparer.Ordinal).Count() > 1)
            return new(null, read.Rows.Count, new(NotCheckedWhy.ConflictingRows), null);
        if (own.Length == 0)
            return new(null, strangers, strangers > 0 ? new(NotCheckedWhy.NotThisResource) : WhyNot(read), null);
        NotCheckedWhy? gap = read.Problem != ReadProblem.None ? WhyNot(read).Why : strangers > 0 ? NotCheckedWhy.NotThisResource : null;
        return new(own[0], strangers, null, gap);
    }

    private static string Fields(JsonElement row) => string.Join(",", row.EnumerateObject().Where(p => p.Name is not ("id" or "type"))
        .OrderBy(p => p.Name, StringComparer.Ordinal).Select(p => p.Name + ":" + SecurityCheck.Canon(p.Value)));

    // What a result is worth when its row comes from a read that was not complete. A value that meets a rule was
    // read, so the hit stays and says what is missing. Everything that rests on the reply being whole (a no-hit, the
    // opposite value, a field that is absent) is not known.
    private static SettingResult Limited(SettingResult result, NotCheckedWhy? gap) => gap is not { } why ? result : result.Outcome switch
    {
        SettingOutcome.Hit => result with { Gap = why },
        SettingOutcome.Unconfirmed when result.Note is not (SettingNote.PurgeProtectionNotReturned or SettingNote.FirewallNotReturned) => result with { Gap = why },
        SettingOutcome.FieldUnknown or SettingOutcome.NotRead => result,
        _ => new(result.Rule, SettingOutcome.NotRead) { Why = why }
    };

    private static IEnumerable<SettingResult> From(Picked picked, IReadOnlyList<SettingRule> rules, Func<JsonElement, IEnumerable<SettingResult>> judge) =>
        picked.Row is { } row ? judge(row).Select(r => Limited(r, picked.Gap)) : rules.Select(r => NotRead(r, picked.Why!));

    /// <summary>
    /// The rows of an ARM list that are whole rows of the parent: the ID is the parent's, the list's segment and one
    /// name and nothing more; the type is the expected one; and whole says the values are there. The same row read
    /// twice counts once. Rows with one ID that differ are not used, none of them. NotUsed counts every row left out.
    /// The key is the ID without regard to case. same gives what is compared: the values the rule reads, in one form.
    /// </summary>
    private static (JsonElement[] Rows, int NotUsed) Children(SecurityRead read, string parent, string segment, string type, Func<JsonElement, bool> whole, Func<JsonElement, string> same)
    {
        var prefix = parent + segment;
        bool Child(JsonElement row) => row.Field("id") is { ValueKind: JsonValueKind.String } id && id.GetString() is { } text &&
            text.Length > prefix.Length && text.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && text.AsSpan(prefix.Length).IndexOfAny('/', '?', '#') < 0;
        var valid = read.Rows.Where(r => Child(r) && Same(r, "type", type) && whole(r)).ToArray();
        var used = valid.GroupBy(r => r.Field("id").GetString()!, StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Select(same).Distinct(StringComparer.Ordinal).Count() == 1).Select(g => g.First()).ToArray();
        // Rows that are the same row twice are not "not used": one of them is.
        var conflicting = valid.GroupBy(r => r.Field("id").GetString()!, StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Select(same).Distinct(StringComparer.Ordinal).Count() > 1).Sum(g => g.Count());
        return (used, read.Rows.Count - valid.Length + conflicting);
    }

    // Key Vault audit logging: a diagnostic setting of this vault with an enabled log that is an audit log.
    private static (SettingResult Result, int NotUsed) AuditLogs(SettingRule rule, SecurityRead? read, string vault)
    {
        if (read is null)
            return (NotRead(rule, new(NotCheckedWhy.Failed)), 0);
        if (read.Rows.Count == 0 && read.Problem != ReadProblem.None)
            return (NotRead(rule, WhyNot(read)), 0);
        var (rows, notUsed) = Children(read, vault, "/providers/microsoft.insights/diagnosticSettings/", DiagnosticSettingType,
            r => r.Field("properties").Field("logs") is { ValueKind: JsonValueKind.Array } logs && logs.EnumerateArray().All(l => l.ValueKind == JsonValueKind.Object),
            // Compared: the logs, each by its category, its group and whether it is enabled, in any order.
            r => string.Join(";", r.Field("properties").Field("logs").EnumerateArray()
                .Select(l => SecurityCheck.Canon(l.Field("category")) + "|" + SecurityCheck.Canon(l.Field("categoryGroup")) + "|" + SecurityCheck.Canon(l.Field("enabled")))
                .Order(StringComparer.Ordinal)));
        var audit = false;
        var unknown = 0;
        foreach (var log in rows.SelectMany(r => r.Field("properties").Field("logs").EnumerateArray()))
        {
            var enabled = Flag(log, "enabled");
            if (enabled is { State: Known.Yes, Flag: false })
                continue;
            var category = Word(log, "category", VaultLogCategories);
            var group = Word(log, "categoryGroup", AuditLogGroups);
            if (enabled.State != Known.Yes || category.State == Known.No || group.State == Known.No ||
                (category.State == Known.NotReturned && group.State == Known.NotReturned))
                unknown++;
            else if (category.Is("AuditEvent") || group.State == Known.Yes)
                audit = true;
        }
        var settings = SettingField.Count(Fixed.Of("diagnostic settings (count)"), rows.Length);
        var found = SettingField.Known(Fixed.Of("enabled audit log"), Fixed.Of("found"));
        var notJudged = SettingField.Count(Fixed.Of("logs that could not be judged (count)"), unknown);
        // The list was not read to the end, or a row of it was not usable. An audit log that was read is shown, and
        // it is not a "no hit": only a list that is whole can be said to hold what the rule looks for, or not to.
        if (read.Problem != ReadProblem.None || notUsed > 0)
            return (NotRead(rule, read.Problem != ReadProblem.None ? WhyNot(read) : new(NotCheckedWhy.NotThisResource), [.. audit ? new[] { found, settings } : [settings], .. unknown > 0 ? new[] { notJudged } : []]), notUsed);
        // An audit log was found and every log of the list could be judged: that is the whole answer.
        if (audit && unknown == 0)
            return (Result(rule, SettingOutcome.NoHit, found), 0);
        // Found, but not fully judged: a log of the same list has no value for "enabled", or a category or group
        // azops does not know. It is said with the number of such logs, and is not a plain "no hit".
        if (audit)
            return (Result(rule, SettingOutcome.FieldUnknown, found, settings, notJudged), 0);
        return (unknown > 0 ? Result(rule, SettingOutcome.FieldUnknown, settings, SettingField.Unknown(Fixed.Of("enabled log categories")), notJudged)
            : Result(rule, SettingOutcome.Hit, settings, SettingField.Known(Fixed.Of("enabled audit log"), Fixed.Of("none"))), 0);
    }

    // An IPv4 address in the one form ARM documents for a firewall rule: four decimal numbers from 0 to 255 with dots
    // between them and nothing else. The number is used to compare; the text is never kept.
    private static uint? Ipv4(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.String)
            return null;
        var parts = value.GetString()!.Split('.');
        if (parts.Length != 4)
            return null;
        uint address = 0;
        foreach (var part in parts)
        {
            if (part.Length is < 1 or > 3 || !part.All(char.IsAsciiDigit))
                return null;
            var number = uint.Parse(part, System.Globalization.CultureInfo.InvariantCulture);
            if (number > 255)
                return null;
            address = address << 8 | number;
        }
        return address;
    }

    // The firewall rules of a SQL server, as numbers. An address is compared with two constants and is never kept.
    private static (SettingField[] Fields, int NotUsed) Firewall(SecurityRead? read, string server)
    {
        if (read is null || read.Problem is not (ReadProblem.None or ReadProblem.PagingIncomplete or ReadProblem.RowsRejected) || (read.Problem != ReadProblem.None && read.Rows.Count == 0))
            return ([SettingField.Unread(Fixed.Of("firewall rules"))], 0);
        var (rows, notUsed) = Children(read, server, "/firewallRules/", FirewallRuleType,
            r => Ipv4(r.Field("properties").Field("startIpAddress")) is { } start && Ipv4(r.Field("properties").Field("endIpAddress")) is { } end && start <= end,
            // Compared: the two addresses, as numbers.
            r => Ipv4(r.Field("properties").Field("startIpAddress")) + "-" + Ipv4(r.Field("properties").Field("endIpAddress")));
        int all = 0, azure = 0, other = 0;
        foreach (var row in rows)
        {
            var start = Ipv4(row.Field("properties").Field("startIpAddress"));
            var end = Ipv4(row.Field("properties").Field("endIpAddress"));
            if (start == uint.MinValue && end == uint.MaxValue)
                all++;
            else if (start == uint.MinValue && end == uint.MinValue)
                azure++;
            else
                other++;
        }
        var fields = new List<SettingField>
        {
            SettingField.Count(Fixed.Of("firewall rules that cover every IPv4 address (count)"), all),
            SettingField.Count(Fixed.Of("firewall rules 0.0.0.0 to 0.0.0.0, which allow Azure services (count)"), azure),
            SettingField.Count(Fixed.Of("other firewall rules (count)"), other)
        };
        // Rows that are not whole rules of this server, and rows that were not objects: counted, never judged.
        if (notUsed + read.BadRows > 0)
            fields.Add(SettingField.Count(Fixed.Of("firewall rules azops can't read (count)"), notUsed + read.BadRows));
        if (read.Problem == ReadProblem.PagingIncomplete)
            fields.Add(SettingField.Known(Fixed.Of("firewall rules list"), Fixed.Of("PagingIncomplete")));
        return ([.. fields], notUsed);
    }

    /// <summary>
    /// Runs the setting checks so that a fault in them costs only them: the evidence of the other sources stays as it
    /// is, and the report says that the settings were not judged.
    /// </summary>
    internal static SecurityEvidence Guarded(SecurityEvidence e, Func<SecurityEvidence, SecurityEvidence> apply)
    {
        try
        {
            return apply(e);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Faulted(e);
        }
    }

    /// <summary>
    /// Judges what was read and puts the results into the evidence. A read that is missing from the dictionary counts
    /// as failed. Nothing here throws on a reply of an unexpected form: such a reply is "not read" or "unknown".
    /// </summary>
    internal static SecurityEvidence Apply(SecurityEvidence e, SettingsPlan plan, IReadOnlyDictionary<SourceKind, SecurityRead> reads)
    {
        var notes = new List<NotCheckedItem>();
        if (plan.Unusable)
            return e with { SettingsSupported = true, SettingNotes = [new(NotCheckedWhat.TypeSettings, NotCheckedWhy.TargetNotRecognized)] };
        SecurityRead? Of(SourceKind source) => reads.GetValueOrDefault(source);
        var failed = SecurityRead.Failure(ReadProblem.Failed);
        var notUsed = new Dictionary<SourceKind, int>();

        // The resource's own row: the one whose id and type are the target's. Any other row is not used.
        var own = Pick(Of(SourceKind.ResourceSettings), plan.TargetId, plan.TargetType);
        notUsed[SourceKind.ResourceSettings] = own.NotUsed;
        var row = own.Row;

        var results = new List<SettingResult>();
        switch (plan.TargetType)
        {
            case StorageType:
                results.AddRange(From(own, StorageRules, StorageResults));
                break;
            case VaultType:
            {
                results.AddRange(From(own, VaultRules[..4], VaultResults));
                var (k5, unused) = AuditLogs(VaultRules[4], Of(SourceKind.DiagnosticSettings), plan.TargetId);
                results.Add(k5);
                notUsed[SourceKind.DiagnosticSettings] = unused;
                break;
            }
            case SiteType or SlotType:
            {
                var slot = plan.TargetType == SlotType;
                var rules = AppTable(KindOf(row), slot);
                results.AddRange(From(own, [rules[0]], r => [OnFlag(rules[0], Fixed.Of("httpsOnly"), Flag(r, "httpsOnly"), hit: false)]));
                var config = Pick(Of(SourceKind.SiteConfig), plan.TargetId + ConfigWeb, slot ? SlotConfigType : SiteConfigType);
                notUsed[SourceKind.SiteConfig] = config.NotUsed;
                results.AddRange(From(config, rules[1..5], c =>
                [
                    // The web site and the SCM (deployment) site have a minimum TLS version each.
                    OnWord(rules[1], Fixed.Of("minTlsVersion"), Word(c, "minTlsVersion", TlsVersions), "1.0", "1.1"),
                    OnWord(rules[2], Fixed.Of("scmMinTlsVersion"), Word(c, "scmMinTlsVersion", TlsVersions), "1.0", "1.1"),
                    OnWord(rules[3], Fixed.Of("ftpsState"), Word(c, "ftpsState", FtpsStates), "AllAllowed"),
                    OnFlag(rules[4], Fixed.Of("remoteDebuggingEnabled"), Computed(c, "remoteDebuggingEnabled"), hit: true)
                ]));
                // A site without an identity has no identity object at all, so a missing type is not read as "None".
                results.AddRange(From(own, [rules[5]], r => [OnWord(rules[5], Fixed.Of("identity.type"), Word(r, "identityType", IdentityTypes), "None")]));
                // No check reads who may reach the app: said every time, so that their absence is not read as "none".
                notes.Add(new(NotCheckedWhat.AccessRestrictions, NotCheckedWhy.NotRead));
                break;
            }
            default:
            {
                // A database is judged by the settings of its server, and Defender's assessments of a database are not
                // those of the server. So for a database no rule has a key: nothing is merged and nothing contradicts.
                var sql = plan.OfDatabase ? DatabaseRules : SqlRules;
                results.AddRange(From(own, sql[..4], r =>
                {
                    var access = Word(r, "publicNetworkAccess", AccessWithPerimeter);
                    var shown = Shown(Fixed.Of("publicNetworkAccess"), access);
                    SettingResult q1;
                    if (access.State != Known.Yes)
                        q1 = Result(sql[0], SettingOutcome.FieldUnknown, shown);
                    else if (access.Is("Enabled"))
                    {
                        // The firewall rules matter only while public access is on. When they were not read, the hit stays and says so.
                        var (fields, unused) = Firewall(Of(SourceKind.SqlFirewallRules), plan.TargetId);
                        notUsed[SourceKind.SqlFirewallRules] = unused;
                        q1 = Result(sql[0], SettingOutcome.Hit, [shown, .. fields]);
                    }
                    else if (access.Is(Perimeter))
                        q1 = Result(sql[0], SettingOutcome.Unconfirmed, shown) with { Note = SettingNote.PerimeterRulesNotRead };
                    else
                        q1 = Result(sql[0], SettingOutcome.OppositeRead, shown);
                    var administrator = Word(r, "administratorType", AdministratorTypes);
                    var sid = Computed(r, "hasAdministratorSid");
                    // Never a hit: an administrator that is not in this row can still exist. Only a full answer is a no-hit.
                    var q3a = Result(sql[1], administrator.State == Known.Yes && sid is { State: Known.Yes, Flag: true } ? SettingOutcome.NoHit : SettingOutcome.FieldUnknown,
                        Shown(Fixed.Of("administrators.administratorType"), administrator),
                        sid is { State: Known.Yes, Flag: true } ? SettingField.Known(Fixed.Of("administrators.sid"), Fixed.Of("present")) : SettingField.Missing(Fixed.Of("administrators.sid")));
                    var q3b = OnFlag(sql[2], Fixed.Of("administrators.azureADOnlyAuthentication"), Flag(r, "azureADOnlyAuthentication"), hit: false);
                    // Entra-only authentication that is on is a no-hit and nothing more: the rule can't contradict Defender.
                    // "None" is a known value that is neither: the server sets no minimum of its own.
                    var q4 = OnWord(sql[3], Fixed.Of("minimalTlsVersion"), Word(r, "minimalTlsVersion", SqlTlsVersions), "1.0", "1.1");
                    if (q4.Fields[0].Value == "None")
                        q4 = q4 with { Outcome = SettingOutcome.Unconfirmed, Note = SettingNote.NoMinimumTlsVersion };
                    return [q1, q3a, q3b with { Outcome = q3b.Outcome == SettingOutcome.OppositeRead ? SettingOutcome.NoHit : q3b.Outcome }, q4];
                }));
                // The firewall rules are counted for the Coverage line also when no rule used them.
                if (!notUsed.ContainsKey(SourceKind.SqlFirewallRules) && Of(SourceKind.SqlFirewallRules) is { } rules)
                    notUsed[SourceKind.SqlFirewallRules] = Firewall(rules, plan.TargetId).NotUsed;
                // Never read: the documented reply of the request has a field for a storage key.
                results.Add(new(sql[4], SettingOutcome.NotRead) { Why = NotCheckedWhy.Withheld });
                if (plan.OfDatabase)
                    notes.Add(new(NotCheckedWhat.DatabaseLevelSettings, NotCheckedWhy.NotRead));
                break;
            }
        }
        IEnumerable<SourceKind> sources = [.. plan.Graph.Select(g => g.Source), .. plan.Arm.Select(a => a.Source)];
        return e with
        {
            Settings = results, SettingsSupported = true, SettingNotes = notes, SettingsOfServer = plan.OfDatabase,
            SettingReads = [.. sources.Select(s => new SettingRead(s, Of(s) ?? failed) { NotUsed = notUsed.GetValueOrDefault(s) })]
        };
    }
}
