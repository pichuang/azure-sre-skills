using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace AzOps;

// The security part of "azops check". It starts after the health report is final, reads on its own budget and its own
// request settings, and its result is attached to the report: it never changes the health conclusion, the status or
// the exit code. Every value it prints is a closed-set member, a number, a time or a SafeText (see TextSafety.cs).

// Closed sets. Each has Unrecognized for a value that is missing or not listed here; such a value is never printed.
// The members are the values that Microsoft Learn documents, with those seen in a read-only lab check added.

[JsonConverter(typeof(JsonStringEnumConverter<AssessmentState>))]
internal enum AssessmentState { Healthy, Unhealthy, NotApplicable, Unrecognized }

/// <summary>Why Defender gave a status. NotGiven is an empty value, which is the usual case.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<AssessmentCause>))]
internal enum AssessmentCause
{
    NotGiven, OffByPolicy, Exempt, Unknown, NoComplianceReport, NonInternetFacingVms, VmHasNoPublicIp, VnetHasNoAppGateways,
    PreparationStepFailed, UnsupportedOperationalState, Unrecognized
}

/// <summary>Informational is an alert severity only. NotRated is a finding whose source gives no severity, such as Azure Policy.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<Severity>))]
internal enum Severity { Critical, High, Medium, Low, Informational, NotRated, Unrecognized }

[JsonConverter(typeof(JsonStringEnumConverter<RiskLevel>))]
internal enum RiskLevel { Critical, High, Medium, Low, None, NotGiven, Unrecognized }

[JsonConverter(typeof(JsonStringEnumConverter<ComplianceState>))]
internal enum ComplianceState { Compliant, NonCompliant, Conflict, Exempt, Unknown, Error, Protected, Unrecognized }

[JsonConverter(typeof(JsonStringEnumConverter<AlertState>))]
internal enum AlertState { Active, InProgress, Resolved, Dismissed, Unrecognized }

[JsonConverter(typeof(JsonStringEnumConverter<PlanTier>))]
internal enum PlanTier { Free, Standard, Unrecognized }

[JsonConverter(typeof(JsonStringEnumConverter<PlanName>))]
internal enum PlanName
{
    VirtualMachines, SqlServers, AppServices, StorageAccounts, SqlServerVirtualMachines, KeyVaults, Arm, Dns,
    OpenSourceRelationalDatabases, CosmosDbs, Containers, KubernetesService, ContainerRegistry, CloudPosture, Api, AI,
    Discovery, FoundationalCspm, Unrecognized
}

[JsonConverter(typeof(JsonStringEnumConverter<PrincipalKind>))]
internal enum PrincipalKind { User, Group, ServicePrincipal, ForeignGroup, Device, Unrecognized }

/// <summary>Error codes of Azure Resource Manager and Resource Graph that the security part names. Any other is Unrecognized.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<ErrorCode>))]
internal enum ErrorCode
{
    AuthorizationFailed, AuthenticationFailed, InvalidAuthenticationToken, InvalidAuthenticationTokenTenant, ExpiredAuthenticationToken,
    LinkedAuthorizationFailed, RequestDisallowedByPolicy, SubscriptionNotFound, ResourceNotFound, ResourceGroupNotFound, NotFound,
    MissingSubscriptionRegistration, NoRegisteredProviderFound, TooManyRequests, RateLimiting, BadRequest, InvalidQuery,
    InternalServerError, ServiceUnavailable, GatewayTimeout, DisallowedOperation, Unrecognized
}

[JsonConverter(typeof(JsonStringEnumConverter<SourceKind>))]
internal enum SourceKind
{
    DefenderPlans, DefenderAssessments, DefenderAlerts, PolicyStates, RoleAssignments,
    /// <summary>The resource's own row in Resource Graph, with the named fields the setting checks read.</summary>
    ResourceSettings,
    /// <summary>The web configuration of an App Service site or slot, as Resource Graph holds it (table appserviceresources).</summary>
    SiteConfig,
    /// <summary>The list of diagnostic settings of a key vault.</summary>
    DiagnosticSettings,
    SqlFirewallRules,
    /// <summary>The network interfaces of a virtual machine, or the one that holds a public IP, by their IDs.</summary>
    NetworkInterfaces,
    /// <summary>What the network interfaces name: virtual networks, public IP addresses and their own NSGs.</summary>
    NetworkRelated,
    /// <summary>The NSGs of the subnets, when the network interfaces did not name them already.</summary>
    SubnetNsgs
}

[JsonConverter(typeof(JsonStringEnumConverter<SourceState>))]
internal enum SourceState
{
    Complete, ZeroRows, PagingIncomplete, ScopePartial, Denied, Timeout, Failed,
    /// <summary>
    /// The read ended, and some rows of the reply were not used: they were not objects, were not whole, or could not
    /// be tied to the resource. What was used is reported; nothing is said about what was not found.
    /// </summary>
    RowsNotUsed
}

[JsonConverter(typeof(JsonStringEnumConverter<SecurityStatus>))]
internal enum SecurityStatus { NotChecked, Partial, Complete }

[JsonConverter(typeof(JsonStringEnumConverter<NotCheckedReason>))]
internal enum NotCheckedReason { ResourceNotConfirmed, Timeout, InternalError }

[JsonConverter(typeof(JsonStringEnumConverter<FindingClass>))]
internal enum FindingClass { ConfirmedRisk, NeedsConfirmation }

[JsonConverter(typeof(JsonStringEnumConverter<FindingKind>))]
internal enum FindingKind { Defender, Setting, Policy }

/// <summary>Where the name of a policy item comes from. Masked: the definition's name is an ID and no display name was read.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<PolicyNameSource>))]
internal enum PolicyNameSource { DisplayName, DefinitionName, Masked }

[JsonConverter(typeof(JsonStringEnumConverter<EvidenceKind>))]
internal enum EvidenceKind
{
    DefenderVerdict, DefenderNote, SettingHit, SettingOpposite, SettingFieldUnknown, PolicyState, SettingUnconfirmed,
    /// <summary>
    /// A setting whose value is the opposite of an Unhealthy verdict, shown beside the verdict and not set against it:
    /// the assessments were not read to the end, so the verdict can't be said to be the only one of the check.
    /// </summary>
    SettingNotCompared,
    /// <summary>
    /// A setting that the check of the same key does not flag, beside an Unhealthy verdict. The rule can't set its
    /// value against the verdict (see SettingRule.CanContradict), so the verdict keeps its severity and its class.
    /// </summary>
    SettingNotFlagged,
    /// <summary>The setting of the same check was not read. The line is under Not checked as well.</summary>
    SettingNotRead
}

/// <summary>Why a setting that was read needs confirmation instead of being a hit or a no-hit.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<SettingNote>))]
internal enum SettingNote
{
    /// <summary>A key vault's row came without enablePurgeProtection. The field can't be false, so it is probably off.</summary>
    PurgeProtectionNotReturned,
    /// <summary>A SQL server's minimalTlsVersion is None: the server sets no minimum of its own.</summary>
    NoMinimumTlsVersion,
    /// <summary>publicNetworkAccess is SecuredByPerimeter: a network security perimeter decides, and its rules were not read.</summary>
    PerimeterRulesNotRead,
    /// <summary>The NSG settings that were read do not decide the flow, or no NSG is at either layer. Each line says which.</summary>
    NsgSettingsNotDecisive,
    /// <summary>An IP configuration is behind a load balancer or an application gateway, whose front end was not read.</summary>
    FrontEndNotRead,
    /// <summary>A storage account has public network access off and a firewall whose default action is Allow.</summary>
    PublicAccessOffDefaultAllows,
    /// <summary>A key vault has public network access off. Trusted Microsoft services can still be let through.</summary>
    PublicAccessOff,
    /// <summary>A key vault's row has public network access on and no firewall setting at all. The firewall is off by default.</summary>
    FirewallNotReturned
}

/// <summary>The kinds of resource a public IP can be on that azops names. NotNamed: any other kind. The resource itself is never named.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<PublicIpHolder>))]
internal enum PublicIpHolder
{
    AzureFirewall, Bastion, LoadBalancer, ApplicationGateway, VirtualNetworkGateway, NatGateway, NotNamed,
    /// <summary>The public IP did not return what it is on. It is not said to be on nothing.</summary>
    NotReturned
}

[JsonConverter(typeof(JsonStringEnumConverter<NotCheckedWhat>))]
internal enum NotCheckedWhat
{
    DefenderPlans, DefenderAssessments, DefenderAlerts, PolicyStates, RoleAssignments, TypeSettings, Setting,
    GroupMembersEligibleAndDenyAssignments, ResourceLevelDefenderPlan,
    /// <summary>For a SQL database: its own firewall rules and auditing settings. The setting checks read its server.</summary>
    DatabaseLevelSettings,
    /// <summary>What the network checks never read, said every time they run.</summary>
    NetworkPathsNotRead,
    /// <summary>For an App Service site or slot: its access restrictions, which no check reads.</summary>
    AccessRestrictions
}

/// <summary>The fixed words for "not checked". They are not interchangeable.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<NotCheckedWhy>))]
internal enum NotCheckedWhy
{
    Denied, ZeroRows, PagingIncomplete, ScopePartial, Timeout, Failed, NotSupported, NotRead, FieldUnknown, Unrecognized,
    /// <summary>Every assessment that came back is NotApplicable, so nothing was assessed.</summary>
    NotApplicable,
    /// <summary>The reply, or some of its rows, could not be tied to the resource that was asked about.</summary>
    NotThisResource,
    /// <summary>The resource ID does not have the form azops places in a request path for its type.</summary>
    TargetNotRecognized,
    /// <summary>The reply held more than one row for the same thing, and they differ.</summary>
    ConflictingRows,
    /// <summary>azops does not send the request: the documented reply of the only one that holds the setting has a field for a secret.</summary>
    Withheld,
    /// <summary>More than one Defender assessment has the key of the check, so none was tied to the setting.</summary>
    AmbiguousAssessment,
    /// <summary>What was read does not decide the check, and nothing that was read meets its condition even in part.</summary>
    NotDecided
}

[JsonConverter(typeof(JsonStringEnumConverter<CheckedNoneKind>))]
internal enum CheckedNoneKind { DefenderNoUnhealthy, PolicyAllCompliant, SettingNoHit }

[JsonConverter(typeof(JsonStringEnumConverter<ScopeLevel>))]
internal enum ScopeLevel { Root, ManagementGroup, Subscription, ResourceGroup, Resource, Elsewhere, Unrecognized }

[JsonConverter(typeof(JsonStringEnumConverter<SettingOutcome>))]
internal enum SettingOutcome
{
    Hit,
    /// <summary>Every field the rule reads has a known value and the condition is not met.</summary>
    NoHit,
    /// <summary>NoHit, and the value read is the plain opposite of what the rule looks for.</summary>
    OppositeRead,
    /// <summary>A field is missing, null or not a value the rule knows.</summary>
    FieldUnknown,
    /// <summary>What the rule reads was not read, or the reply was not about the resource. SettingResult.Why says which.</summary>
    NotRead,
    /// <summary>
    /// What was read points to the condition of the rule without being a value that meets it. SettingResult.Note says
    /// what was read. It is an item that needs confirmation whatever the severity of the rule, never a confirmed risk
    /// on its own.
    /// </summary>
    Unconfirmed
}

internal enum ReadProblem
{
    None, PagingIncomplete, ScopePartial, Denied, Timeout, Failed,
    /// <summary>The read ended, and the reply held rows that were not objects. They are counted in BadRows and are not in Rows.</summary>
    RowsRejected
}

/// <summary>What one security read returned. Rows are what was read before a problem, if any.</summary>
internal sealed record SecurityRead(IReadOnlyList<JsonElement> Rows, int Pages, ReadProblem Problem)
{
    /// <summary>Rows of the reply that were not objects. They are in no number but this one.</summary>
    public int BadRows { get; init; }
    public int? HttpStatus { get; init; }
    public ErrorCode? Code { get; init; }
    public static SecurityRead Failure(ReadProblem problem) => new([], 0, problem);
}

/// <summary>The time left for security reads, and the two ways they stop: the budget and Ctrl-C.</summary>
internal sealed record SecurityBudget(CancellationToken Token, Func<TimeSpan> Remaining, CancellationToken UserCancel);

/// <summary>
/// The reads of the security part. They have their own request settings and request limit, return what they read with
/// a statement of how complete it is, and throw only when the user cancels.
/// </summary>
internal interface ISecurityReader
{
    Task<SecurityRead> GraphAsync(KqlQuery query, string[] subscriptions, SecurityBudget budget);
    Task<SecurityRead> ArmListAsync(ArmRead request, SecurityBudget budget);
    /// <summary>One object, asked for once, or null when it was not read. It never decides how complete a source is.</summary>
    Task<JsonElement?> ArmObjectAsync(ArmRead request, SecurityBudget budget);
    /// <summary>
    /// One list for the setting checks. Of each row only the fields named in keep are kept (see TextSafety.Keep);
    /// everything else in the reply is dropped before this method returns.
    /// </summary>
    Task<SecurityRead> ArmFieldsAsync(ArmRead request, IReadOnlyList<string> keep, SecurityBudget budget);
}

/// <summary>
/// One setting check, from the table in the program. AssessmentKey is the name of the Defender assessment resource for
/// the same check, once that was confirmed; without it the check is never merged with a Defender assessment.
/// </summary>
[JsonConverter(typeof(SettingRuleJson))]
internal sealed record SettingRule(string Id, string Name, Severity Severity, string? AssessmentKey, bool CanContradict)
{
    /// <summary>The fields the check reads, as they are named in the report.</summary>
    public IReadOnlyList<string> Reads { get; init; } = [];
    /// <summary>The official document that describes the fields and their defaults.</summary>
    public string Doc { get; init; } = "";
    /// <summary>How to look at the setting by hand. Printed when azops did not read it.</summary>
    public string Confirm { get; init; } = "";
}

internal sealed class SettingRuleJson : JsonConverter<SettingRule>
{
    public override SettingRule Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) => throw new NotSupportedException();
    public override void Write(Utf8JsonWriter writer, SettingRule value, JsonSerializerOptions options)
    {
        writer.WriteStartObject();
        writer.WriteString("id", value.Id);
        writer.WriteString("name", value.Name);
        writer.WriteEndObject();
    }
}

/// <summary>
/// One field a setting check read, as it is printed. Both texts come from the program: the name is a constant, and
/// the value is a boolean, a number, a value of the rule's closed set, or one of the fixed words below. A value that
/// Azure sent is never copied into one.
/// </summary>
internal sealed class SettingField
{
    public const string NotReturned = "NotReturned";
    public const string Unrecognized = "Unrecognized";
    public const string NotChecked = "NotChecked";
    public string Field { get; }
    public string Value { get; }
    private SettingField(string field, string value) => (Field, Value) = (field, value);
    public static SettingField Flag(Fixed field, bool value) => new(field.Text, value ? "true" : "false");
    public static SettingField Count(Fixed field, int? value) => new(field.Text, value is { } n ? n.ToString(System.Globalization.CultureInfo.InvariantCulture) : NotReturned);
    /// <summary>A fixed word of the program.</summary>
    public static SettingField Known(Fixed field, Fixed value) => new(field.Text, value.Text);
    /// <summary>Words of a closed set of the program, given by their places in it.</summary>
    public static SettingField Listed(Fixed field, Fixed[] words, params int[] places) => new(field.Text, string.Join(", ", places.Select(p => words[p].Text)));
    public static SettingField Missing(Fixed field) => new(field.Text, NotReturned);
    public static SettingField Unknown(Fixed field) => new(field.Text, Unrecognized);
    public static SettingField Unread(Fixed field) => new(field.Text, NotChecked);
    /// <summary>A name and a value put together from fixed words, numbers and cleaned names. A hole takes nothing else (see SafeLine).</summary>
    public static SettingField Built(SafeLine field, SafeLine value) => new(field.Build(), value.Build());

    // An entry: a line about one IP configuration of a network interface and one set of ports, or about one network
    // interface. In the text, entries that say the same about the same ports are one line with their number; the JSON
    // has each one. Group is the ports; Owner is the network interface and is only counted, never printed. Kind is
    // what the entry says (allowed, needs confirmation, ...): what the text leaves out is counted for each kind.
    internal bool Unit { get; private init; }
    internal string? Group { get; private init; }
    internal string? Owner { get; private init; }
    internal string Kind { get; private init; } = "";
    /// <summary>Marks the line as an entry that can be put together with others like it.</summary>
    internal SettingField AsUnit(Fixed group, string owner, Fixed kind) => new(Field, Value) { Unit = true, Group = group.Text, Owner = owner, Kind = kind.Text };
    /// <summary>Marks the line as an entry that always stays a line of its own.</summary>
    internal SettingField AsUnit(Fixed kind) => new(Field, Value) { Unit = true, Kind = kind.Text };

    /// <summary>
    /// The fields as the text prints them. Entries that say the same about the same ports become one line with the
    /// number of IP configurations and of network interfaces; at most `most` such lines are printed. For each kind of
    /// entry that is not all printed, one more field says how many entries of that kind are left out and how many
    /// there are. Every other field is printed as it is.
    /// </summary>
    internal static IEnumerable<(string Field, string Value)> ForText(IReadOnlyList<SettingField> fields, int most)
    {
        var units = fields.Where(f => f.Unit).ToArray();
        var lines = units.Select((f, i) => (Field: f, Key: f.Group is null ? $"{i}" : $"{f.Group}\n{f.Value}")).GroupBy(x => x.Key, StringComparer.Ordinal).Select(g =>
        {
            var (first, count, owners) = (g.First().Field, g.Count(), g.Select(x => x.Field.Owner).Distinct(StringComparer.Ordinal).Count());
            return (Field: count == 1 ? first.Field : FormattableString.Invariant($"{count} IP configurations on {owners} network interface{(owners == 1 ? "" : "s")}, {first.Group}"),
                first.Value, first.Kind, Entries: count);
        }).ToArray();
        var done = false;
        foreach (var field in fields)
        {
            if (!field.Unit)
                yield return (field.Field, field.Value);
            else if (!done)
            {
                done = true;
                foreach (var line in lines.Take(most))
                    yield return (line.Field, line.Value);
                foreach (var kind in lines.Skip(most).GroupBy(l => l.Kind, StringComparer.Ordinal))
                    yield return ($"not listed in the text: {kind.Key} (entries not listed of all)",
                        FormattableString.Invariant($"{kind.Sum(l => l.Entries)} of {lines.Where(l => l.Kind == kind.Key).Sum(l => l.Entries)}"));
            }
        }
    }
}

internal sealed record SettingResult(SettingRule Rule, SettingOutcome Outcome)
{
    public IReadOnlyList<SettingField> Fields { get; init; } = [];
    /// <summary>For NotRead: why.</summary>
    public NotCheckedWhy? Why { get; init; }
    /// <summary>For Unconfirmed: what was read.</summary>
    public SettingNote? Note { get; init; }
    /// <summary>
    /// For a Hit or an Unconfirmed value: the read it comes from was not complete, and why. The value was read; what
    /// the rest of the reply would have held is not known.
    /// </summary>
    public NotCheckedWhy? Gap { get; init; }
    public int? HttpStatus { get; init; }
    public ErrorCode? Code { get; init; }
    /// <summary>For a public IP that is not on a network interface: the kind of resource it is on.</summary>
    public PublicIpHolder? AttachedTo { get; init; }
}

/// <summary>
/// One read made for the setting checks, and what it returned. NotUsed is the number of its rows that were not used:
/// rows of another resource, rows that are not whole, and rows with the same ID that differ.
/// </summary>
internal sealed record SettingRead(SourceKind Source, SecurityRead Read)
{
    public int NotUsed { get; init; }
}

internal sealed record SecurityEvidence(string Id, string? Type, DateTimeOffset Now, TimeSpan AlertWindow, DateTimeOffset ReadAt,
    SecurityRead Plans, SecurityRead Assessments, SecurityRead Alerts, SecurityRead Policy, SecurityRead Roles)
{
    /// <summary>Results of the setting checks, from SecurityRules.</summary>
    public IReadOnlyList<SettingResult> Settings { get; init; } = [];
    /// <summary>The reads made for the setting checks, in the order of the report. Empty for a type without setting checks.</summary>
    public IReadOnlyList<SettingRead> SettingReads { get; init; } = [];
    /// <summary>The resource type has setting checks. Without them the report says that the type has none.</summary>
    public bool SettingsSupported { get; init; }
    /// <summary>The settings that were read are those of the logical server of the SQL database that was asked about.</summary>
    public bool SettingsOfServer { get; init; }
    /// <summary>What the setting checks could not judge and that belongs to no single rule.</summary>
    public IReadOnlyList<NotCheckedItem> SettingNotes { get; init; } = [];
    /// <summary>Display names of policy definitions that were read, by the definition's ID in lowercase.</summary>
    public IReadOnlyDictionary<string, SafeText> PolicyNames { get; init; } = new Dictionary<string, SafeText>();
    /// <summary>Definitions with a masked name whose display name was not asked for, because the limit was reached.</summary>
    public int PolicyNamesNotAsked { get; init; }
}

/// <summary>Rows is the number of rows that were used. NotUsed is the number of rows of the reply that were not.</summary>
internal sealed record SourceReport(SourceKind Source, SourceState State, int Rows, int Pages, DateTimeOffset ReadAt)
{
    public int NotUsed { get; init; }
    public int? HttpStatus { get; init; }
    public ErrorCode? Code { get; init; }
}

internal sealed record EvidenceLine(EvidenceKind Kind)
{
    public AssessmentState? State { get; init; }
    public AssessmentCause? Cause { get; init; }
    public Severity? Severity { get; init; }
    public RiskLevel? Risk { get; init; }
    public DateTimeOffset? StatusChanged { get; init; }
    public DateTimeOffset? FirstEvaluated { get; init; }
    public DateTimeOffset? ReadAt { get; init; }
    public SettingRule? Rule { get; init; }
    public IReadOnlyList<SettingField>? Fields { get; init; }
    public SettingNote? Note { get; init; }
    public NotCheckedWhy? Gap { get; init; }
    /// <summary>SettingNotCompared only: why the assessments are not known to be whole.</summary>
    public NotCheckedWhy? DefenderGap { get; init; }
    /// <summary>The name Defender gives the assessment, on a line of an item that is named after a setting check.</summary>
    public SafeText? Name { get; init; }
    public ComplianceState? Compliance { get; init; }
    public SafeText? Assignment { get; init; }
    public DateTimeOffset? EvaluatedAt { get; init; }
}

internal sealed record Finding(FindingClass Class, Severity Severity, FindingKind Kind)
{
    public int Number { get; init; }
    public bool Listed { get; init; }
    /// <summary>The item holds a setting that was read this time and met a rule's condition. Such items are always listed.</summary>
    public bool SettingHit { get; init; }
    public SafeText? Name { get; init; }
    /// <summary>Policy items only: what Name is.</summary>
    public PolicyNameSource? NameSource { get; init; }
    public SettingRule? Rule { get; init; }
    public RiskLevel Risk { get; init; } = RiskLevel.NotGiven;
    public IReadOnlyList<EvidenceLine> Evidence { get; init; } = [];
    /// <summary>A Defender verdict and a setting read this time disagree, so the item needs confirmation.</summary>
    public bool Contradiction { get; init; }
    /// <summary>A Defender assessment and a policy state name the same policy definition. They stay two items.</summary>
    public bool SameDefinitionElsewhere { get; init; }
    /// <summary>A setting check and a Defender assessment have the same name, and it is not confirmed that they are the same check.</summary>
    public bool SameNameUnconfirmed { get; init; }
    [JsonIgnore] public DateTimeOffset? Changed { get; init; }
    /// <summary>A line under "Checked, none found" or "Not checked" points to this item by its number, so it is always listed.</summary>
    [JsonIgnore] public bool Pinned { get; init; }
    /// <summary>Tells the items of Defender apart until they have their numbers.</summary>
    [JsonIgnore] public int Tag { get; init; }
}

internal sealed record NotListed(FindingKind Kind, Severity Severity, int Count);
internal sealed record SecurityCounts(int ConfirmedRisk, int NeedsConfirmation, int Listed, IReadOnlyList<NotListed> NotListed)
{
    public int NotListedTotal => NotListed.Sum(n => n.Count);
}
internal sealed record AssessmentCounts(int Total, int Healthy, int Unhealthy, int NotApplicable, int Unrecognized);
internal sealed record PolicyCounts(int Total, int Compliant, int NonCompliant, int Conflict, int Exempt, int Unknown, int Error, int Protected, int Unrecognized);
internal sealed record AlertItem(SafeText Name, Severity Severity, AlertState State, DateTimeOffset? Started)
{
    /// <summary>
    /// Above 0 when the reply held this alert ID more than once with another name, severity, status or start time: the
    /// number of different records. The alert is counted once and shown by the record that is still active and most severe,
    /// or by the most severe record when none is still active.
    /// </summary>
    public int ConflictingRecords { get; init; }
}
internal sealed record PlanSummary(int Standard, int Free, int Unrecognized)
{
    public PlanName? ResourcePlan { get; init; }
    public PlanTier? ResourcePlanTier { get; init; }
}
internal sealed record CheckedNone(CheckedNoneKind Kind)
{
    public int Total { get; init; }
    public int Healthy { get; init; }
    public int NotApplicable { get; init; }
    public SettingRule? Rule { get; init; }
    public IReadOnlyList<SettingField>? Fields { get; init; }
    public SettingNote? Note { get; init; }
    /// <summary>The number of the item that holds Defender's Unhealthy verdict for the same check, when there is one.</summary>
    public int? DefenderItem { get; init; }
}
internal sealed record NotCheckedItem(NotCheckedWhat What, NotCheckedWhy Why)
{
    public int? Count { get; init; }
    public int? HttpStatus { get; init; }
    public ErrorCode? Code { get; init; }
    public SettingRule? Rule { get; init; }
    public IReadOnlyList<SettingField>? Fields { get; init; }
    /// <summary>The number of the item that holds Defender's Unhealthy verdict for the same check, when there is one.</summary>
    public int? DefenderItem { get; init; }
    /// <summary>For a public IP that is not on a network interface: the kind of resource it is on.</summary>
    public PublicIpHolder? AttachedTo { get; init; }
}
internal sealed record RoleSummary(int Total, int Root, int ManagementGroup, int Subscription, int ResourceGroup, int Resource, int ScopeUnrecognized,
    int Users, int Groups, int ServicePrincipals, int OtherPrincipals, int PrincipalUnrecognized,
    int Owner, int Contributor, int UserAccessAdministrator, int RoleBasedAccessControlAdministrator)
{
    /// <summary>Rows without a role definition ID that can be read. They are in none of the four numbers of built-in roles.</summary>
    public int RoleNotIdentified { get; init; }
    /// <summary>
    /// Rows of the reply whose scope is surely not this resource or above it. Like the rows of ScopeUnrecognized, they
    /// are in no other number of this record: Total, the levels, the principal types and the roles are of the rows
    /// that apply to the resource.
    /// </summary>
    public int ScopeElsewhere { get; init; }
    /// <summary>Rows that share an assignment ID and differ in scope, role or principal. None of them is in any other number.</summary>
    public int Conflicting { get; init; }
    /// <summary>Rows whose ID or type is not that of a role assignment at the scope the row gives. In no other number.</summary>
    public int IdMismatch { get; init; }
    /// <summary>Rows of the reply that were not objects. In no other number.</summary>
    public int NotObjects { get; init; }
    /// <summary>
    /// True only when the list was read to the end and every row of it was used. When false, the numbers are of the
    /// rows that could be used and none of them, a 0 included, is known to be whole.
    /// </summary>
    public bool CountsComplete { get; init; }
}

internal sealed record SecurityReport(SecurityStatus Status)
{
    public NotCheckedReason? Reason { get; init; }
    public DateTimeOffset? ReadAt { get; init; }
    public TimeSpan? AlertWindow { get; init; }
    public IReadOnlyList<SourceReport> Sources { get; init; } = [];
    public PlanSummary? Plans { get; init; }
    public AssessmentCounts? Assessments { get; init; }
    public PolicyCounts? Policy { get; init; }
    public IReadOnlyList<AlertItem> Alerts { get; init; } = [];
    public int AlertsWithoutTime { get; init; }
    /// <summary>Setting checks of the resource type that are listed under Not checked. The first line gives it.</summary>
    public int SettingsNotChecked { get; init; }
    public IReadOnlyList<Finding> Findings { get; init; } = [];
    public SecurityCounts Counts { get; init; } = new(0, 0, 0, []);
    public IReadOnlyList<CheckedNone> CheckedNoneFound { get; init; } = [];
    public IReadOnlyList<NotCheckedItem> NotChecked { get; init; } = [];
    public RoleSummary? RoleAssignments { get; init; }
    /// <summary>Policy definitions with a masked name that were left without a display name because of the limit on such requests.</summary>
    public int PolicyDisplayNamesNotAsked { get; init; }
    /// <summary>The setting checks read the logical server of the SQL database that was asked about.</summary>
    public bool SettingsOfServer { get; init; }

    public static SecurityReport Skipped(NotCheckedReason reason) => new(SecurityStatus.NotChecked) { Reason = reason };
}

internal static partial class SecurityCheck
{
    /// <summary>The longest the security reads may take, counted from the moment the health report is final.</summary>
    public static readonly TimeSpan Budget = TimeSpan.FromSeconds(30);
    /// <summary>With less than this left of the command's time limit, no security request is sent.</summary>
    public static readonly TimeSpan MinimumLeft = TimeSpan.FromSeconds(5);
    /// <summary>Items without a setting that was read this time: at most this many are listed in the text report.</summary>
    public const int ListLimit = 5;
    /// <summary>Display names of policy definitions: at most this many are asked for, one request each.</summary>
    public const int NameLimit = 5;
    internal const string RoleApiVersion = "2022-04-01";
    internal const string PolicyDefinitionApiVersion = "2023-04-01";

    // Built-in role definition IDs. They are the same in every tenant.
    private const string OwnerRole = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
    private const string ContributorRole = "b24988ac-6180-42a0-ab88-20f7382dd24c";
    private const string UserAccessAdministratorRole = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9";
    private const string RbacAdministratorRole = "f58310d9-a9f6-439a-9e8d-f62e7b41a168";

    /// <summary>
    /// Runs after the health report is final. Whatever happens here becomes a status of the security part: only a
    /// cancel by the user leaves this method as an exception.
    /// </summary>
    public static async Task<SecurityReport?> RunAsync(TriageContext context, string id, string? type, bool resourceConfirmed, TimeSpan alertWindow)
    {
        if (context.Azure.Security is not { } reader)
            return null;
        if (!resourceConfirmed)
            return SecurityReport.Skipped(NotCheckedReason.ResourceNotConfirmed);
        try
        {
            var left = context.TimeLeft();
            if (left < MinimumLeft)
                return SecurityReport.Skipped(NotCheckedReason.Timeout);
            var allowed = left < Budget ? left : Budget;
            using var source = CancellationTokenSource.CreateLinkedTokenSource(context.Deadline, context.UserCancel);
            var end = context.Elapsed() + allowed;
            context.StartSecurityBudget(source, allowed);
            var budget = new SecurityBudget(source.Token, () => end - context.Elapsed(), context.UserCancel);
            string[] scope = [id.Split('/')[2]];
            var lower = Kql.Str(id.ToLowerInvariant());
            var plans = reader.GraphAsync(Kql.Load("check-sec-pricings"), scope, budget);
            var assessments = reader.GraphAsync(Kql.Load("check-sec-assessments", ("id", lower)), scope, budget);
            var alerts = reader.GraphAsync(Kql.Load("check-sec-alerts", ("id", lower),
                ("start", Kql.Time(context.Now - alertWindow)), ("end", Kql.Time(context.Now))), scope, budget);
            var policy = reader.GraphAsync(Kql.Load("check-sec-policy", ("id", lower)), scope, budget);
            var roles = reader.ArmListAsync(ArmRead.Get(
                $"{id}/providers/Microsoft.Authorization/roleAssignments?api-version={RoleApiVersion}&$filter=atScope()"), budget);
            // The setting checks of the resource type, when it has any: the queries and the lists of the plan. A fault
            // in planning or starting them, or in any one of them, costs only the setting checks.
            var settings = SecurityRules.Begin(id, type, reader, budget);
            await Task.WhenAll([plans, assessments, alerts, policy, roles, .. settings.Pending]);
            // The sources are final here. The names are read after them, in the time that is left, and change none of
            // them. Only rows that name this resource are looked at: a row of another resource asks for no name.
            var (names, notAsked) = await PolicyNamesAsync(reader, OfResource((await policy).Rows, id), budget);
            var evidence = new SecurityEvidence(id, type, context.Now, alertWindow, context.Clock(), await plans, await assessments, await alerts, await policy, await roles)
            {
                PolicyNames = names, PolicyNamesNotAsked = notAsked
            };
            return Evaluate(await SecurityRules.FinishAsync(evidence, settings));
        }
        catch (OperationCanceledException) when (context.UserCancel.IsCancellationRequested)
        {
            throw;
        }
        // Nothing the security part does may end the command or change the health report that is already final.
        catch (Exception)
        {
            return SecurityReport.Skipped(NotCheckedReason.InternalError);
        }
    }

    private static bool IsMasked(SafeText name) => name.Value.Length == 0 || name.Value.Contains(TextSafety.Masked, StringComparison.Ordinal);

    /// <summary>
    /// The display names of policy definitions whose own name is masked (a built-in definition is named by a GUID).
    /// Only for states that are not compliant, the newest first, one GET per definition and at most NameLimit of them,
    /// each sent once. Resource Graph has no built-in definition, so the name can't come with the policy states.
    /// A name that is not read is simply missing: the item then says so.
    /// </summary>
    private static async Task<(IReadOnlyDictionary<string, SafeText> Names, int NotAsked)> PolicyNamesAsync(ISecurityReader reader, IReadOnlyList<JsonElement> rows, SecurityBudget budget)
    {
        var names = new Dictionary<string, SafeText>(StringComparer.Ordinal);
        var all = rows.Where(r => TextSafety.Closed<ComplianceState>(r, "complianceState") == ComplianceState.NonCompliant &&
                IsMasked(TextSafety.Name(r, "definitionName")) && AzureOperations.IsPolicyDefinitionId(Lower(r, "definitionId")))
            .OrderByDescending(r => TextSafety.Time(TextSafety.Text(r, "evaluatedAt")) ?? DateTimeOffset.MinValue)
            .Select(r => Lower(r, "definitionId")).Distinct(StringComparer.Ordinal).ToArray();
        var ids = all.Take(NameLimit).ToArray();
        // What is over the limit is counted, and the report says so.
        var notAsked = all.Length - ids.Length;
        if (ids.Length == 0 || budget.Remaining() < MinimumLeft || budget.Token.IsCancellationRequested)
            return (names, notAsked);
        var reads = ids.Select(async id =>
        {
            try
            {
                var body = await reader.ArmObjectAsync(ArmRead.Get($"{id}?api-version={PolicyDefinitionApiVersion}"), budget);
                return body is { } found ? DefinitionName(found, id) : null;
            }
            catch (OperationCanceledException) when (budget.UserCancel.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                return null;
            }
        }).ToArray();
        await Task.WhenAll(reads);
        for (var i = 0; i < ids.Length; i++)
            if (await reads[i] is { } name && !IsMasked(name))
                names[ids[i]] = name;
        return (names, notAsked);
    }

    /// <summary>
    /// The display name in the reply to a GET of one policy definition, or null. The reply is used only when it is the
    /// definition that was asked for: its id is a policy definition ID and is the requested one (case is ignored), its
    /// type is the policy definition type, and properties.displayName is a string. Anything else gives no name.
    /// </summary>
    internal static SafeText? DefinitionName(JsonElement reply, string requestedId)
    {
        if (reply.ValueKind != JsonValueKind.Object ||
            !reply.TryGetProperty("id", out var id) || id.ValueKind != JsonValueKind.String ||
            !reply.TryGetProperty("type", out var type) || type.ValueKind != JsonValueKind.String ||
            !reply.TryGetProperty("properties", out var properties) || properties.ValueKind != JsonValueKind.Object ||
            !properties.TryGetProperty("displayName", out var name) || name.ValueKind != JsonValueKind.String)
            return null;
        var replyId = id.GetString()!;
        if (!AzureOperations.IsPolicyDefinitionId(replyId) || !replyId.Equals(requestedId, StringComparison.OrdinalIgnoreCase) ||
            !type.GetString()!.Equals(PolicyDefinitionType, StringComparison.OrdinalIgnoreCase))
            return null;
        return TextSafety.Name(properties, "displayName");
    }

    private const string PolicyDefinitionType = "Microsoft.Authorization/policyDefinitions";

    private sealed record Assessment(string RowId, string Key, SafeText Name, AssessmentState State, AssessmentCause Cause, Severity Severity,
        RiskLevel Risk, DateTimeOffset? Changed, DateTimeOffset? First, string DefinitionId);

    private sealed record PolicyRow(string AssignmentId, string DefinitionId, string ReferenceId, ComplianceState State,
        DateTimeOffset? At, SafeText Assignment, SafeText Definition);

    private static string Lower(JsonElement row, string field) => (TextSafety.Text(row, field) ?? "").ToLowerInvariant();

    /// <summary>
    /// The state of a source. notUsed is the number of rows of the reply that were not used, the rows that were not
    /// objects included: while there is any, the source is not Complete and is not "no data" either.
    /// </summary>
    private static SourceReport Source(SourceKind kind, SecurityRead read, DateTimeOffset at, int? notUsed = null)
    {
        var unused = notUsed ?? read.BadRows;
        var state = read.Problem switch
        {
            ReadProblem.None or ReadProblem.RowsRejected when unused > 0 => SourceState.RowsNotUsed,
            // A list of firewall rules or diagnostic settings that was read and is empty is an answer, not a lack of data.
            ReadProblem.None => read.Rows.Count == 0 && kind is not (SourceKind.SqlFirewallRules or SourceKind.DiagnosticSettings) ? SourceState.ZeroRows : SourceState.Complete,
            ReadProblem.RowsRejected => SourceState.RowsNotUsed,
            ReadProblem.PagingIncomplete => SourceState.PagingIncomplete,
            ReadProblem.ScopePartial => SourceState.ScopePartial,
            ReadProblem.Denied => SourceState.Denied,
            ReadProblem.Timeout => SourceState.Timeout,
            _ => SourceState.Failed
        };
        // The rows that were used: what is in Rows, less those of them that were not used.
        var used = Math.Max(0, read.Rows.Count - Math.Max(0, unused - read.BadRows));
        return new(kind, state, used, read.Pages, at) { HttpStatus = read.HttpStatus, Code = read.Code, NotUsed = unused };
    }

    internal static NotCheckedWhy Why(SourceState state) => state switch
    {
        SourceState.RowsNotUsed => NotCheckedWhy.NotThisResource,
        SourceState.ZeroRows => NotCheckedWhy.ZeroRows,
        SourceState.PagingIncomplete => NotCheckedWhy.PagingIncomplete,
        SourceState.ScopePartial => NotCheckedWhy.ScopePartial,
        SourceState.Denied => NotCheckedWhy.Denied,
        SourceState.Timeout => NotCheckedWhy.Timeout,
        _ => NotCheckedWhy.Failed
    };

    private static int Rank(Severity severity) => severity switch
    {
        Severity.Critical => 0, Severity.High => 1, Severity.Medium => 2, Severity.Low => 3, _ => 4
    };

    private static int Rank(RiskLevel risk) => risk switch
    {
        RiskLevel.Critical => 0, RiskLevel.High => 1, RiskLevel.Medium => 2, RiskLevel.Low => 3, _ => 4
    };

    // Only the severity decides the class. A contradiction is the one exception, and it only lowers.
    private static FindingClass Class(Severity severity, bool contradiction) =>
        !contradiction && severity is Severity.Critical or Severity.High ? FindingClass.ConfirmedRisk : FindingClass.NeedsConfirmation;

    private static Severity Higher(Severity a, Severity b) => Rank(a) <= Rank(b) ? a : b;

    /// <summary>
    /// A value in one form, to compare two copies of it: the names of an object in order, text without its case (every
    /// text that is compared is an ID, a type or a word of a closed list), and true, false and null as themselves. A
    /// field that is missing is not in the form, so it differs from one that is null.
    /// </summary>
    internal static string Canon(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Object => "{" + string.Join(",", value.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal)
            .Select(p => JsonSerializer.Serialize(p.Name) + ":" + Canon(p.Value))) + "}",
        JsonValueKind.Array => "[" + string.Join(",", value.EnumerateArray().Select(Canon)) + "]",
        JsonValueKind.String => JsonSerializer.Serialize(value.GetString()!.ToLowerInvariant()),
        JsonValueKind.Number => value.GetRawText(),
        JsonValueKind.Undefined => "missing",
        _ => value.ValueKind.ToString()
    };

    /// <summary>
    /// Rows grouped by ID without regard to case, in the order they came. Each kind of row has its own rule for what a
    /// group means (see Evaluate); this only groups. A row without an ID is a group of its own and is never merged.
    /// </summary>
    internal static List<List<T>> ById<T>(IEnumerable<T> rows, Func<T, string?> id)
    {
        var groups = new List<List<T>>();
        var at = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in rows)
            if (id(row) is { Length: > 0 } key && at.TryGetValue(key, out var index))
                groups[index].Add(row);
            else
            {
                if (id(row) is { Length: > 0 } first)
                    at[first] = groups.Count;
                groups.Add([row]);
            }
        return groups;
    }

    private const string RoleAssignmentType = "Microsoft.Authorization/roleAssignments";

    /// <summary>
    /// True when the ID and the type of a row are those of a role assignment made at the scope the row gives: the
    /// scope, the provider's segment, and one name.
    /// </summary>
    internal static bool IsAssignmentAt(JsonElement row, string scope)
    {
        var prefix = scope.TrimEnd('/') + "/providers/" + RoleAssignmentType + "/";
        return string.Equals(TextSafety.Text(row, "type"), RoleAssignmentType, StringComparison.OrdinalIgnoreCase) &&
            TextSafety.Text(row, "id") is { } id && id.Length > prefix.Length && id.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
            id.AsSpan(prefix.Length).IndexOfAny('/', '?', '#') < 0;
    }

    /// <summary>
    /// The rows that name the resource. This is the first thing done with the rows of a source that is asked about one
    /// resource: before duplicates are dropped, before anything is counted, and before a request is made from a row.
    /// </summary>
    internal static JsonElement[] OfResource(IEnumerable<JsonElement> rows, string id) =>
        rows.Where(r => string.Equals(TextSafety.Text(r, "resourceId"), id, StringComparison.OrdinalIgnoreCase)).ToArray();

    internal static SecurityReport Evaluate(SecurityEvidence e)
    {
        // A row of the three sources that are asked about one resource is used only when it names that resource. The
        // query already filters on it; the row is checked again here, first of all, because a reply is not trusted to
        // be what was asked for. Rows that fail are in no number and no item: they are counted, the source is then not
        // Complete, and it can't be said to hold nothing.
        (JsonElement[] Mine, int Others) Own(SecurityRead read)
        {
            var mine = OfResource(read.Rows, e.Id);
            return (mine, read.Rows.Count - mine.Length + read.BadRows);
        }
        var (assessmentOwn, assessmentOthers) = Own(e.Assessments);
        var (alertOwn, alertOthers) = Own(e.Alerts);
        var (policyOwn, policyOthers) = Own(e.Policy);

        // Defender plan settings. Key: the ID. Compared: the plan and the tier. The same twice is one row; two rows
        // that differ are a conflict: neither is counted, and the source is not Complete.
        var planRead = new List<(PlanName Plan, PlanTier Tier)>();
        var planConflicts = 0;
        foreach (var group in ById(e.Plans.Rows, r => TextSafety.Text(r, "id")))
        {
            var read = group.Select(r => (Plan: TextSafety.Closed<PlanName>(r, "plan"), Tier: TextSafety.Closed<PlanTier>(r, "tier"))).ToArray();
            if (read.Distinct().Count() == 1)
                planRead.Add(read[0]);
            else
                planConflicts += group.Count;
        }

        // Role assignments. A row is used only when its ID and type are those of an assignment at the scope it gives.
        // Key: the assignment ID. Compared: the scope, the role, the principal and its type; a description or a time
        // that differs changes nothing. The same twice is one assignment. Rows that differ are a conflict: none is in
        // a number, and the source is not Complete. The principal ID is only compared; it is never kept or printed.
        var roleRead = new List<(ScopeLevel Level, PrincipalKind Kind, string? Role)>();
        int roleMismatch = 0, roleConflicts = 0;
        var roleOwn = new List<JsonElement>();
        foreach (var row in e.Roles.Rows)
            // A scope that is not a text can't be compared with the ID: the row stays, as one whose scope is not recognized.
            if (row.Field("properties").Field("scope") is { ValueKind: JsonValueKind.String } scope && !IsAssignmentAt(row, scope.GetString()!))
                roleMismatch++;
            else
                roleOwn.Add(row);
        foreach (var group in ById(roleOwn, r => TextSafety.Text(r, "id")))
        {
            var read = group.Select(r => r.Field("properties")).Select(p => (Level: Level(TextSafety.Text(p, "scope"), e.Id),
                Kind: TextSafety.Closed<PrincipalKind>(p, "principalType"),
                // The role is the GUID at the end of the role definition ID. A row without one is counted as not identified.
                Role: Guid.TryParse((TextSafety.Text(p, "roleDefinitionId") ?? "").Split('/')[^1], out var role) ? role.ToString("D") : null,
                Same: string.Join("\n", (TextSafety.Text(p, "scope") ?? Canon(p.Field("scope"))).TrimEnd('/').ToLowerInvariant(),
                    Canon(p.Field("roleDefinitionId")), Canon(p.Field("principalId")), Canon(p.Field("principalType"))))).ToArray();
            if (read.Select(r => r.Same).Distinct(StringComparer.Ordinal).Count() == 1)
                roleRead.Add((read[0].Level, read[0].Kind, read[0].Role));
            else
                roleConflicts += group.Count;
        }

        SourceReport[] sources =
        [
            Source(SourceKind.DefenderPlans, e.Plans, e.ReadAt, e.Plans.BadRows + planConflicts), Source(SourceKind.DefenderAssessments, e.Assessments, e.ReadAt, assessmentOthers),
            Source(SourceKind.DefenderAlerts, e.Alerts, e.ReadAt, alertOthers), Source(SourceKind.PolicyStates, e.Policy, e.ReadAt, policyOthers),
            Source(SourceKind.RoleAssignments, e.Roles, e.ReadAt, e.Roles.BadRows + roleMismatch + roleConflicts),
            .. e.SettingReads.Select(r => Source(r.Source, r.Read, e.ReadAt, r.NotUsed + r.Read.BadRows))
        ];
        SourceReport Of(SourceKind kind) => sources.Single(s => s.Source == kind);
        var notChecked = new List<NotCheckedItem>();
        var none = new List<CheckedNone>();
        // counted: the rows that were not used are the only thing this entry can say of the source. For a source whose
        // rows of other resources get an entry of their own (Others), that entry has the number and this one has none.
        void Unread(NotCheckedWhat what, SourceReport source, bool counted = true) =>
            notChecked.Add(new(what, Why(source.State)) { HttpStatus = source.HttpStatus, Code = source.Code, Count = counted && source.NotUsed > 0 ? source.NotUsed : null });

        // Defender plan settings: stated as what was read, and never used as evidence for anything else.
        PlanSummary? plans = null;
        if (planRead.Count > 0)
        {
            var mine = ResourcePlan(e.Type);
            // "The plan of this resource type is X" rests on one row being the only one with the plan: that is known
            // only of a list that was read to the end with every row used.
            var match = mine is null || Of(SourceKind.DefenderPlans).State != SourceState.Complete ? [] : planRead.Where(p => p.Plan == mine).ToArray();
            plans = new(planRead.Count(p => p.Tier == PlanTier.Standard), planRead.Count(p => p.Tier == PlanTier.Free), planRead.Count(p => p.Tier == PlanTier.Unrecognized))
            {
                ResourcePlan = match.Length == 1 ? mine : null, ResourcePlanTier = match.Length == 1 ? match[0].Tier : null
            };
        }
        if (Of(SourceKind.DefenderPlans).State != SourceState.Complete)
            Unread(NotCheckedWhat.DefenderPlans, Of(SourceKind.DefenderPlans));

        void Others(NotCheckedWhat what, int count)
        {
            if (count > 0)
                notChecked.Add(new(what, NotCheckedWhy.NotThisResource) { Count = count });
        }

        // Defender assessments. Key: the ID. Compared: every field that is read (key, name, status, cause, severity,
        // risk level, the two times, the policy definition). The same twice is one row. Two rows with one ID that
        // differ are two observations and both are kept: neither is chosen, so an Unhealthy one is never dropped.
        var assessments = assessmentOwn.Select(r =>
        {
            var cause = TextSafety.Text(r, "statusCause");
            var risk = TextSafety.Text(r, "riskLevel");
            return new Assessment(Lower(r, "id"), Lower(r, "key"), TextSafety.Name(r, "displayName"), TextSafety.Closed<AssessmentState>(r, "statusCode"),
                string.IsNullOrEmpty(cause) ? AssessmentCause.NotGiven : TextSafety.Closed<AssessmentCause>(cause),
                AssessmentSeverity(TextSafety.Closed<Severity>(r, "severity")),
                string.IsNullOrEmpty(risk) ? RiskLevel.NotGiven : Risk(TextSafety.Closed<RiskLevel>(risk)),
                TextSafety.Time(TextSafety.Text(r, "statusChanged")), TextSafety.Time(TextSafety.Text(r, "firstEvaluated")), Lower(r, "policyDefinitionId"));
        }).ToArray();
        var seenAssessment = new HashSet<Assessment>();
        assessments = assessments.Where(a => a.RowId.Length == 0 || seenAssessment.Add(a)).ToArray();
        var assessmentState = Of(SourceKind.DefenderAssessments).State;
        var counts = new AssessmentCounts(assessments.Length, assessments.Count(a => a.State == AssessmentState.Healthy),
            assessments.Count(a => a.State == AssessmentState.Unhealthy), assessments.Count(a => a.State == AssessmentState.NotApplicable),
            assessments.Count(a => a.State == AssessmentState.Unrecognized));
        // Rows that were not used are said once, with their number, by Others.
        if (assessmentState is not (SourceState.Complete or SourceState.RowsNotUsed))
            Unread(NotCheckedWhat.DefenderAssessments, Of(SourceKind.DefenderAssessments), counted: false);
        Others(NotCheckedWhat.DefenderAssessments, assessmentOthers);
        if (counts.Unrecognized > 0)
            notChecked.Add(new(NotCheckedWhat.DefenderAssessments, NotCheckedWhy.Unrecognized) { Count = counts.Unrecognized });
        else if (assessmentState == SourceState.Complete && counts.Unhealthy == 0 && assessmentOthers == 0)
        {
            // "None found" needs a read that is complete, every row understood, and at least one row that was assessed.
            if (counts.Healthy > 0)
                none.Add(new(CheckedNoneKind.DefenderNoUnhealthy) { Total = counts.Total, Healthy = counts.Healthy, NotApplicable = counts.NotApplicable });
            else
                notChecked.Add(new(NotCheckedWhat.DefenderAssessments, NotCheckedWhy.NotApplicable) { Count = counts.NotApplicable });
        }

        // Policy states. Key: the assignment, the definition and the reference ID, all three. Compared: the state and
        // the time of evaluation. The same twice is one row. Rows with one key that differ are both kept, so "all
        // compliant" is said only when every observation is Compliant. A row without a whole key is never merged.
        var policyRows = policyOwn.Select(r => new PolicyRow(Lower(r, "assignmentId"), Lower(r, "definitionId"), Lower(r, "referenceId"),
            TextSafety.Closed<ComplianceState>(r, "complianceState"), TextSafety.Time(TextSafety.Text(r, "evaluatedAt")),
            TextSafety.Name(r, "assignmentName"), TextSafety.Name(r, "definitionName"))).ToArray();
        var policy = new List<PolicyRow>();
        var seenPolicy = new HashSet<(string, string, string, ComplianceState, DateTimeOffset?)>();
        foreach (var row in policyRows)
            // A row whose key is not whole (a single definition has no reference ID) is kept as it is: an empty value is not a match.
            if (row.AssignmentId.Length == 0 || row.DefinitionId.Length == 0 || row.ReferenceId.Length == 0 ||
                seenPolicy.Add((row.AssignmentId, row.DefinitionId, row.ReferenceId, row.State, row.At)))
                policy.Add(row);
        int States(ComplianceState state) => policy.Count(p => p.State == state);
        var policyCounts = new PolicyCounts(policy.Count, States(ComplianceState.Compliant), States(ComplianceState.NonCompliant),
            States(ComplianceState.Conflict), States(ComplianceState.Exempt), States(ComplianceState.Unknown), States(ComplianceState.Error),
            States(ComplianceState.Protected), States(ComplianceState.Unrecognized));
        var policyState = Of(SourceKind.PolicyStates).State;
        if (policyState is not (SourceState.Complete or SourceState.RowsNotUsed))
            Unread(NotCheckedWhat.PolicyStates, Of(SourceKind.PolicyStates), counted: false);
        Others(NotCheckedWhat.PolicyStates, policyOthers);
        if (policyCounts.Unrecognized > 0)
            notChecked.Add(new(NotCheckedWhat.PolicyStates, NotCheckedWhy.Unrecognized) { Count = policyCounts.Unrecognized });
        else if (policyState == SourceState.Complete && policyCounts.Compliant == policyCounts.Total && policyOthers == 0)
            none.Add(new(CheckedNoneKind.PolicyAllCompliant) { Total = policyCounts.Total });

        // Findings. Only two kinds of evidence can make an item or raise its severity: a setting that met a rule's
        // condition, and a Defender assessment whose status is Unhealthy.
        var findings = new List<Finding>();
        var merged = new HashSet<Assessment>();
        var demoted = new Dictionary<Assessment, SettingResult>();
        var notCompared = new Dictionary<Assessment, SettingResult>();
        // A setting that is listed elsewhere (not flagged, not read, or a field that did not come back) while Defender
        // has an Unhealthy verdict for the check of the same key. The verdict stays an item of its own, with its own
        // severity and class; the two lines name each other, the item by its number.
        var beside = new Dictionary<Assessment, (EvidenceKind Kind, SettingResult Result)>();
        var pointing = new Dictionary<string, Assessment>(StringComparer.Ordinal);
        void Beside(Assessment? same, EvidenceKind kind, SettingResult result)
        {
            if (same is not { State: AssessmentState.Unhealthy })
                return;
            beside[same] = (kind, result);
            pointing[result.Rule.Id] = same;
        }
        static IReadOnlyList<SettingField>? Shown(SettingResult result) => result.Fields.Count > 0 ? result.Fields : null;
        EvidenceLine Read(EvidenceKind kind, SettingResult result) => new(kind) { Rule = result.Rule, ReadAt = e.ReadAt, Fields = Shown(result), Note = result.Note, Gap = result.Gap };
        var definitionsInPolicy = policy.Where(p => p.State == ComplianceState.NonCompliant && p.DefinitionId.Length > 0)
            .Select(p => p.DefinitionId).ToHashSet(StringComparer.Ordinal);
        var definitionsInDefender = assessments.Where(a => a.State == AssessmentState.Unhealthy && a.DefinitionId.Length > 0)
            .Select(a => a.DefinitionId).ToHashSet(StringComparer.Ordinal);
        EvidenceLine Verdict(Assessment a, EvidenceKind kind = EvidenceKind.DefenderVerdict) => new(kind)
        {
            State = a.State, Cause = a.Cause, Severity = a.Severity, Risk = a.Risk, StatusChanged = a.Changed, FirstEvaluated = a.First, ReadAt = e.ReadAt
        };
        // On an item that is named after a setting check, the line of Defender gives Defender's own name for its check.
        EvidenceLine Named(Assessment a, EvidenceKind kind = EvidenceKind.DefenderVerdict) => Verdict(a, kind) with { Name = a.Name };

        foreach (var result in e.Settings)
        {
            var rule = result.Rule;
            // The same check is known by the assessment key in the table, and only when exactly one row has it.
            var keyed = rule.AssessmentKey is { Length: > 0 } key ? assessments.Where(a => a.Key == key.ToLowerInvariant()).ToArray() : [];
            var same = keyed.Length == 1 ? keyed[0] : null;
            // More than one row with the key: none is chosen. The setting and the assessments are reported on their own, and this says why.
            if (keyed.Length > 1)
                notChecked.Add(new(NotCheckedWhat.DefenderAssessments, NotCheckedWhy.AmbiguousAssessment) { Rule = rule, Count = keyed.Length });
            switch (result.Outcome)
            {
                case SettingOutcome.Hit when same is { State: AssessmentState.Unhealthy }:
                    merged.Add(same);
                    var severity = Higher(rule.Severity, same.Severity);
                    findings.Add(new(Class(severity, false), severity, FindingKind.Setting)
                    {
                        SettingHit = true, Rule = rule, Name = same.Name, Risk = same.Risk, Changed = same.Changed,
                        Evidence = [Read(EvidenceKind.SettingHit, result), Named(same)]
                    });
                    break;
                case SettingOutcome.Hit:
                    findings.Add(new(Class(rule.Severity, false), rule.Severity, FindingKind.Setting)
                    {
                        SettingHit = true, Rule = rule,
                        // Another state of the same check is a note. It is not a verdict of "unhealthy" and raises nothing.
                        Evidence = same is null ? [Read(EvidenceKind.SettingHit, result)]
                            : [Read(EvidenceKind.SettingHit, result), Named(same, EvidenceKind.DefenderNote)],
                        SameNameUnconfirmed = same is null && assessments.Any(a => a.State == AssessmentState.Unhealthy && a.Name.Value == rule.Name)
                    });
                    break;
                // Not a value that meets the rule, so on its own it is never a confirmed risk. With an Unhealthy
                // assessment of the same key it is one item, whose class comes from the severity as for any merged
                // item: there the verdict is Defender's. Any other state of that assessment is shown as a note, so
                // that neither hides the other.
                case SettingOutcome.Unconfirmed when same is { State: AssessmentState.Unhealthy }:
                    merged.Add(same);
                    var higher = Higher(rule.Severity, same.Severity);
                    findings.Add(new(Class(higher, false), higher, FindingKind.Setting)
                    {
                        SettingHit = true, Rule = rule, Name = same.Name, Risk = same.Risk, Changed = same.Changed,
                        Evidence = [Read(EvidenceKind.SettingUnconfirmed, result), Named(same)]
                    });
                    break;
                case SettingOutcome.Unconfirmed:
                    findings.Add(new(FindingClass.NeedsConfirmation, rule.Severity, FindingKind.Setting)
                    {
                        SettingHit = true, Rule = rule,
                        Evidence = same is null ? [Read(EvidenceKind.SettingUnconfirmed, result)]
                            : [Read(EvidenceKind.SettingUnconfirmed, result), Named(same, EvidenceKind.DefenderNote)]
                    });
                    break;
                // Lowering Defender's verdict needs both sides whole. The setting's side is whole here: OppositeRead
                // is given only to the one row of a read that was complete. Defender's side is whole only when the
                // assessments were read to the end with every row used; then "one row has the key" is known. If not,
                // another row with the key can be on a page that was not read, so the verdict keeps its severity and
                // the setting is shown beside it.
                case SettingOutcome.OppositeRead when rule.CanContradict && same is { State: AssessmentState.Unhealthy }:
                    (assessmentState == SourceState.Complete ? demoted : notCompared)[same] = result;
                    break;
                case SettingOutcome.NoHit or SettingOutcome.OppositeRead:
                    none.Add(new(CheckedNoneKind.SettingNoHit) { Rule = rule, Fields = Shown(result), Note = result.Note });
                    Beside(same, EvidenceKind.SettingNotFlagged, result);
                    break;
                // The read itself did not happen: that is said under Not checked, with the reason of the read.
                case SettingOutcome.NotRead:
                    notChecked.Add(new(NotCheckedWhat.Setting, result.Why ?? NotCheckedWhy.Failed) { Rule = rule, HttpStatus = result.HttpStatus, Code = result.Code, Fields = Shown(result), AttachedTo = result.AttachedTo });
                    Beside(same, EvidenceKind.SettingNotRead, result);
                    break;
                // A field that did not come back is a check that was not made, whatever Defender says about the same
                // check: it is under Not checked and in the number of the first line, and it is on Defender's item too.
                default:
                    notChecked.Add(new(NotCheckedWhat.Setting, NotCheckedWhy.FieldUnknown) { Rule = rule, Fields = Shown(result) });
                    Beside(same, EvidenceKind.SettingFieldUnknown, result);
                    break;
            }
        }
        var hitNames = e.Settings.Where(s => s.Outcome == SettingOutcome.Hit).Select(s => s.Rule.Name).ToHashSet(StringComparer.Ordinal);
        foreach (var a in assessments.Where(a => a.State == AssessmentState.Unhealthy && !merged.Contains(a)))
        {
            var contradiction = demoted.TryGetValue(a, out var opposite);
            var evidence = new List<EvidenceLine> { Verdict(a) };
            if (contradiction)
                evidence.Add(Read(EvidenceKind.SettingOpposite, opposite!));
            if (notCompared.TryGetValue(a, out var apart))
                evidence.Add(Read(EvidenceKind.SettingNotCompared, apart) with { DefenderGap = Why(assessmentState) });
            if (beside.TryGetValue(a, out var other))
                evidence.Add(other.Kind == EvidenceKind.SettingNotRead ? new(other.Kind) { Rule = other.Result.Rule, Gap = other.Result.Why ?? NotCheckedWhy.Failed }
                    : Read(other.Kind, other.Result));
            findings.Add(new(Class(a.Severity, contradiction), a.Severity, FindingKind.Defender)
            {
                Pinned = other.Result is not null, Tag = findings.Count + 1,
                Name = a.Name, Risk = a.Risk, Changed = a.Changed, Evidence = evidence, Contradiction = contradiction,
                SameDefinitionElsewhere = a.DefinitionId.Length > 0 && definitionsInPolicy.Contains(a.DefinitionId),
                SameNameUnconfirmed = hitNames.Contains(a.Name.Value) && !e.Settings.Any(s => s.Outcome == SettingOutcome.Hit &&
                    s.Rule.Name == a.Name.Value && s.Rule.AssessmentKey?.ToLowerInvariant() == a.Key)
            });
        }
        foreach (var p in policy.Where(p => p.State == ComplianceState.NonCompliant))
        {
            // The display name when it was read; the definition's own name when that is readable; and otherwise the item says the name is masked.
            var named = e.PolicyNames.TryGetValue(p.DefinitionId, out var display);
            findings.Add(new(FindingClass.NeedsConfirmation, Severity.NotRated, FindingKind.Policy)
            {
                Name = named ? display : p.Definition, Changed = p.At,
                NameSource = named ? PolicyNameSource.DisplayName : IsMasked(p.Definition) ? PolicyNameSource.Masked : PolicyNameSource.DefinitionName,
                Evidence = [new(EvidenceKind.PolicyState) { Compliance = p.State, Assignment = p.Assignment, EvaluatedAt = p.At, ReadAt = e.ReadAt }],
                SameDefinitionElsewhere = p.DefinitionId.Length > 0 && definitionsInDefender.Contains(p.DefinitionId)
            });
        }

        // Order: class, severity, items with a setting read this time, risk level, newest change. Then the limit:
        // items with a setting hit are always listed and are not counted; the others are listed up to the limit.
        var ordered = findings.OrderBy(f => f.Class).ThenBy(f => Rank(f.Severity)).ThenBy(f => f.SettingHit ? 0 : 1)
            .ThenBy(f => Rank(f.Risk)).ThenByDescending(f => f.Changed ?? DateTimeOffset.MinValue).ToArray();
        var free = ListLimit;
        ordered = ordered.Select((f, i) => f with { Number = i + 1, Listed = f.SettingHit || f.Pinned || free-- > 0 }).ToArray();
        int? ItemOf(SettingRule? rule) => rule is not null && pointing.TryGetValue(rule.Id, out var a) && merged.Contains(a) == false &&
            beside.TryGetValue(a, out var b) && b.Result.Rule.Id == rule.Id ? ordered.Single(f => f.Tag > 0 && f.Kind == FindingKind.Defender && f.Evidence.Any(x => ReferenceEquals(x.Rule, rule) && x.Kind == b.Kind)).Number : null;
        for (var i = 0; i < none.Count; i++)
            if (none[i].Kind == CheckedNoneKind.SettingNoHit)
                none[i] = none[i] with { DefenderItem = ItemOf(none[i].Rule) };
        for (var i = 0; i < notChecked.Count; i++)
            if (notChecked[i].What == NotCheckedWhat.Setting)
                notChecked[i] = notChecked[i] with { DefenderItem = ItemOf(notChecked[i].Rule) };
        var notListed = ordered.Where(f => !f.Listed).GroupBy(f => (f.Kind, f.Severity))
            .Select(g => new NotListed(g.Key.Kind, g.Key.Severity, g.Count())).ToArray();

        // Defender alerts: the rows that matched this resource by ID and started in the period, each alert once.
        var from = e.Now - e.AlertWindow;
        // No alert for a resource is ordinary, so no row at all is not a gap. A read that did not end is one.
        if (Of(SourceKind.DefenderAlerts).State is not (SourceState.Complete or SourceState.ZeroRows or SourceState.RowsNotUsed))
            Unread(NotCheckedWhat.DefenderAlerts, Of(SourceKind.DefenderAlerts), counted: false);
        Others(NotCheckedWhat.DefenderAlerts, alertOthers);
        // Key: the alert ID. Compared: the name, the severity, the status and the start time. One ID is one alert.
        // Records of one ID that differ are said on the alert, with their number, and the alert is shown by the
        // record that is still active (Active or InProgress) and, among those, the most severe and then the newest.
        // When no record is still active, the line says so and does not call the record shown active.
        // It is in the period when any of its records is; a record without a start time that can be read keeps it.
        bool InPeriod(AlertItem a) => a.Started is not { } t || (t >= from && t <= e.Now);
        static int Open(AlertState state) => state is AlertState.Active or AlertState.InProgress ? 0 : state == AlertState.Unrecognized ? 1 : 2;
        var alerts = ById(alertOwn, r => TextSafety.Text(r, "id")).Select(group =>
        {
            var records = group.Select(r => new AlertItem(TextSafety.Name(r, "displayName"), AlertSeverity(TextSafety.Closed<Severity>(r, "severity")),
                TextSafety.Closed<AlertState>(r, "status"), TextSafety.Time(TextSafety.Text(r, "startTime")))).Distinct().ToArray();
            var shown = records.OrderBy(a => Open(a.State)).ThenBy(a => Rank(a.Severity)).ThenByDescending(a => a.Started ?? DateTimeOffset.MaxValue).First();
            return (Shown: records.Length == 1 ? shown : shown with { ConflictingRecords = records.Length }, Kept: records.Any(InPeriod));
        }).Where(a => a.Kept).Select(a => a.Shown)
            .OrderBy(a => Rank(a.Severity)).ThenByDescending(a => a.Started ?? DateTimeOffset.MinValue).ToArray();

        // Role assignments at this scope and above: numbers only.
        RoleSummary? roles = null;
        var roleState = Of(SourceKind.RoleAssignments).State;
        // Numbers are given when the list was read to the end. Rows of it that were not used are counted on their own
        // and said; with a list that was cut short, denied or failed, no number is given.
        if (roleState is SourceState.Complete or SourceState.RowsNotUsed)
        {
            // Every number but the rows that are set apart is of the rows that apply to the resource. A row whose scope
            // is elsewhere, or can't be recognized, is counted on its own and is in no total, level, principal type or role.
            var rows = roleRead.Where(r => r.Level is not (ScopeLevel.Elsewhere or ScopeLevel.Unrecognized)).ToArray();
            int At(ScopeLevel level) => rows.Count(r => r.Level == level);
            int Is(PrincipalKind kind) => rows.Count(r => r.Kind == kind);
            int Has(string role) => rows.Count(r => r.Role == role);
            roles = new(rows.Length, At(ScopeLevel.Root), At(ScopeLevel.ManagementGroup), At(ScopeLevel.Subscription), At(ScopeLevel.ResourceGroup),
                At(ScopeLevel.Resource), roleRead.Count(r => r.Level == ScopeLevel.Unrecognized), Is(PrincipalKind.User), Is(PrincipalKind.Group), Is(PrincipalKind.ServicePrincipal),
                Is(PrincipalKind.ForeignGroup) + Is(PrincipalKind.Device), Is(PrincipalKind.Unrecognized),
                Has(OwnerRole), Has(ContributorRole), Has(UserAccessAdministratorRole), Has(RbacAdministratorRole))
            {
                RoleNotIdentified = rows.Count(r => r.Role is null), ScopeElsewhere = roleRead.Count(r => r.Level == ScopeLevel.Elsewhere),
                Conflicting = roleConflicts, IdMismatch = roleMismatch, NotObjects = e.Roles.BadRows,
                CountsComplete = roleState == SourceState.Complete && roleConflicts + roleMismatch + e.Roles.BadRows == 0
            };
        }
        if (roleState != SourceState.Complete)
            Unread(NotCheckedWhat.RoleAssignments, Of(SourceKind.RoleAssignments));

        notChecked.AddRange(e.SettingNotes);
        // Never read by azops, said every time. A type without setting checks is said to have none.
        if (!e.SettingsSupported)
            notChecked.Add(new(NotCheckedWhat.TypeSettings, NotCheckedWhy.NotSupported));
        notChecked.Add(new(NotCheckedWhat.GroupMembersEligibleAndDenyAssignments, NotCheckedWhy.NotRead));
        notChecked.Add(new(NotCheckedWhat.ResourceLevelDefenderPlan, NotCheckedWhy.NotRead));

        var partial = sources.Any(s => s.State is not (SourceState.Complete or SourceState.ZeroRows));
        return new(partial ? SecurityStatus.Partial : SecurityStatus.Complete)
        {
            ReadAt = e.ReadAt, AlertWindow = e.AlertWindow, Sources = sources, Plans = plans,
            Assessments = assessments.Length > 0 ? counts : null, Policy = policy.Count > 0 ? policyCounts : null,
            Alerts = alerts, AlertsWithoutTime = alerts.Count(a => a.Started is null), Findings = ordered,
            Counts = new(ordered.Count(f => f.Class == FindingClass.ConfirmedRisk), ordered.Count(f => f.Class == FindingClass.NeedsConfirmation),
                ordered.Count(f => f.Listed), notListed),
            CheckedNoneFound = none, NotChecked = notChecked, RoleAssignments = roles, PolicyDisplayNamesNotAsked = e.PolicyNamesNotAsked,
            SettingsOfServer = e.SettingsOfServer,
            // A fault of the setting checks as a whole leaves every rule of the type unchecked.
            // One rule is counted once, also when more than one line of it is under "not checked".
            SettingsNotChecked = notChecked.Where(n => n.What == NotCheckedWhat.Setting).Select(n => n.Rule?.Id ?? "").Distinct(StringComparer.Ordinal).Count() +
                (notChecked.Any(n => n is { What: NotCheckedWhat.TypeSettings, Why: NotCheckedWhy.Failed or NotCheckedWhy.TargetNotRecognized }) ? SecurityRules.For(e.Type).Count : 0)
        };
    }

    // NotRated, NotGiven and the severities of the other source are names of this program, not values Azure sends.
    private static Severity AssessmentSeverity(Severity s) => s is Severity.Informational or Severity.NotRated ? Severity.Unrecognized : s;
    private static Severity AlertSeverity(Severity s) => s is Severity.Critical or Severity.NotRated ? Severity.Unrecognized : s;
    private static RiskLevel Risk(RiskLevel level) => level == RiskLevel.NotGiven ? RiskLevel.Unrecognized : level;

    /// <summary>
    /// Where the scope of a role assignment is, seen from the resource that is checked. A level is given only to a scope
    /// that is the resource or is above it: the root, a management group (the reply can't say which ones are above, so
    /// each is taken as one), its subscription, its resource group, the resource itself, or a parent resource of it (a
    /// VM for one of its extensions). The service is asked for exactly those, but the reply is not taken on trust:
    /// - Unrecognized: text that ParseScope does not take as a scope. It is never taken as applying, and never as
    ///   surely about something else.
    /// - Elsewhere: a scope that is surely not this resource or above it (another subscription, resource group or
    ///   resource, something under the resource, a resource of the tenant).
    /// Segments are compared whole and without regard to case, so vm1 is never taken for vm10. Nothing here throws.
    /// </summary>
    internal static ScopeLevel Level(string? scope, string resourceId)
    {
        if (ParseScope(scope) is not { } path)
            return ScopeLevel.Unrecognized;
        if (path.Parts.Length == 0)
            return ScopeLevel.Root;
        if (path.ManagementGroup)
            return ScopeLevel.ManagementGroup;
        var own = resourceId.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (path.Parts.Length > own.Length || !path.Parts.SequenceEqual(own.Take(path.Parts.Length), StringComparer.OrdinalIgnoreCase))
            return ScopeLevel.Elsewhere;
        // It is the start of the resource ID and is itself a whole scope, so it ends where a resource (or a group) ends.
        return path.Parts.Length > path.Base ? ScopeLevel.Resource : path.Base == 2 ? ScopeLevel.Subscription : ScopeLevel.ResourceGroup;
    }

    /// <summary>The segments of a scope. Base is how many of them name the subscription (2) or the resource group (4); 0 for the tenant.</summary>
    internal sealed record ScopePath(string[] Parts, int Base, bool ManagementGroup);

    // What each segment of a scope may be. Anything else is not a scope: the lists say what is allowed, not what is not.
    // - Subscription ID: a GUID in the form with hyphens.
    // - Management group ID: 1 to 90 letters, digits, "-", "_", "(", ")" and ".", starting with a letter or digit, not ending in ".".
    // - Provider namespace: words of letters and digits joined by single dots, starting with a letter (Microsoft.Compute).
    // - Resource type: letters and digits, starting with a letter (virtualMachines).
    // Each ends with \z: "$" would also match before a line feed at the end.
    [GeneratedRegex(@"^[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\z")]
    private static partial Regex ScopeSubscriptionId();
    [GeneratedRegex(@"^[A-Za-z0-9](?:[A-Za-z0-9._()-]{0,88}[A-Za-z0-9_()-])?\z")]
    private static partial Regex ScopeManagementGroupId();
    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9]{0,63}(?:\.[A-Za-z0-9]{1,64}){0,7}\z")]
    private static partial Regex ScopeNamespace();
    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9]{0,99}\z")]
    private static partial Regex ScopeType();

    // A resource group name: 1 to 90 letters or digits of any script, "-", "_", "(", ")" and ".", not ending in ".".
    private static bool IsGroupName(string name) =>
        name.Length is >= 1 and <= 90 && name[^1] != '.' && name.All(c => char.IsLetterOrDigit(c) || c is '-' or '_' or '(' or ')' or '.');

    // A resource name. The rules differ by type, so this is what the types share: 1 to 260 letters or digits of any
    // script, "-", "_", ".", "(", ")", "$", "@", "~", and spaces inside the name; not ending in ".". A name with any
    // other character is not recognized, even where its own type would allow it.
    private static bool IsResourceName(string name) =>
        name.Length is >= 1 and <= 260 && name[0] != ' ' && name[^1] is not (' ' or '.') &&
        name.All(c => char.IsLetterOrDigit(c) || c is '-' or '_' or '.' or '(' or ')' or '$' or '@' or '~' or ' ');

    private const int MaxScopeLength = 2048;
    private const int MaxScopeSegments = 32;

    /// <summary>
    /// The one reader of a scope. It takes these forms and no other, and checks every segment against what that
    /// segment may be:
    ///   /                                                          the root
    ///   [base]/providers/{namespace}/{type}/{name}[/{type}/{name}]...   one or more times, for a resource and for
    ///                                                              anything on it (a lock, a diagnostic setting)
    /// where base is nothing (the tenant: a management group is /providers/Microsoft.Management/managementGroups/{id}),
    /// /subscriptions/{GUID}, or /subscriptions/{GUID}/resourceGroups/{name}; a base alone is a scope too, but for the
    /// tenant. Keywords are compared without regard to case. Null when the text is not such a scope.
    /// </summary>
    internal static ScopePath? ParseScope(string? scope)
    {
        if (scope is null || scope.Length == 0 || scope.Length > MaxScopeLength || scope[0] != '/')
            return null;
        if (scope.Length == 1)
            return new([], 0, false);
        var parts = scope[1..].Split('/');
        if (parts.Length > MaxScopeSegments)
            return null;
        static bool Is(string part, string keyword) => part.Equals(keyword, StringComparison.OrdinalIgnoreCase);
        var at = 0;
        if (Is(parts[0], "subscriptions"))
        {
            if (parts.Length < 2 || !ScopeSubscriptionId().IsMatch(parts[1]))
                return null;
            at = 2;
            if (parts.Length > 2 && Is(parts[2], "resourceGroups"))
            {
                if (parts.Length < 4 || !IsGroupName(parts[3]))
                    return null;
                at = 4;
            }
        }
        var start = at;
        var blocks = 0;
        var managementGroup = false;
        while (at < parts.Length)
        {
            // providers, a namespace, then one or more pairs of a type and a name.
            if (!Is(parts[at], "providers") || at + 3 >= parts.Length || !ScopeNamespace().IsMatch(parts[at + 1]))
                return null;
            var first = at + 2;
            at = first;
            while (at < parts.Length && !Is(parts[at], "providers"))
            {
                if (at + 1 >= parts.Length || !ScopeType().IsMatch(parts[at]) || !IsResourceName(parts[at + 1]))
                    return null;
                at += 2;
            }
            if (at == first)
                return null;
            blocks++;
            // A management group: the only block of a tenant scope, with one pair. Its ID has a rule of its own.
            if (start == 0 && first == 2 && Is(parts[1], "Microsoft.Management") && Is(parts[2], "managementGroups"))
            {
                if (!ScopeManagementGroupId().IsMatch(parts[3]))
                    return null;
                managementGroup = at == 4 && at == parts.Length;
            }
        }
        // The tenant alone has no scope but the root.
        return start == 0 && blocks == 0 ? null : new(parts, start, managementGroup);
    }

    private static PlanName? ResourcePlan(string? type) => type?.ToLowerInvariant() switch
    {
        "microsoft.compute/virtualmachines" => PlanName.VirtualMachines,
        "microsoft.storage/storageaccounts" => PlanName.StorageAccounts,
        "microsoft.keyvault/vaults" => PlanName.KeyVaults,
        "microsoft.sql/servers" or "microsoft.sql/servers/databases" => PlanName.SqlServers,
        "microsoft.web/sites" => PlanName.AppServices,
        "microsoft.documentdb/databaseaccounts" => PlanName.CosmosDbs,
        "microsoft.containerservice/managedclusters" => PlanName.Containers,
        _ => null
    };
}

/// <summary>The text of the security part. Every line is built by SafeLine, which takes no plain string.</summary>
internal static class SecurityOutput
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static string Json(SecurityReport report) => JsonSerializer.Serialize(report, Options);

    private static Fixed S(int count) => count == 1 ? Fixed.Of("") : Fixed.Of("s");

    private static string Reason(NotCheckedReason? reason) => reason switch
    {
        NotCheckedReason.ResourceNotConfirmed => Safe.L($"Security: NotChecked (the resource was not confirmed to exist)"),
        NotCheckedReason.Timeout => Safe.L($"Security: NotChecked (Timeout: less than {(int)SecurityCheck.MinimumLeft.TotalSeconds} s of the time limit was left after the health check)"),
        _ => Safe.L($"Security: NotChecked (internal error)")
    };

    /// <summary>The first line: how the reads went. It says nothing about what was found.</summary>
    public static string Headline(SecurityReport r)
    {
        if (r.Status == SecurityStatus.NotChecked)
            return Reason(r.Reason);
        var parts = new List<string>();
        void Count(SourceState state, Fixed one, Fixed many)
        {
            var n = r.Sources.Count(s => s.State == state);
            if (n > 0)
                parts.Add(Safe.L($"{n} {(n == 1 ? one : many)}"));
        }
        if (r.Status == SecurityStatus.Complete)
            parts.Add(Safe.L($"reads finished"));
        Count(SourceState.Denied, Fixed.Of("source denied"), Fixed.Of("sources denied"));
        Count(SourceState.Timeout, Fixed.Of("source timed out"), Fixed.Of("sources timed out"));
        Count(SourceState.Failed, Fixed.Of("source failed"), Fixed.Of("sources failed"));
        Count(SourceState.PagingIncomplete, Fixed.Of("source not read to the end"), Fixed.Of("sources not read to the end"));
        Count(SourceState.ScopePartial, Fixed.Of("source limited in scope"), Fixed.Of("sources limited in scope"));
        Count(SourceState.RowsNotUsed, Fixed.Of("source with rows that were not used"), Fixed.Of("sources with rows that were not used"));
        Count(SourceState.ZeroRows, Fixed.Of("source returned no data"), Fixed.Of("sources returned no data"));
        // The reads can all have finished while a setting check was not made (one that azops never reads, for example).
        if (r.SettingsNotChecked > 0)
            parts.Add(Safe.L($"{r.SettingsNotChecked} setting check{S(r.SettingsNotChecked)} not checked"));
        return $"Security: {r.Status} ({string.Join("; ", parts)})";
    }

    /// <summary>
    /// The second line of the conclusion, right after the answer of the health part: what the security part counted.
    /// It is printed with the conclusion and is not part of the health report.
    /// </summary>
    public static string[] Conclusion(SecurityReport r) =>
    [
        (r.Status == SecurityStatus.NotChecked
            ? Safe.L($"Security, a separate part: it was not checked; see Security.")
            : Safe.L($"Security, a separate part: confirmed risk items {r.Counts.ConfirmedRisk}; items that need confirmation {r.Counts.NeedsConfirmation}; setting checks not checked {r.SettingsNotChecked}; entries under Not checked {r.NotChecked.Count}. See Security.")) +
        " The other lines of this conclusion cover availability and operations only."
    ];

    public static string[] NextSteps(SecurityReport r)
    {
        var steps = new List<string>();
        if (r.Findings.Count > 0)
            steps.Add(Safe.L($"Security: review the items under Security in Microsoft Defender for Cloud (Recommendations) and in Azure Policy (Compliance), filtered to this resource."));
        // No alert for a resource is ordinary; no assessment, policy state, plan setting or role assignment at all is not.
        if (r.Sources.Any(s => s.State == SourceState.Denied || (s.State == SourceState.ZeroRows && s.Source != SourceKind.DefenderAlerts)))
            steps.Add(Safe.L($"Security: some sources were denied or returned no data. A subscription administrator can say whether this sign-in has Reader or Security Reader on the subscription; then run the check again."));
        if (r.Sources.Any(s => s.State is SourceState.Timeout or SourceState.Failed or SourceState.PagingIncomplete or SourceState.ScopePartial))
            steps.Add(Safe.L($"Security: some sources were not read to the end. Run the check again later; the items listed are only what was read."));
        if (r.Sources.Any(s => s.State == SourceState.RowsNotUsed))
            steps.Add(Safe.L($"Security: some replies held rows that azops did not use. Run the check again later; the items listed come only from the rows that were used."));
        return steps.ToArray();
    }

    private static Fixed Label(SourceKind kind) => kind switch
    {
        SourceKind.DefenderPlans => Fixed.Of("Defender plan settings"),
        SourceKind.DefenderAssessments => Fixed.Of("Defender assessments"),
        SourceKind.DefenderAlerts => Fixed.Of("Defender alerts"),
        SourceKind.PolicyStates => Fixed.Of("Policy states"),
        SourceKind.ResourceSettings => Fixed.Of("Settings of the resource (Resource Graph)"),
        SourceKind.SiteConfig => Fixed.Of("Site configuration (Resource Graph; it can be older than the live setting)"),
        SourceKind.DiagnosticSettings => Fixed.Of("Diagnostic settings of the key vault"),
        SourceKind.SqlFirewallRules => Fixed.Of("Firewall rules of the SQL server"),
        SourceKind.NetworkInterfaces => Fixed.Of("Network interfaces (Resource Graph)"),
        SourceKind.NetworkRelated => Fixed.Of("Virtual networks, public IP addresses and NSGs that the network interfaces name (Resource Graph)"),
        SourceKind.SubnetNsgs => Fixed.Of("NSGs of the subnets (Resource Graph)"),
        _ => Fixed.Of("Role assignments at or above this scope")
    };

    private static Fixed Label(NotCheckedWhat what) => what switch
    {
        NotCheckedWhat.DefenderPlans => Fixed.Of("Defender plan settings"),
        NotCheckedWhat.DefenderAssessments => Fixed.Of("Defender assessments"),
        NotCheckedWhat.DefenderAlerts => Fixed.Of("Defender alerts"),
        NotCheckedWhat.PolicyStates => Fixed.Of("Policy states"),
        NotCheckedWhat.RoleAssignments => Fixed.Of("Role assignments at or above this scope"),
        NotCheckedWhat.TypeSettings => Fixed.Of("Settings of this resource type"),
        NotCheckedWhat.DatabaseLevelSettings => Fixed.Of("Firewall rules and auditing settings of the database itself (the settings above are those of its server)"),
        NotCheckedWhat.AccessRestrictions => Fixed.Of("Access restrictions (the IP rules of the app and of its SCM site)"),
        NotCheckedWhat.NetworkPathsNotRead => Fixed.Of("Other ways in and other filters: Virtual Network Manager security admin rules, load balancer and application gateway front ends, Azure Firewall DNAT rules, routes, UDP, and scale sets. The NSG lines say what the NSG settings allow, never whether a connection can be made"),
        NotCheckedWhat.GroupMembersEligibleAndDenyAssignments => Fixed.Of("Group members, eligible (PIM) assignments and deny assignments"),
        NotCheckedWhat.ResourceLevelDefenderPlan => Fixed.Of("A Defender plan set on the resource itself"),
        _ => Fixed.Of("Setting")
    };

    private static Fixed Meaning(NotCheckedWhy why) => why switch
    {
        NotCheckedWhy.ZeroRows => Fixed.Of("No data was returned; the cause can be a missing permission, data that does not exist yet or data that was removed, and azops can't tell which."),
        NotCheckedWhy.Denied => Fixed.Of("The service refused the read."),
        NotCheckedWhy.PagingIncomplete => Fixed.Of("The source was not read to the end, so there can be more than what is listed."),
        NotCheckedWhy.ScopePartial => Fixed.Of("The reply covers only part of the scope."),
        NotCheckedWhy.Timeout => Fixed.Of("The time for security reads ran out."),
        NotCheckedWhy.Failed => Fixed.Of("The read failed."),
        NotCheckedWhy.NotSupported => Fixed.Of("azops has no check for this."),
        NotCheckedWhy.NotRead => Fixed.Of("azops does not read this."),
        NotCheckedWhy.FieldUnknown => Fixed.Of("A field was not returned or has a value azops does not know."),
        NotCheckedWhy.NotThisResource => Fixed.Of("The reply, or some of its rows, were not whole or could not be tied to this resource, so they were not used. Nothing is said about what was not found."),
        NotCheckedWhy.ConflictingRows => Fixed.Of("The reply held more than one row for the same thing and they differ, so azops can't tell which one is current."),
        NotCheckedWhy.Withheld => Fixed.Of("azops does not send this request: the documented reply of the request for this setting has a field for a secret."),
        NotCheckedWhy.AmbiguousAssessment => Fixed.Of("More than one Defender assessment has the key of this check, so azops tied none of them to the setting. They are listed on their own."),
        NotCheckedWhy.TargetNotRecognized => Fixed.Of("The resource ID does not have the form azops places in a request for this type, so the settings were not read."),
        NotCheckedWhy.NotDecided => Fixed.Of("The NSG settings that azops read do not decide this, so nothing is said about it."),
        NotCheckedWhy.Unrecognized => Fixed.Of("Rows came back with a status that is missing or that azops does not know; they are counted and not judged."),
        _ => Fixed.Of("Every assessment that came back is NotApplicable, so nothing was assessed.")
    };

    private static string Error(int? status, ErrorCode? code) => (status, code) switch
    {
        ({ } s, { } c) => Safe.L($" (HTTP {s}, {c})"),
        ({ } s, null) => Safe.L($" (HTTP {s})"),
        _ => ""
    };

    private static string Rule(SettingRule rule) => Output.SafeText($"{rule.Id} \"{rule.Name}\"");

    // Field names and values are texts of the program (see SettingField).
    private static string Fields(IReadOnlyList<SettingField>? fields) => fields is not { Count: > 0 } ? ""
        : Output.SafeText(string.Join("; ", SettingField.ForText(fields, SecurityRules.MaxUnitLines).Select(f => $"{f.Field} = {f.Value}")));

    private static string Title(Finding f, int number)
    {
        var name = f.Kind switch
        {
            FindingKind.Setting when f.Rule is not null => $"Setting check {Rule(f.Rule)}",
            FindingKind.Policy when f.NameSource == PolicyNameSource.Masked =>
                Safe.L($"Policy state NonCompliant; the name of the definition is masked or can't be shown, and its display name was not read. It is item {number} of this report."),
            FindingKind.Policy => Safe.L($"Policy state NonCompliant, definition \"{f.Name}\""),
            _ => Safe.L($"\"{f.Name}\"")
        };
        return f.Severity == Severity.NotRated ? name + Safe.L($" [no severity]") : name + Safe.L($" [{f.Severity}]");
    }

    // What a value that needs confirmation means, and how to confirm it.
    private static Fixed Meaning(SettingNote? note) => note switch
    {
        SettingNote.NoMinimumTlsVersion => Fixed.Of("The server sets no minimum TLS version of its own, so azops can't say which versions it accepts. To confirm: in the portal, open the SQL server > Networking > Connectivity > Minimum TLS version."),
        SettingNote.NsgSettingsNotDecisive => Fixed.Of("Each line says what was read: a rule of an NSG that allows part of this or a source azops can't size, or no NSG at all. It is not a statement that the port is open, and not one that it is closed. To confirm: in the portal, open the network interface > Effective security rules, or use Network Watcher > IP flow verify with a source address on the Internet."),
        SettingNote.FrontEndNotRead => Fixed.Of("An IP configuration is in a back-end pool of a load balancer or an application gateway, or has an inbound NAT rule. It may be reached through that front end, which azops did not read. To confirm: review the front end and its rules in the portal."),
        SettingNote.FirewallNotReturned => Fixed.Of("azops read no firewall setting (networkAcls) for this vault, so this is not a confirmed setting. Public network access is on, and Key Vault documentation says the firewall is off by default; with it off, every network can reach the vault's endpoint (a request still has to be authenticated and authorized). So the firewall is probably off. To confirm: in the portal, open the key vault > Networking, or run: az keyvault show --name <vault-name> --query properties.networkAcls"),
        SettingNote.PerimeterRulesNotRead => Fixed.Of("A network security perimeter decides who can reach the resource, and azops did not read the perimeter's access rules, so it can't say whether the resource is open. To confirm: in the portal, open the resource > Networking, then the network security perimeter it is associated with, and review the inbound access rules."),
        _ => Fixed.Of("azops read no value for purge protection, so this is not a confirmed setting. The field can't be set to false and purge protection is off by default (Key Vault documentation); a vault with it off came back without the field when azops was tested. So it is probably off. To confirm: in the portal, open the key vault > Properties > Purge protection, or run: az keyvault show --name <vault-name> --query properties.enablePurgeProtection")
    };

    // Why a setting that the check does not flag and Defender's Unhealthy verdict for the same check can both be right.
    private static string Differs(EvidenceLine e) => e.Note == SettingNote.PublicAccessOffDefaultAllows
        ? "Why they can differ: Azure Storage documents that publicNetworkAccess takes precedence, and that Defender also reports on networkAcls.defaultAction, which is Allow here (https://learn.microsoft.com/azure/storage/common/storage-network-security-limitations#general-guidelines-and-limitations)."
        : "Why they can differ: Defender evaluates on its own schedule, so its verdict can be older than the setting, and its check can look at more than the fields azops reads" +
            (e.Rule is { Doc.Length: > 0 } rule ? $" (the setting is described at {Output.SafeText(rule.Doc)})." : ".");

    // Said beside a setting that the check does not flag, about the value itself.
    private static string About(SettingNote? note) => note == SettingNote.PublicAccessOff
        ? " Public network access is off, which Key Vault documents as blocking connections from public networks whatever the firewall says. Trusted Microsoft services can still pass when the vault lets them bypass the firewall (networkAcls.bypass), which azops does not read (https://learn.microsoft.com/azure/key-vault/general/network-security)."
        : "";

    private static string SeeItem(int? item) => item is { } number ? Safe.L($" Defender's verdict for the same check is Unhealthy: see item {number}.") : "";

    // Where to look for a public IP that is not on a network interface. Nothing of a network interface is said.
    private static (Fixed What, Fixed How) Holder(PublicIpHolder holder) => holder switch
    {
        PublicIpHolder.AzureFirewall => (Fixed.Of("an Azure Firewall"), Fixed.Of("What comes in through it is decided by the firewall. To check it yourself: in the portal, open the firewall (or its firewall policy) and review the DNAT rules.")),
        PublicIpHolder.Bastion => (Fixed.Of("an Azure Bastion host"), Fixed.Of("To check it yourself: in the portal, open the Bastion host and review its configuration, and the NSG of the subnet AzureBastionSubnet if it has one.")),
        PublicIpHolder.LoadBalancer => (Fixed.Of("a load balancer"), Fixed.Of("To check it yourself: in the portal, open the load balancer and review its inbound NAT rules and load-balancing rules, then the NSGs of the back-end network interfaces and subnets.")),
        PublicIpHolder.ApplicationGateway => (Fixed.Of("an application gateway"), Fixed.Of("To check it yourself: in the portal, open the application gateway and review its listeners and rules, its web application firewall policy if it has one, and the NSG of its subnet.")),
        PublicIpHolder.VirtualNetworkGateway => (Fixed.Of("a virtual network gateway (VPN or ExpressRoute)"), Fixed.Of("To check it yourself: in the portal, open the virtual network gateway and review its connections and its point-to-site configuration.")),
        PublicIpHolder.NatGateway => (Fixed.Of("a NAT gateway"), Fixed.Of("A NAT gateway is for outbound connections. To check it yourself: in the portal, open the NAT gateway and review which subnets use it.")),
        PublicIpHolder.NotReturned => (Fixed.Of("NotReturned"), Fixed.Of("To check it yourself: in the portal, open the public IP address > Overview > Associated to.")),
        _ => (Fixed.Of("a kind of resource azops does not name"), Fixed.Of("To check it yourself: in the portal, open the public IP address > Overview > Associated to, and review the rules of that resource."))
    };

    internal static Fixed HolderName(PublicIpHolder holder) => Holder(holder).What;

    // Said on a hit that comes from a read that was not complete: the value was read, the rest is not known.
    private static string Gap(NotCheckedWhy? gap) => gap is { } why
        ? Safe.L($" The read of the settings was not complete ({why}), so this is only what was read: azops can't say that the reply held nothing else for this resource.") : "";

    private static string Line(EvidenceLine e) => e.Kind switch
    {
        EvidenceKind.DefenderVerdict => (e.Name is { } named ? Safe.L($"Defender verdict for \"{named}\": {e.State ?? AssessmentState.Unrecognized}; status last changed {e.StatusChanged}; read {e.ReadAt}.")
                : Safe.L($"Defender verdict: {e.State ?? AssessmentState.Unrecognized}; status last changed {e.StatusChanged}; read {e.ReadAt}.")) +
            (e.Cause is { } cause && cause != AssessmentCause.NotGiven ? Safe.L($" Cause code {cause}.") : "") +
            (e.Risk is { } risk && risk != RiskLevel.NotGiven ? Safe.L($" Risk level {risk}.") : ""),
        EvidenceKind.DefenderNote => (e.Name is { } noted ? Safe.L($"Note: Defender's status for the same check (\"{noted}\") is {e.State ?? AssessmentState.Unrecognized} (last changed {e.StatusChanged}).")
                : Safe.L($"Note: Defender's status for the same check is {e.State ?? AssessmentState.Unrecognized} (last changed {e.StatusChanged}).")) +
            " It is not a verdict of Unhealthy and does not change the severity.",
        EvidenceKind.SettingUnconfirmed => Safe.L($"Setting read this time ({e.ReadAt}): ") + Fields(e.Fields) + Safe.L($". {Meaning(e.Note)}") + Gap(e.Gap),
        EvidenceKind.SettingHit when e.Fields is { Count: > 0 } => Safe.L($"Setting read this time ({e.ReadAt}): ") + Fields(e.Fields) + ". It meets the condition of the rule." + Gap(e.Gap),
        EvidenceKind.SettingHit => Safe.L($"Setting read this time ({e.ReadAt}): it meets the condition of the rule.") + Gap(e.Gap),
        EvidenceKind.SettingOpposite => "Setting read this time: the value is the opposite of what Defender reported for the same check" +
            (e.Rule is null ? "" : $" ({Rule(e.Rule)})") + (e.Fields is { Count: > 0 } ? ": " + Fields(e.Fields) : "") + ". The two disagree; Defender's verdict can be older than the setting.",
        EvidenceKind.SettingNotCompared => "Setting read this time" + (e.Rule is null ? "" : $" ({Rule(e.Rule)})") + (e.Fields is { Count: > 0 } ? ": " + Fields(e.Fields) : "") +
            Safe.L($". The Defender assessments were not read whole ({e.DefenderGap ?? NotCheckedWhy.Failed}), so azops can't tell that this is the only assessment of the check and does not set the value against the verdict. The severity stays Defender's."),
        EvidenceKind.SettingFieldUnknown => "Setting read this time: the field was not returned or has a value azops does not know" +
            (e.Rule is null ? "" : $" ({Rule(e.Rule)})") + (e.Fields is { Count: > 0 } ? ": " + Fields(e.Fields) : "") + ", so azops can't judge it from the setting. It is counted under Not checked.",
        EvidenceKind.SettingNotFlagged => "Setting read this time" + (e.Rule is null ? "" : $" ({Rule(e.Rule)})") + (e.Fields is { Count: > 0 } ? ": " + Fields(e.Fields) : "") +
            ". The setting check of azops does not flag this value, and Defender's verdict for the same check is Unhealthy. " + Differs(e) +
            " azops does not lower Defender's verdict: this item keeps its severity. The setting is also under Checked, none found.",
        EvidenceKind.SettingNotRead => "The setting of the same check" + (e.Rule is null ? "" : $" ({Rule(e.Rule)})") +
            Safe.L($" was not read by azops ({e.Gap ?? NotCheckedWhy.Failed}); see Not checked. The verdict on this item is Defender's alone."),
        _ => Safe.L($"Policy state: {e.Compliance ?? ComplianceState.Unrecognized}; assignment \"{e.Assignment}\"; evaluated {e.EvaluatedAt}; read {e.ReadAt}.")
    };

    public static IReadOnlyList<string> Lines(SecurityReport r)
    {
        var lines = new List<string> { Headline(r) };
        if (r.Status == SecurityStatus.NotChecked)
            return lines;
        lines.Add(Safe.L($"Complete and Partial describe the reads only: what this sign-in could see was read to the end, or not. Neither says what was found."));

        lines.Add("Coverage");
        foreach (var s in r.Sources)
            lines.Add(Safe.L($"- {Label(s.Source)}: {s.State}") + Error(s.HttpStatus, s.Code) + Safe.L($", {s.Rows} row{S(s.Rows)} in {s.Pages} page{S(s.Pages)}") +
                (s.NotUsed > 0 ? Safe.L($"; {s.NotUsed} more row{S(s.NotUsed)} of the reply {(s.NotUsed == 1 ? Fixed.Of("was") : Fixed.Of("were"))} not used.") : ".") +
                (s.State is SourceState.Complete ? "" : " " + Meaning(SecurityCheck.Why(s.State)).Text));
        if (r.Assessments is { } a)
            lines.Add(Safe.L($"- Assessment rows by status: Unhealthy {a.Unhealthy}, Healthy {a.Healthy}, NotApplicable {a.NotApplicable}, Unrecognized {a.Unrecognized}."));
        if (r.Policy is { } p)
            lines.Add(Safe.L($"- Policy state rows by value: NonCompliant {p.NonCompliant}, Compliant {p.Compliant}, Conflict {p.Conflict}, Exempt {p.Exempt}, Unknown {p.Unknown}, Error {p.Error}, Protected {p.Protected}, Unrecognized {p.Unrecognized}. Only Compliant counts as compliant."));
        if (r.PolicyDisplayNamesNotAsked is > 0 and var left)
            lines.Add(left == 1
                ? Safe.L($"- Policy display names: 1 more definition with a masked name was not asked for, because at most {SecurityCheck.NameLimit} are asked for in one run. Its item says that the name is masked.")
                : Safe.L($"- Policy display names: {left} more definitions with a masked name were not asked for, because at most {SecurityCheck.NameLimit} are asked for in one run. Their items say that the name is masked."));
        if (r.Plans is { } plans)
            lines.Add(Safe.L($"- Subscription-level Defender plan settings that were read: {plans.Standard} Standard, {plans.Free} Free, {plans.Unrecognized} not recognized.") +
                (plans is { ResourcePlan: { } plan, ResourcePlanTier: { } tier } ? Safe.L($" The plan for this resource type ({plan}) is {tier}.") : "") +
                " A plan setting is not evidence that assessments or alerts exist or can be read, and a setting on the resource itself can differ.");
        if (r.SettingsOfServer)
            lines.Add("- The resource is a SQL database. The setting checks read the settings of its logical server, not of the database; Defender and Policy rows are those of the database.");
        lines.Add(Safe.L($"- Defender and Policy data is not real time. Each item gives the time its status last changed; everything here was read at {r.ReadAt}."));

        lines.Add("Defender alerts");
        var alertSource = r.Sources.First(s => s.Source == SourceKind.DefenderAlerts);
        if (r.Alerts.Count == 0)
            lines.Add(Safe.L($"- No alert record was returned that matches this resource by Azure resource ID (period {r.AlertWindow ?? TimeSpan.Zero}). That does not mean there is no alert related to this resource.") +
                (alertSource.State is SourceState.Complete or SourceState.ZeroRows ? "" : Safe.L($" The read ended as {alertSource.State}.")));
        else
        {
            lines.Add(Safe.L($"- {r.Alerts.Count} alert{S(r.Alerts.Count)} matched this resource by Azure resource ID and started in the period ({r.AlertWindow ?? TimeSpan.Zero})") + (r.AlertsWithoutTime == 0 ? "" : Safe.L($", or have no start time azops can read ({r.AlertsWithoutTime})")) + Safe.L($". Alerts that name the resource in another way are not matched.") +
                (alertSource.State == SourceState.Complete ? "" : Safe.L($" The read ended as {alertSource.State}, so there can be more.")));
            foreach (var alert in r.Alerts)
                lines.Add(Safe.L($"  - \"{alert.Name}\" [{alert.Severity}] status {alert.State}, started {alert.Started}") + (alert.ConflictingRecords == 0 ? ""
                    : Safe.L($". The reply held {alert.ConflictingRecords} different records with this alert's ID. It is counted once") + (alert.State switch
                    {
                        AlertState.Active or AlertState.InProgress => ", and the record shown is the one that is still active and most severe.",
                        AlertState.Unrecognized => ". None of the records has a status that azops knows to be open, and the record shown is the most severe of those with a status azops can't recognize.",
                        _ => ". None of the records is still open, and the record shown is the most severe of them."
                    })));
        }

        // An item keeps the number it has in the JSON, also when items before it are not listed, so that a line that
        // points to "item 9" points to the same item in both.
        foreach (var (group, title) in new[] { (FindingClass.ConfirmedRisk, Fixed.Of("Confirmed risk")), (FindingClass.NeedsConfirmation, Fixed.Of("Needs confirmation")) })
        {
            var items = r.Findings.Where(f => f.Class == group).ToArray();
            var listed = items.Where(f => f.Listed).ToArray();
            lines.Add(items.Length == 0 ? Safe.L($"{title}: no item to list. That is not a finding of no risk; see Coverage and Not checked.")
                : listed.Length == items.Length ? Safe.L($"{title} ({items.Length} item{S(items.Length)}, all listed)")
                : Safe.L($"{title} ({items.Length} item{S(items.Length)}, {listed.Length} listed)"));
            foreach (var f in listed)
            {
                lines.Add(Safe.L($"{f.Number}. ") + Title(f, f.Number));
                foreach (var e in f.Evidence)
                    lines.Add("   " + Line(e));
                if (f.Contradiction)
                    lines.Add("   The two lines disagree, so this item needs confirmation whatever its severity.");
                if (f.SameDefinitionElsewhere)
                    lines.Add("   A Defender assessment and a policy state name the same policy definition. They are listed as two items.");
                if (f.SameNameUnconfirmed)
                    lines.Add("   A setting check and a Defender assessment have the same name. It is not confirmed that they are the same check, so they are two items.");
            }
        }
        if (r.Counts.NotListedTotal > 0)
            lines.Add(Safe.L($"Not listed: {r.Counts.NotListedTotal} item{S(r.Counts.NotListedTotal)} (") +
                string.Join(", ", r.Counts.NotListed.Select(n => n.Kind == FindingKind.Policy ? Safe.L($"policy state NonCompliant {n.Count}")
                    : Safe.L($"{n.Kind} {n.Severity} {n.Count}"))) +
                "). The JSON output has every item; in the portal, filter Defender for Cloud recommendations and Policy compliance to this resource.");
        if (r.Findings.Any(f => f.Listed && f.Evidence.Any(e => e.Risk is { } risk && risk != RiskLevel.NotGiven)))
            lines.Add("The severity in brackets is the one Defender gives the recommendation; Risk level is Defender's rating of this resource in its environment. The two can differ.");
        if (r.Findings.Any(f => f.Class == FindingClass.ConfirmedRisk))
            lines.Add("Confirmed means the record or the setting is as stated and its severity is High or Critical. It does not mean an attack is possible.");

        if (r.CheckedNoneFound.Count > 0)
        {
            lines.Add("Checked, none found");
            foreach (var n in r.CheckedNoneFound)
                lines.Add(n.Kind switch
                {
                    CheckedNoneKind.DefenderNoUnhealthy => Safe.L($"- Defender returned {n.Total} assessment{S(n.Total)} for this resource and none is unhealthy ({n.Healthy} healthy, {n.NotApplicable} not applicable)."),
                    CheckedNoneKind.PolicyAllCompliant => Safe.L($"- All {n.Total} policy state{S(n.Total)} returned for this resource are Compliant."),
                    _ => "- Check " + (n.Rule is null ? "" : Rule(n.Rule) + " ") + "found nothing to flag in the setting read this time" +
                        (n.Fields is { Count: > 0 } ? " (" + Fields(n.Fields) + ")" : "") + ". That is not Defender's verdict." + About(n.Note) + SeeItem(n.DefenderItem)
                });
        }

        lines.Add("Not checked");
        foreach (var n in r.NotChecked)
            lines.Add(Safe.L($"- {Label(n.What)}") + (n.Rule is null ? "" : " " + Rule(n.Rule)) +
                (n is { What: NotCheckedWhat.TypeSettings, Why: NotCheckedWhy.NotSupported } ? " (azops has no setting checks for this type)" : "") +
                Safe.L($": {n.Why}") + Error(n.HttpStatus, n.Code) +
                (n.Count is { } count ? Safe.L($", {count} row{S(count)}") : "") + (n.Fields is { Count: > 0 } ? " (" + Fields(n.Fields) + ")" : "") + Safe.L($". {Meaning(n.Why)}") +
                // A setting azops did not read comes with the way to look at it by hand. The text is the rule's own.
                (n.AttachedTo is { } holder ? " " + Holder(holder).How.Text
                    : n is { What: NotCheckedWhat.Setting, Rule.Confirm.Length: > 0 } ? " " + Output.SafeText(n.Rule.Confirm) : "") +
                (n.What == NotCheckedWhat.AccessRestrictions ? " To check it yourself: in the portal, open the app > Networking > Access restriction (the main site and the SCM site have a list each)." : "") +
                SeeItem(n.DefenderItem));

        lines.Add("Role assignments at or above this scope");
        if (r.RoleAssignments is { } roles)
            lines.Add(Safe.L($"- {roles.Total} role assignment{S(roles.Total)}: root {roles.Root}, management group {roles.ManagementGroup}, subscription {roles.Subscription}, resource group {roles.ResourceGroup}, resource {roles.Resource}. ") +
                Safe.L($"Principal types: User {roles.Users}, Group {roles.Groups}, ServicePrincipal {roles.ServicePrincipals}, other {roles.OtherPrincipals}, not recognized {roles.PrincipalUnrecognized}. ") +
                Safe.L($"Built-in privileged roles: Owner {roles.Owner}, Contributor {roles.Contributor}, User Access Administrator {roles.UserAccessAdministrator}, Role Based Access Control Administrator {roles.RoleBasedAccessControlAdministrator}; role not identified {roles.RoleNotIdentified} (the row has no role definition ID that azops can read, so it is in none of the four numbers). ") +
                Safe.L($"Rows of the reply that are in none of these numbers: {roles.ScopeElsewhere} with a scope that is not this resource or above it, {roles.ScopeUnrecognized} with a scope azops can't recognize. ") +
                (roles.Conflicting + roles.IdMismatch + roles.NotObjects == 0 ? "" : Safe.L($"Rows that were not used and are in none of these numbers either: {roles.Conflicting} that share an assignment ID and differ in scope, role or principal, {roles.IdMismatch} whose ID or type is not that of an assignment at the scope the row gives, {roles.NotObjects} that were not objects. While any of the three is above 0, no number here is known to be whole, a 0 included. ")) +
                "This is not a list of who has access: group members, eligible (PIM) assignments, deny assignments, classic administrators and data-plane permissions were not read. azops does not judge these numbers.");
        else
            lines.Add("- Not read; see Not checked. No number is given, because none is known.");
        return lines;
    }
}
