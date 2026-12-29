using System.Text.Json;

namespace AzOps.Tests;

// Synthetic resources and replies for the setting checks. No name, ID or address here belongs to a real environment.
internal static class Cfg
{
    private const string Rg = $"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers";
    public const string Storage = $"{Rg}/Microsoft.Storage/storageAccounts/stexample01";
    public const string Vault = $"{Rg}/Microsoft.KeyVault/vaults/kv-example-01";
    public const string Site = $"{Rg}/Microsoft.Web/sites/app-example-01";
    public const string Slot = $"{Site}/slots/staging";
    public const string Server = $"{Rg}/Microsoft.Sql/servers/sql-example-01";
    public const string Database = $"{Server}/databases/db-example";
    public const string StorageType = "microsoft.storage/storageaccounts";
    public const string VaultType = "microsoft.keyvault/vaults";
    public const string SiteType = "microsoft.web/sites";
    public const string SlotType = "microsoft.web/sites/slots";
    public const string ServerType = "microsoft.sql/servers";
    public const string DatabaseType = "microsoft.sql/servers/databases";

    /// <summary>Marks a field that is left out of a row.</summary>
    public static readonly object Absent = new();

    private static string J(object value) => JsonSerializer.Serialize(value);

    /// <summary>The fields of a row in which no rule is met, by resource type.</summary>
    public static Dictionary<string, object?> Good(string type) => type switch
    {
        StorageType => new()
        {
            ["supportsHttpsTrafficOnly"] = true, ["allowBlobPublicAccess"] = false, ["publicNetworkAccess"] = "Enabled", ["defaultAction"] = "Deny",
            ["ipRuleCount"] = 2, ["virtualNetworkRuleCount"] = 1, ["bypass"] = "AzureServices", ["minimumTlsVersion"] = "TLS1_2", ["allowSharedKeyAccess"] = false
        },
        VaultType => new()
        {
            ["enablePurgeProtection"] = true, ["enableSoftDelete"] = true, ["publicNetworkAccess"] = "Enabled", ["defaultAction"] = "Deny",
            ["ipRuleCount"] = 1, ["virtualNetworkRuleCount"] = 0, ["enableRbacAuthorization"] = true, ["accessPolicyCount"] = 0
        },
        SiteType or SlotType => new() { ["resourceKind"] = "app,linux", ["httpsOnly"] = true, ["identityType"] = "SystemAssigned" },
        _ => new()
        {
            ["publicNetworkAccess"] = "Disabled", ["minimalTlsVersion"] = "1.2", ["administratorType"] = "ActiveDirectory",
            ["hasAdministratorSid"] = true, ["azureADOnlyAuthentication"] = true
        }
    };

    public static string Row(string id, string type, params (string Field, object? Value)[] changes)
    {
        var fields = Good(type);
        foreach (var (field, value) in changes)
            if (ReferenceEquals(value, Absent))
                fields.Remove(field);
            else
                fields[field] = value;
        return J(new Dictionary<string, object?>(fields) { ["id"] = id, ["type"] = type });
    }

    /// <summary>The row of the web configuration as the Resource Graph query returns it: the ID, the type, and the four fields it projects.</summary>
    public static string Config(string site, bool slot = false, object? tls = null, object? scm = null, object? ftps = null, object? debug = null,
        string? id = null, string? type = null)
    {
        var row = new Dictionary<string, object?>
        {
            ["id"] = id ?? site + "/config/web", ["type"] = type ?? (slot ? "microsoft.web/sites/slots/config" : "microsoft.web/sites/config"),
            ["minTlsVersion"] = tls ?? "1.2", ["scmMinTlsVersion"] = scm ?? "1.2", ["ftpsState"] = ftps ?? "FtpsOnly", ["remoteDebuggingEnabled"] = debug ?? false
        };
        foreach (var key in row.Where(p => ReferenceEquals(p.Value, Absent)).Select(p => p.Key).ToArray())
            row.Remove(key);
        return J(row);
    }

    public static string Firewall(string name, string start, string end, string? server = null) => J(new
    {
        id = $"{server ?? Server}/firewallRules/{name}", type = "Microsoft.Sql/servers/firewallRules", properties = new { startIpAddress = start, endIpAddress = end }
    });

    public static string Diagnostic(string name, params (string? Category, string? Group, object? Enabled)[] logs) => J(new
    {
        id = $"{Vault}/providers/microsoft.insights/diagnosticSettings/{name}".ToLowerInvariant(), type = "Microsoft.Insights/diagnosticSettings",
        properties = new { logs = logs.Select(l => new Dictionary<string, object?> { ["category"] = l.Category, ["categoryGroup"] = l.Group, ["enabled"] = l.Enabled }) }
    });

    public static string Type(string id) => id == Storage ? StorageType : id == Vault ? VaultType : id == Site ? SiteType : id == Slot ? SlotType
        : id == Server ? ServerType : DatabaseType;

    /// <summary>The replies of the ARM reads of a type in which no rule is met.</summary>
    public static Dictionary<SourceKind, SecurityRead> GoodArm(string id) => Type(id) switch
    {
        VaultType => new() { [SourceKind.DiagnosticSettings] = Sec.Rows(Diagnostic("to-workspace", ("AuditEvent", null, true))) },
        SiteType => new() { [SourceKind.SiteConfig] = Sec.Rows(Config(Site)) },
        SlotType => new() { [SourceKind.SiteConfig] = Sec.Rows(Config(Slot, slot: true)) },
        ServerType or DatabaseType => new() { [SourceKind.SqlFirewallRules] = Sec.Zero },
        _ => []
    };

    /// <summary>The evidence for a resource: its row from Resource Graph (null means the good row) and the ARM reads that differ from the good ones.</summary>
    public static SecurityEvidence Evidence(string id, SecurityRead? row = null, SecurityRead? assessments = null, params (SourceKind Source, SecurityRead Read)[] arm) =>
        Apply(Sec.Ev(assessments: assessments, type: Type(id)), id, row, arm);

    /// <summary>Evidence of the general sources, made to be about the resource, with the setting checks of the resource added.</summary>
    public static SecurityEvidence Apply(SecurityEvidence general, string id, SecurityRead? row = null, params (SourceKind Source, SecurityRead Read)[] arm)
    {
        var type = Type(id);
        var plan = SecurityRules.Plan(id, type)!;
        var reads = GoodArm(id);
        reads[SourceKind.ResourceSettings] = row ?? Sec.Rows(Row(plan.TargetId, plan.TargetType));
        foreach (var (source, read) in arm)
            reads[source] = read;
        return SecurityRules.Apply(general with { Id = id, Type = type }, plan, reads);
    }

    public static SecurityReport Report(string id, SecurityRead? row = null, SecurityRead? assessments = null, params (SourceKind Source, SecurityRead Read)[] arm) =>
        SecurityCheck.Evaluate(Evidence(id, row, assessments, arm));

    public static SecurityReport With(string id, params (string Field, object? Value)[] changes)
    {
        var plan = SecurityRules.Plan(id, Type(id))!;
        return Report(id, Sec.Rows(Row(plan.TargetId, plan.TargetType, changes)));
    }

    public static Finding? Found(SecurityReport r, string rule) => r.Findings.SingleOrDefault(f => f.Rule?.Id == rule);
    public static CheckedNone? None(SecurityReport r, string rule) => r.CheckedNoneFound.SingleOrDefault(n => n.Rule?.Id == rule);
    public static NotCheckedItem? Unchecked(SecurityReport r, string rule) => r.NotChecked.SingleOrDefault(n => n.Rule?.Id == rule);

    /// <summary>Hit, NoHit, FieldUnknown or NotRead: where the rule ended up in the report. A rule is in exactly one place.</summary>
    public static string Where(SecurityReport r, string rule)
    {
        var places = new List<string>();
        if (Found(r, rule) is { } found)
            places.Add(found.Evidence[0].Kind == EvidenceKind.SettingUnconfirmed ? "Unconfirmed" : "Hit");
        if (None(r, rule) is not null)
            places.Add("NoHit");
        if (Unchecked(r, rule) is { } n)
            places.Add(n.Why == NotCheckedWhy.FieldUnknown ? "FieldUnknown" : "NotRead");
        return string.Join("+", places);
    }

    public static string Fields(IEnumerable<SettingField> fields) => string.Join("; ", fields.Select(f => $"{f.Field} = {f.Value}"));
}

public sealed class SecuritySettingsTests
{
    private const string Marker = "ZZ-MARKER-9f3e";

    private static object? Value(string text) => text switch
    {
        "absent" => Cfg.Absent, "null" => null, "true" => true, "false" => false,
        _ when text.StartsWith('#') => int.Parse(text[1..]),
        _ => text
    };

    // One line per case: the resource, the rule, the fields that differ from a row in which nothing is met, and where the rule must end up.
    [Theory]
    // Storage
    [InlineData("storage", "S1", "supportsHttpsTrafficOnly=false", "Hit")]
    [InlineData("storage", "S1", "", "NoHit")]
    [InlineData("storage", "S1", "supportsHttpsTrafficOnly=absent", "FieldUnknown")]
    [InlineData("storage", "S1", "supportsHttpsTrafficOnly=null", "FieldUnknown")]
    [InlineData("storage", "S1", "supportsHttpsTrafficOnly=no", "FieldUnknown")]
    [InlineData("storage", "S2", "allowBlobPublicAccess=true", "Hit")]
    [InlineData("storage", "S2", "", "NoHit")]
    [InlineData("storage", "S2", "allowBlobPublicAccess=absent", "FieldUnknown")]
    [InlineData("storage", "S3", "defaultAction=Allow", "Hit")]
    [InlineData("storage", "S3", "", "NoHit")]
    [InlineData("storage", "S3", "defaultAction=Allow;publicNetworkAccess=Disabled", "NoHit")]
    [InlineData("storage", "S3", "defaultAction=Allow;publicNetworkAccess=SecuredByPerimeter", "Unconfirmed")]
    [InlineData("storage", "S3", "defaultAction=absent", "FieldUnknown")]
    [InlineData("storage", "S3", "defaultAction=Allow;publicNetworkAccess=absent", "FieldUnknown")]
    [InlineData("storage", "S3", "defaultAction=Allow;publicNetworkAccess=Sometimes", "FieldUnknown")]
    [InlineData("storage", "S4", "minimumTlsVersion=TLS1_0", "Hit")]
    [InlineData("storage", "S4", "minimumTlsVersion=TLS1_1", "Hit")]
    [InlineData("storage", "S4", "minimumTlsVersion=TLS1_3", "NoHit")]
    [InlineData("storage", "S4", "", "NoHit")]
    [InlineData("storage", "S4", "minimumTlsVersion=absent", "FieldUnknown")]
    [InlineData("storage", "S4", "minimumTlsVersion=TLS9_9", "FieldUnknown")]
    [InlineData("storage", "S5", "allowSharedKeyAccess=true", "Hit")]
    [InlineData("storage", "S5", "", "NoHit")]
    [InlineData("storage", "S5", "allowSharedKeyAccess=absent", "FieldUnknown")]
    // Key Vault
    [InlineData("vault", "K1", "enablePurgeProtection=false", "Hit")]
    [InlineData("vault", "K1", "", "NoHit")]
    [InlineData("vault", "K1", "enablePurgeProtection=absent", "Unconfirmed")]
    [InlineData("vault", "K1", "enablePurgeProtection=null", "Unconfirmed")]
    [InlineData("vault", "K1", "enablePurgeProtection=absent;enableSoftDelete=false", "Unconfirmed")]
    [InlineData("vault", "K1", "enablePurgeProtection=absent;enableSoftDelete=absent", "FieldUnknown")]
    [InlineData("vault", "K1", "enablePurgeProtection=absent;enableSoftDelete=yes", "FieldUnknown")]
    [InlineData("vault", "K1", "enablePurgeProtection=no", "FieldUnknown")]
    [InlineData("vault", "K1", "enablePurgeProtection=#0", "FieldUnknown")]
    [InlineData("vault", "K2", "enableSoftDelete=false", "Hit")]
    [InlineData("vault", "K2", "", "NoHit")]
    [InlineData("vault", "K2", "enableSoftDelete=absent", "FieldUnknown")]
    [InlineData("vault", "K3", "defaultAction=Allow", "Hit")]
    [InlineData("vault", "K3", "", "NoHit")]
    [InlineData("vault", "K3", "defaultAction=Allow;publicNetworkAccess=Disabled", "NoHit")]
    [InlineData("vault", "K3", "defaultAction=absent", "FieldUnknown")]
    [InlineData("vault", "K3", "defaultAction=Allow;publicNetworkAccess=absent", "FieldUnknown")]
    [InlineData("vault", "K4", "enableRbacAuthorization=false", "Hit")]
    [InlineData("vault", "K4", "", "NoHit")]
    [InlineData("vault", "K4", "enableRbacAuthorization=absent", "FieldUnknown")]
    // App Service: the fields of the site's own row
    [InlineData("site", "A1", "httpsOnly=false", "Hit")]
    [InlineData("site", "A1", "", "NoHit")]
    [InlineData("site", "A1", "httpsOnly=absent", "FieldUnknown")]
    [InlineData("site", "A5", "identityType=None", "Hit")]
    [InlineData("site", "A5", "", "NoHit")]
    [InlineData("site", "A5", "identityType=UserAssigned", "NoHit")]
    [InlineData("site", "A5", "identityType=absent", "FieldUnknown")]
    [InlineData("site", "A5", "identityType=Borrowed", "FieldUnknown")]
    [InlineData("slot", "A1", "httpsOnly=false", "Hit")]
    [InlineData("slot", "A1", "", "NoHit")]
    [InlineData("slot", "A5", "identityType=absent", "FieldUnknown")]
    // Azure SQL logical server, and a database, which is judged by its server
    [InlineData("server", "Q1", "publicNetworkAccess=Enabled", "Hit")]
    [InlineData("server", "Q1", "", "NoHit")]
    [InlineData("server", "Q1", "publicNetworkAccess=SecuredByPerimeter", "Unconfirmed")]
    [InlineData("server", "Q1", "publicNetworkAccess=absent", "FieldUnknown")]
    [InlineData("server", "Q1", "publicNetworkAccess=Maybe", "FieldUnknown")]
    [InlineData("database", "Q1", "publicNetworkAccess=Enabled", "Hit")]
    [InlineData("server", "Q3a", "", "NoHit")]
    [InlineData("server", "Q3a", "hasAdministratorSid=#1", "NoHit")]
    [InlineData("server", "Q3a", "hasAdministratorSid=#0", "FieldUnknown")]
    [InlineData("server", "Q3a", "hasAdministratorSid=#2", "FieldUnknown")]
    [InlineData("server", "Q3a", "administratorType=absent", "FieldUnknown")]
    [InlineData("server", "Q3a", "hasAdministratorSid=false", "FieldUnknown")]
    [InlineData("server", "Q3a", "administratorType=Other", "FieldUnknown")]
    [InlineData("server", "Q3b", "azureADOnlyAuthentication=false", "Hit")]
    [InlineData("server", "Q3b", "", "NoHit")]
    [InlineData("server", "Q3b", "azureADOnlyAuthentication=absent", "FieldUnknown")]
    [InlineData("server", "Q4", "minimalTlsVersion=1.0", "Hit")]
    [InlineData("server", "Q4", "minimalTlsVersion=1.1", "Hit")]
    [InlineData("server", "Q4", "", "NoHit")]
    [InlineData("server", "Q4", "minimalTlsVersion=1.3", "NoHit")]
    [InlineData("server", "Q4", "minimalTlsVersion=None", "Unconfirmed")]
    [InlineData("server", "Q4", "minimalTlsVersion=none", "Unconfirmed")]
    [InlineData("server", "Q4", "minimalTlsVersion=null", "FieldUnknown")]
    [InlineData("database", "Q4", "minimalTlsVersion=None", "Unconfirmed")]
    [InlineData("server", "Q4", "minimalTlsVersion=absent", "FieldUnknown")]
    [InlineData("server", "Q4", "minimalTlsVersion=0.9", "FieldUnknown")]
    public void EveryRuleOfTheResourceRowHasAHitANoHitAndAnUnknownField(string resource, string rule, string changes, string expected)
    {
        var id = Id(resource);
        var edits = changes.Split(';', StringSplitOptions.RemoveEmptyEntries).Select(c => c.Split('=')).Select(c => (c[0], Value(c[1]))).ToArray();
        var report = Cfg.With(id, edits);
        Assert.Equal(expected, Cfg.Where(report, rule));
        // Every other rule of the type is still judged: one field decides one rule (S3 and K3 read two fields).
        Assert.All(SecurityRules.For(Cfg.Type(id)).Select(r => r.Id), other =>
        {
            // Q5 is the one rule that is never read: its reply could hold a storage key.
            if (other == "Q5")
                Assert.Equal("NotRead", Cfg.Where(report, other));
            else
                Assert.Contains(Cfg.Where(report, other), new[] { "Hit", "NoHit", "FieldUnknown", "Unconfirmed" });
        });
        // What needs confirmation is never a confirmed risk on its own.
        if (expected == "Unconfirmed")
            Assert.Equal(FindingClass.NeedsConfirmation, Cfg.Found(report, rule)!.Class);
        // A value outside the known set is never printed.
        var printed = Sec.Everything(report);
        foreach (var raw in new[] { "Sometimes", "TLS9_9", "Borrowed", "Maybe", "Other", "0.9" })
            Assert.DoesNotContain($"= {raw}", printed);
        Assert.DoesNotContain("\"no\"", printed);
    }

    private static string Id(string resource) => resource switch
    {
        "storage" => Cfg.Storage, "vault" => Cfg.Vault, "site" => Cfg.Site, "slot" => Cfg.Slot, "server" => Cfg.Server, _ => Cfg.Database
    };

    [Theory]
    [InlineData("site", "A2", "tls", "1.0", "Hit")]
    [InlineData("site", "A2", "tls", "1.1", "Hit")]
    [InlineData("site", "A2", "tls", "1.3", "NoHit")]
    [InlineData("site", "A2", "tls", "absent", "FieldUnknown")]
    [InlineData("site", "A2", "tls", "0.5", "FieldUnknown")]
    [InlineData("site", "A2s", "scm", "1.0", "Hit")]
    [InlineData("site", "A2s", "scm", "1.2", "NoHit")]
    [InlineData("site", "A2s", "scm", "absent", "FieldUnknown")]
    [InlineData("site", "A3", "ftps", "AllAllowed", "Hit")]
    [InlineData("site", "A3", "ftps", "Disabled", "NoHit")]
    [InlineData("site", "A3", "ftps", "absent", "FieldUnknown")]
    [InlineData("site", "A3", "ftps", "Anything", "FieldUnknown")]
    [InlineData("site", "A4", "debug", "true", "Hit")]
    [InlineData("site", "A4", "debug", "false", "NoHit")]
    [InlineData("site", "A4", "debug", "absent", "FieldUnknown")]
    [InlineData("slot", "A2", "tls", "1.0", "Hit")]
    [InlineData("slot", "A2s", "scm", "1.1", "Hit")]
    [InlineData("slot", "A3", "ftps", "FtpsOnly", "NoHit")]
    [InlineData("slot", "A4", "debug", "absent", "FieldUnknown")]
    public void EveryRuleOfTheSiteConfigurationHasAHitANoHitAndAnUnknownField(string resource, string rule, string field, string value, string expected)
    {
        var id = Id(resource);
        var slot = resource == "slot";
        var v = Value(value);
        var config = Cfg.Config(id, slot, tls: field == "tls" ? v : null, scm: field == "scm" ? v : null, ftps: field == "ftps" ? v : null, debug: field == "debug" ? v : null);
        var report = Cfg.Report(id, arm: (SourceKind.SiteConfig, Sec.Rows(config)));
        Assert.Equal(expected, Cfg.Where(report, rule));
        // The web site and the SCM site are two checks: one never decides the other.
        foreach (var other in new[] { "A2", "A2s", "A3", "A4" }.Where(o => o != rule))
            Assert.Equal("NoHit", Cfg.Where(report, other));
        Assert.DoesNotContain("0.5", Sec.Everything(report));
        Assert.DoesNotContain("Anything", Sec.Everything(report));
    }

    [Fact]
    public void AnAppAndAFunctionAppAreNamedApartAndASlotIsNeverMergedWithADefenderAssessment()
    {
        var web = Cfg.With(Cfg.Site, ("httpsOnly", false));
        var function = Cfg.With(Cfg.Site, ("httpsOnly", false), ("resourceKind", "functionapp,linux"));
        Assert.Equal("Web Application should only be accessible over HTTPS", Cfg.Found(web, "A1")!.Rule!.Name);
        Assert.Equal("Function App should only be accessible over HTTPS", Cfg.Found(function, "A1")!.Rule!.Name);
        Assert.NotEqual(Cfg.Found(web, "A1")!.Rule!.AssessmentKey, Cfg.Found(function, "A1")!.Rule!.AssessmentKey);
        Assert.NotNull(Cfg.Found(web, "A1")!.Rule!.AssessmentKey);
        // The kind is not known: the check is still made, under a name that claims neither, and without a key.
        var unknown = Cfg.With(Cfg.Site, ("httpsOnly", false), ("resourceKind", Cfg.Absent));
        Assert.Equal("App Service app should only be accessible over HTTPS", Cfg.Found(unknown, "A1")!.Rule!.Name);
        Assert.Null(Cfg.Found(unknown, "A1")!.Rule!.AssessmentKey);
        // A slot has no assessment key in the table.
        Assert.All(SecurityRules.For(Cfg.SlotType), r => Assert.Null(r.AssessmentKey));
        var slot = Cfg.With(Cfg.Slot, ("httpsOnly", false));
        Assert.Null(Cfg.Found(slot, "A1")!.Rule!.AssessmentKey);
        Assert.All(SecurityRules.For(Cfg.SiteType), r => Assert.Equal(Severity.NotRated, r.Severity));
    }

    [Fact]
    public void AHitShowsTheFieldAndItsValueAndTheNetworkRuleShowsCountsOnly()
    {
        var report = Cfg.With(Cfg.Storage, ("defaultAction", "Allow"), ("supportsHttpsTrafficOnly", false), ("bypass", "Logging, Metrics"));
        var text = Sec.Text(report);
        Assert.Contains("supportsHttpsTrafficOnly = false", text);
        Assert.Equal("publicNetworkAccess = Enabled; networkAcls.defaultAction = Allow; networkAcls.ipRules (count) = 2; networkAcls.virtualNetworkRules (count) = 1; networkAcls.bypass = Logging, Metrics",
            Cfg.Fields(Cfg.Found(report, "S3")!.Evidence[0].Fields!));
        // An unknown part of the bypass list is not copied.
        var odd = Cfg.With(Cfg.Storage, ("defaultAction", "Allow"), ("bypass", $"Logging, {Marker}"), ("ipRuleCount", Marker));
        Assert.Equal("Hit", Cfg.Where(odd, "S3"));
        Assert.Contains("networkAcls.bypass = Unrecognized", Sec.Text(odd));
        Assert.Contains("networkAcls.ipRules (count) = NotReturned", Sec.Text(odd));
        Assert.DoesNotContain(Marker, Sec.Everything(odd));
        // S1 is High and confirmed; S3 is Medium and needs confirmation.
        Assert.Equal((FindingClass.ConfirmedRisk, Severity.High), (Cfg.Found(report, "S1")!.Class, Cfg.Found(report, "S1")!.Severity));
        Assert.Equal((FindingClass.NeedsConfirmation, Severity.Medium), (Cfg.Found(report, "S3")!.Class, Cfg.Found(report, "S3")!.Severity));
        // S4 comes from Policy and has no severity.
        var tls = Cfg.With(Cfg.Storage, ("minimumTlsVersion", "TLS1_0"));
        Assert.Equal((FindingClass.NeedsConfirmation, Severity.NotRated), (Cfg.Found(tls, "S4")!.Class, Cfg.Found(tls, "S4")!.Severity));
        Assert.Contains("minimumTlsVersion = TLS1_0", Sec.Text(tls));
    }

    [Fact]
    public void AFieldThatIsMissingIsSaidToBeMissingAndIsNeverCalledSafe()
    {
        var report = Cfg.With(Cfg.Vault, ("enableSoftDelete", Cfg.Absent), ("defaultAction", Cfg.Absent));
        var text = Sec.Text(report);
        Assert.Contains("- Setting K2 \"Key vaults should have soft delete enabled\": FieldUnknown (enableSoftDelete = NotReturned). A field was not returned or has a value azops does not know.", text);
        Assert.Contains("networkAcls.defaultAction = NotReturned", text);
        Assert.Null(Cfg.None(report, "K2"));
        Assert.Null(Cfg.None(report, "K3"));
        var json = SecurityOutput.Json(report);
        Assert.Contains("\"field\":\"enableSoftDelete\",\"value\":\"NotReturned\"", json);
    }

    [Fact]
    public void AVaultWithoutThePurgeProtectionFieldNeedsConfirmationAndSaysWhyAndHowToConfirm()
    {
        var k1 = SecurityRules.For(Cfg.VaultType).Single(r => r.Id == "K1");
        var row = Sec.Rows(Cfg.Row(Cfg.Vault, Cfg.VaultType, ("enablePurgeProtection", Cfg.Absent)));
        // No assessment: one item that needs confirmation, with the reason and the way to confirm.
        var alone = Cfg.Report(Cfg.Vault, row);
        var item = Cfg.Found(alone, "K1")!;
        Assert.Equal((FindingClass.NeedsConfirmation, Severity.Medium, 0), (item.Class, item.Severity, alone.Counts.ConfirmedRisk));
        Assert.Equal("enablePurgeProtection = NotReturned; enableSoftDelete = true", Cfg.Fields(item.Evidence[0].Fields!));
        var text = Sec.Text(alone);
        Assert.Contains("enablePurgeProtection = NotReturned; enableSoftDelete = true. azops read no value for purge protection, so this is not a confirmed setting.", text);
        Assert.Contains("So it is probably off. To confirm: in the portal, open the key vault > Properties > Purge protection, or run: az keyvault show --name <vault-name> --query properties.enablePurgeProtection", text);
        Assert.DoesNotContain("It meets the condition of the rule", text.Split('\n').Single(l => l.Contains("enablePurgeProtection")));
        Assert.Null(Cfg.Unchecked(alone, "K1"));
        Assert.Contains("\"note\":\"PurgeProtectionNotReturned\"", SecurityOutput.Json(alone));

        // The assessment with the key of K1 is Unhealthy: one item, both lines.
        var unhealthy = Cfg.Report(Cfg.Vault, row, Sec.Rows(Sec.Assessment(k1.AssessmentKey!, "Key vaults should have deletion protection enabled", severity: "Medium", resource: Cfg.Vault)));
        Assert.Equal([EvidenceKind.SettingUnconfirmed, EvidenceKind.DefenderVerdict], Assert.Single(unhealthy.Findings).Evidence.Select(e => e.Kind));
        // The assessment is Healthy: the setting item stays and shows Defender's status as a note. Neither hides the other.
        var healthy = Cfg.Report(Cfg.Vault, row, Sec.Rows(Sec.Assessment(k1.AssessmentKey!, "Key vaults should have deletion protection enabled", "Healthy", "Medium", resource: Cfg.Vault)));
        var both = Assert.Single(healthy.Findings);
        Assert.Equal([EvidenceKind.SettingUnconfirmed, EvidenceKind.DefenderNote], both.Evidence.Select(e => e.Kind));
        Assert.Equal(FindingClass.NeedsConfirmation, both.Class);
        Assert.Contains("Note: Defender's status for the same check (\"Key vaults should have deletion protection enabled\") is Healthy", Sec.Text(healthy));
        Assert.Contains("none is unhealthy", Sec.Text(healthy));
        // A High assessment of another key, or a Healthy one with High severity, never makes this a confirmed risk.
        var high = Cfg.Report(Cfg.Vault, row, Sec.Rows(Sec.Assessment(k1.AssessmentKey!, "Key vaults should have deletion protection enabled", "Healthy", "High", resource: Cfg.Vault)));
        Assert.Equal(0, high.Counts.ConfirmedRisk);

        // The row was not read, is not this vault's, or the read failed: nothing of this applies.
        foreach (var read in new[] { Sec.Zero, SecurityRead.Failure(ReadProblem.Denied), Sec.Rows(Cfg.Row(Cfg.Vault.Replace("kv-example-01", "kv-example-02"), Cfg.VaultType, ("enablePurgeProtection", Cfg.Absent))) })
        {
            var unread = Cfg.Report(Cfg.Vault, read);
            Assert.Equal("NotRead", Cfg.Where(unread, "K1"));
            Assert.DoesNotContain("probably off", Sec.Text(unread));
        }
    }

    [Fact]
    public void ASqlServerWithoutAMinimumTlsVersionNeedsConfirmationAndIsNeverCalledSafe()
    {
        var report = Cfg.With(Cfg.Server, ("minimalTlsVersion", "None"));
        var item = Cfg.Found(report, "Q4")!;
        Assert.Equal((FindingClass.NeedsConfirmation, Severity.Medium), (item.Class, item.Severity));
        Assert.Null(Cfg.None(report, "Q4"));
        Assert.Contains("minimalTlsVersion = None. The server sets no minimum TLS version of its own, so azops can't say which versions it accepts. To confirm: in the portal, open the SQL server > Networking > Connectivity > Minimum TLS version.", Sec.Text(report));
        Assert.Contains("\"note\":\"NoMinimumTlsVersion\"", SecurityOutput.Json(report));
        // With the Unhealthy assessment of the same key on the server it is one item.
        var q4 = SecurityRules.For(Cfg.ServerType).Single(r => r.Id == "Q4");
        var merged = Cfg.Report(Cfg.Server, Sec.Rows(Cfg.Row(Cfg.Server, Cfg.ServerType, ("minimalTlsVersion", "None"))),
            Sec.Rows(Sec.Assessment(q4.AssessmentKey!, "Azure SQL Database should be running TLS version 1.2 or newer", severity: "Medium", resource: Cfg.Server)));
        Assert.Equal([EvidenceKind.SettingUnconfirmed, EvidenceKind.DefenderVerdict], Assert.Single(merged.Findings).Evidence.Select(e => e.Kind));
    }

    [Fact]
    public void AListedWordIsMatchedWithoutRegardToCaseAndPrintedTheWayTheRuleSpellsIt()
    {
        var lower = Sec.Text(Cfg.With(Cfg.Server, ("minimalTlsVersion", "none"), ("publicNetworkAccess", "ENABLED")));
        Assert.Contains("minimalTlsVersion = None.", lower);
        Assert.Contains("publicNetworkAccess = Enabled", lower);
        Assert.DoesNotContain("= none", lower);
        Assert.DoesNotContain("ENABLED", lower);
        Assert.Equal("Hit", Cfg.Where(Cfg.With(Cfg.Server, ("publicNetworkAccess", "eNaBlEd")), "Q1"));
        // A word that only looks like a listed one is not one.
        Assert.Equal("FieldUnknown", Cfg.Where(Cfg.With(Cfg.Server, ("minimalTlsVersion", "None ")), "Q4"));
    }

    [Fact]
    public void ARuleFromPolicyIsMergedOnlyOnTheSameResourceAndKeyAndNeverContradicts()
    {
        Assert.All(SecurityRules.All.Where(r => r.Severity == Severity.NotRated), r => Assert.False(r.CanContradict, r.Id));
        var k5 = SecurityRules.For(Cfg.VaultType).Single(r => r.Id == "K5");
        var noLogs = (SourceKind.DiagnosticSettings, new SecurityRead([], 1, ReadProblem.None));
        // Same resource and same key: one item.
        var same = Cfg.Report(Cfg.Vault, null, Sec.Rows(Sec.Assessment(k5.AssessmentKey!, "Diagnostic logs in Key Vault should be enabled", severity: "Low", resource: Cfg.Vault)), noLogs);
        Assert.Equal((Severity.Low, 2), (Assert.Single(same.Findings).Severity, same.Findings[0].Evidence.Count));
        // The key on a row of another resource: the row is not used, so nothing is merged.
        var elsewhere = Cfg.Report(Cfg.Vault, null, Sec.Rows(Sec.Assessment(k5.AssessmentKey!, "Diagnostic logs in Key Vault should be enabled", severity: "Low", resource: Cfg.Storage)), noLogs);
        Assert.Equal((Severity.NotRated, 1), (Assert.Single(elsewhere.Findings).Severity, elsewhere.Findings[0].Evidence.Count));
        // Another key on the same resource: two items.
        var otherKey = Cfg.Report(Cfg.Vault, null, Sec.Rows(Sec.Assessment("00000000-0000-0000-0000-00000000abcd", "Example recommendation", severity: "Low", resource: Cfg.Vault)), noLogs);
        Assert.Equal(2, otherKey.Findings.Count);
        // An Unhealthy assessment with the key and a setting that meets no rule: Defender's item stays as it is, without a contradiction.
        var noHit = Cfg.Report(Cfg.Vault, assessments: Sec.Rows(Sec.Assessment(k5.AssessmentKey!, "Diagnostic logs in Key Vault should be enabled", severity: "High", resource: Cfg.Vault)));
        Assert.Equal((false, FindingClass.ConfirmedRisk), (Assert.Single(noHit.Findings).Contradiction, noHit.Findings[0].Class));
    }

    [Fact]
    public void RbacOffReportsOnlyTheNumberOfAccessPolicies()
    {
        var report = Cfg.With(Cfg.Vault, ("enableRbacAuthorization", false), ("accessPolicyCount", 3));
        Assert.Equal((FindingClass.ConfirmedRisk, Severity.High), (Cfg.Found(report, "K4")!.Class, Cfg.Found(report, "K4")!.Severity));
        Assert.Equal("enableRbacAuthorization = false; accessPolicies (count) = 3", Cfg.Fields(Cfg.Found(report, "K4")!.Evidence[0].Fields!));
    }

    // ---- merging with Defender and contradiction, with the table as it is (cases 15, 16, 63) ----

    private static string Assessed(string id, string key, string name, string code = "Unhealthy", string severity = "High") =>
        Sec.Assessment(key, name, code, severity, resource: id);

    [Fact]
    public void T15_AHitAndAnUnhealthyAssessmentWithTheKeyOfTheTableAreOneItem()
    {
        var s1 = SecurityRules.For(Cfg.StorageType).Single(r => r.Id == "S1");
        var row = Sec.Rows(Cfg.Row(Cfg.Storage, Cfg.StorageType, ("supportsHttpsTrafficOnly", false)));
        var one = Cfg.Report(Cfg.Storage, row, Sec.Rows(Assessed(Cfg.Storage, s1.AssessmentKey!, "Secure transfer to storage accounts should be enabled")));
        var item = Assert.Single(one.Findings);
        Assert.Equal([EvidenceKind.SettingHit, EvidenceKind.DefenderVerdict], item.Evidence.Select(e => e.Kind));
        Assert.Equal(Severity.High, item.Severity);
        // Another key: two items.
        var two = Cfg.Report(Cfg.Storage, row, Sec.Rows(Assessed(Cfg.Storage, "00000000-0000-0000-0000-00000000abcd", "Secure transfer to storage accounts should be enabled")));
        Assert.Equal(2, two.Findings.Count);
        Assert.All(two.Findings, f => Assert.True(f.SameNameUnconfirmed));
        // A rule from Policy takes the severity of the assessment it is merged with, and of nothing else.
        var s4 = SecurityRules.For(Cfg.StorageType).Single(r => r.Id == "S4");
        var tls = Cfg.Report(Cfg.Storage, Sec.Rows(Cfg.Row(Cfg.Storage, Cfg.StorageType, ("minimumTlsVersion", "TLS1_0"))),
            Sec.Rows(Assessed(Cfg.Storage, s4.AssessmentKey!, "Storage accounts should have the specified minimum TLS version", severity: "Medium")));
        Assert.Equal(Severity.Medium, Assert.Single(tls.Findings).Severity);
    }

    [Theory]
    [InlineData("S1", true)]
    [InlineData("S2", true)]
    [InlineData("S5", true)]
    [InlineData("S3", false)]
    [InlineData("S4", false)]
    public void T16_OnlyTheRulesConfirmedAgainstThePolicyDefinitionCanContradictDefender(string id, bool contradicts)
    {
        var rule = SecurityRules.For(Cfg.StorageType).Single(r => r.Id == id);
        Assert.Equal(contradicts, rule.CanContradict);
        // The good row holds the opposite value for S1, S2 and S5.
        var report = Cfg.Report(Cfg.Storage, assessments: Sec.Rows(Assessed(Cfg.Storage, rule.AssessmentKey!, "Example recommendation")));
        var item = Assert.Single(report.Findings);
        Assert.Equal(contradicts, item.Contradiction);
        Assert.Equal(contradicts ? FindingClass.NeedsConfirmation : FindingClass.ConfirmedRisk, item.Class);
    }

    [Fact]
    public void T63_TheContradictionRulesOfTheTableAreExactlyTheConfirmedOnes()
    {
        var all = SecurityRules.All.ToArray();
        Assert.Equal(["K1", "K2", "K4", "Q1", "S1", "S2", "S5"], all.Where(r => r.CanContradict).Select(r => r.Id).Distinct().Order());
        // A rule that can contradict has a key; a key is a GUID; no key is used by two rules of one kind of resource.
        Assert.All(all.Where(r => r.CanContradict), r => Assert.NotNull(r.AssessmentKey));
        Assert.All(all.Where(r => r.AssessmentKey is not null), r => Assert.True(Guid.TryParseExact(r.AssessmentKey, "D", out _), r.Id));
        Assert.Equal(all.Count(r => r.AssessmentKey is not null), all.Where(r => r.AssessmentKey is not null).Select(r => r.AssessmentKey).Distinct().Count());
        // Every rule names the official document its fields are described in.
        Assert.All(all, r => Assert.StartsWith("https://learn.microsoft.com/", r.Doc));
        Assert.All(all, r => Assert.NotEmpty(r.Reads));
    }

    [Fact]
    public void PurgeProtectionContradictsDefenderOnlyWhenSoftDeleteIsOnToo()
    {
        var k1 = SecurityRules.For(Cfg.VaultType).Single(r => r.Id == "K1");
        var unhealthy = Sec.Rows(Assessed(Cfg.Vault, k1.AssessmentKey!, "Key vaults should have deletion protection enabled", severity: "Medium"));
        var both = Cfg.Report(Cfg.Vault, assessments: unhealthy);
        Assert.True(Assert.Single(both.Findings).Contradiction);
        // The policy is also not compliant when soft delete is off, so purge protection alone is no contradiction.
        foreach (var softDelete in new object?[] { false, Cfg.Absent })
        {
            var report = Cfg.Report(Cfg.Vault, Sec.Rows(Cfg.Row(Cfg.Vault, Cfg.VaultType, ("enableSoftDelete", softDelete))), unhealthy);
            Assert.False(report.Findings.Single(f => f.Kind == FindingKind.Defender).Contradiction);
        }
    }

    [Fact]
    public void TheSqlAdministratorCheckIsNeverAHitAndNeverContradictsDefender()
    {
        var q3a = SecurityRules.For(Cfg.ServerType).Single(r => r.Id == "Q3a");
        Assert.False(q3a.CanContradict);
        var unhealthy = Sec.Rows(Assessed(Cfg.Server, q3a.AssessmentKey!, "SQL servers should have an Azure Active Directory administrator provisioned"));
        var report = Cfg.Report(Cfg.Server, assessments: unhealthy);
        var item = Assert.Single(report.Findings);
        Assert.False(item.Contradiction);
        Assert.Equal(FindingClass.ConfirmedRisk, item.Class);
        foreach (var change in new (string, object?)[] { ("administratorType", Cfg.Absent), ("hasAdministratorSid", false), ("administratorType", "Other") })
            Assert.Null(Cfg.Found(Cfg.With(Cfg.Server, change), "Q3a"));
    }

    // ---- Key Vault diagnostic settings (cases 24 to 27 and 76) ----

    private static SecurityReport Diagnostics(SecurityRead read) => Cfg.Report(Cfg.Vault, arm: (SourceKind.DiagnosticSettings, read));

    [Theory]
    [InlineData("AuditEvent", null)]
    [InlineData(null, "audit")]
    [InlineData(null, "allLogs")]
    public void T24_AnEnabledAuditLogIsNoHit(string? category, string? group)
    {
        var report = Diagnostics(Sec.Rows(Cfg.Diagnostic("d1", ("AzurePolicyEvaluationDetails", null, true)), Cfg.Diagnostic("d2", (category, group, true))));
        Assert.Equal("NoHit", Cfg.Where(report, "K5"));
    }

    [Fact]
    public void T25_ACompleteListWithoutAnEnabledAuditLogIsAHitThatNeedsConfirmation()
    {
        foreach (var read in new[]
        {
            new SecurityRead([], 1, ReadProblem.None),
            Sec.Rows(Cfg.Diagnostic("d1", ("AuditEvent", null, false), ("AzurePolicyEvaluationDetails", null, true))),
            Sec.Rows(Cfg.Diagnostic("d1"))
        })
        {
            var report = Diagnostics(read);
            Assert.Equal("Hit", Cfg.Where(report, "K5"));
            Assert.Equal((FindingClass.NeedsConfirmation, Severity.NotRated), (Cfg.Found(report, "K5")!.Class, Cfg.Found(report, "K5")!.Severity));
            // An empty list that was read is a complete read, not a source without data.
            Assert.Equal(SourceState.Complete, report.Sources.Single(s => s.Source == SourceKind.DiagnosticSettings).State);
        }
    }

    [Theory]
    [InlineData("Denied", 403, "Denied")]
    [InlineData("Denied", 401, "Denied")]
    [InlineData("Timeout", null, "Timeout")]
    [InlineData("Failed", null, "Failed")]
    public void T26_AListThatWasNotReadIsNotCheckedAndNeverAHit(string problemName, int? status, string whyName)
    {
        var problem = Enum.Parse<ReadProblem>(problemName);
        var why = Enum.Parse<NotCheckedWhy>(whyName);
        var report = Diagnostics(SecurityRead.Failure(problem) with { HttpStatus = status });
        Assert.Equal("NotRead", Cfg.Where(report, "K5"));
        Assert.Equal((why, status), (Cfg.Unchecked(report, "K5")!.Why, Cfg.Unchecked(report, "K5")!.HttpStatus));
        Assert.Equal(SecurityStatus.Partial, report.Status);
        // The other key vault rules don't depend on this read.
        Assert.All(new[] { "K1", "K2", "K3", "K4" }, r => Assert.Equal("NoHit", Cfg.Where(report, r)));
    }

    [Fact]
    public void T26_ALaterPageThatFailedIsNotCheckedUnlessAnAuditLogWasAlreadyRead()
    {
        var without = Diagnostics(Sec.Rows(ReadProblem.PagingIncomplete, Cfg.Diagnostic("d1", ("AzurePolicyEvaluationDetails", null, true))));
        Assert.Equal("NotRead", Cfg.Where(without, "K5"));
        Assert.Equal(NotCheckedWhy.PagingIncomplete, Cfg.Unchecked(without, "K5")!.Why);
        // An enabled audit log on the part that was read is shown, and it is not a "no hit": the list is not whole.
        var with = Diagnostics(Sec.Rows(ReadProblem.PagingIncomplete, Cfg.Diagnostic("d1", ("AuditEvent", null, true))));
        Assert.Equal("NotRead", Cfg.Where(with, "K5"));
        Assert.DoesNotContain(with.CheckedNoneFound, n => n.Rule?.Id == "K5");
        Assert.Contains("- Setting K5 \"Diagnostic logs in Key Vault should be enabled\": PagingIncomplete (enabled audit log = found; diagnostic settings (count) = 1).", Sec.Text(with));
        Assert.Equal(SourceState.PagingIncomplete, with.Sources.Single(s => s.Source == SourceKind.DiagnosticSettings).State);
        Assert.Equal(SecurityStatus.Partial, with.Status);
    }

    [Fact]
    public void T27_OnlyUnknownEnabledCategoriesAreNotCheckedAndTheirNamesAreNotPrinted()
    {
        foreach (var log in new (string?, string?, object?)[] { (Marker, null, true), (null, Marker, true), ("AuditEvent", null, "yes"), ("AuditEvent", null, null) })
        {
            var report = Diagnostics(Sec.Rows(Cfg.Diagnostic("d1", log)));
            Assert.Equal("FieldUnknown", Cfg.Where(report, "K5"));
            Assert.DoesNotContain(Marker, Sec.Everything(report));
        }
        // A setting of another resource is not this vault's: it proves nothing either way.
        var other = Cfg.Diagnostic("d1", ("AuditEvent", null, true)).Replace("kv-example-01", "kv-example-02");
        var foreign = Diagnostics(Sec.Rows(other));
        Assert.Equal(("NotRead", NotCheckedWhy.NotThisResource), (Cfg.Where(foreign, "K5"), Cfg.Unchecked(foreign, "K5")!.Why));
        // A malformed setting beside a good one: the audit log that was read is shown, and the list is not called whole.
        var mixed = Diagnostics(Sec.Rows("""{"id":7,"properties":"x"}""", Cfg.Diagnostic("d2", ("AuditEvent", null, true))));
        Assert.Equal(("NotRead", NotCheckedWhy.NotThisResource), (Cfg.Where(mixed, "K5"), Cfg.Unchecked(mixed, "K5")!.Why));
        Assert.Contains("enabled audit log = found", Sec.Text(mixed));
        Assert.Equal(SourceState.RowsNotUsed, mixed.Sources.Single(s => s.Source == SourceKind.DiagnosticSettings).State);
    }

    // ---- Azure SQL ----

    [Fact]
    public void TheFirewallSummaryIsCountsOnlyAndHasNoAddress()
    {
        var rules = Sec.Rows(Cfg.Firewall("all", "0.0.0.0", "255.255.255.255"), Cfg.Firewall("azure", "0.0.0.0", "0.0.0.0"),
            Cfg.Firewall("office", "203.0.113.7", "203.0.113.9"), Cfg.Firewall("home", "198.51.100.20", "198.51.100.20"),
            """{"id":"x","properties":{"startIpAddress":5}}""");
        var report = Cfg.Report(Cfg.Server, Sec.Rows(Cfg.Row(Cfg.Server, Cfg.ServerType, ("publicNetworkAccess", "Enabled"))), null, (SourceKind.SqlFirewallRules, rules));
        var hit = Cfg.Found(report, "Q1")!;
        Assert.Equal((FindingClass.NeedsConfirmation, Severity.Medium), (hit.Class, hit.Severity));
        Assert.Equal("publicNetworkAccess = Enabled; firewall rules that cover every IPv4 address (count) = 1; firewall rules 0.0.0.0 to 0.0.0.0, which allow Azure services (count) = 1; other firewall rules (count) = 2; firewall rules azops can't read (count) = 1",
            Cfg.Fields(hit.Evidence[0].Fields!));
        var printed = Sec.Everything(report);
        Assert.DoesNotContain("203.0.113", printed);
        Assert.DoesNotContain("198.51.100", printed);
        Assert.DoesNotContain("office", printed);
    }

    [Theory]
    [InlineData("Denied", 403)]
    [InlineData("Timeout", null)]
    [InlineData("Failed", 500)]
    public void PublicAccessIsStillAHitWhenTheFirewallRulesWereNotRead(string problemName, int? status)
    {
        var problem = Enum.Parse<ReadProblem>(problemName);
        var report = Cfg.Report(Cfg.Server, Sec.Rows(Cfg.Row(Cfg.Server, Cfg.ServerType, ("publicNetworkAccess", "Enabled"))), null,
            (SourceKind.SqlFirewallRules, SecurityRead.Failure(problem) with { HttpStatus = status }));
        Assert.Equal("publicNetworkAccess = Enabled; firewall rules = NotChecked", Cfg.Fields(Cfg.Found(report, "Q1")!.Evidence[0].Fields!));
        Assert.Equal(SecurityStatus.Partial, report.Status);
        Assert.Equal(status, report.Sources.Single(s => s.Source == SourceKind.SqlFirewallRules).HttpStatus);
        // With public access off, the summary is not needed and nothing is said about the rules.
        var off = Cfg.Report(Cfg.Server, arm: (SourceKind.SqlFirewallRules, SecurityRead.Failure(problem)));
        Assert.Equal("NoHit", Cfg.Where(off, "Q1"));
    }

    [Theory]
    [InlineData("server")]
    [InlineData("database")]
    public void AuditingIsNeverReadAndIsListedAsNotCheckedWithTheWayToLookAtIt(string resource)
    {
        var id = Id(resource);
        // Whatever the other settings are, and whatever Defender says about auditing, Q5 is in one place only.
        var q5 = SecurityRules.For(Cfg.ServerType).Single(r => r.Id == "Q5");
        foreach (var report in new[] { Cfg.With(id), Cfg.With(id, ("publicNetworkAccess", "Enabled")), Cfg.Report(id, Sec.Zero),
            Cfg.Report(id, assessments: Sec.Rows(Sec.Assessment(q5.AssessmentKey!, q5.Name, severity: "Low", resource: id))) })
        {
            Assert.Equal("NotRead", Cfg.Where(report, "Q5"));
            Assert.Equal(NotCheckedWhy.Withheld, Cfg.Unchecked(report, "Q5")!.Why);
            Assert.Contains("- Setting Q5 \"Auditing on SQL server should be enabled\": Withheld. azops does not send this request: the documented reply of the request for this setting has a field for a secret. To check it yourself: in the portal, open the SQL server > Security > Auditing.", Sec.Text(report));
            Assert.DoesNotContain(report.Sources, s => s.Source.ToString().Contains("Audit", StringComparison.Ordinal));
            Assert.DoesNotContain(report.Findings, f => f.Rule?.Id == "Q5");
        }
        Assert.DoesNotContain(SecurityRules.Plan(id, Cfg.Type(id))!.Arm, a => a.Request.Path.Contains("audit", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void ADatabaseIsJudgedByItsServerAndTheReportSaysWhatWasNotRead()
    {
        var plan = SecurityRules.Plan(Cfg.Database, Cfg.DatabaseType)!;
        Assert.Equal((Cfg.Server, Cfg.ServerType), (plan.TargetId, plan.TargetType));
        var report = Cfg.With(Cfg.Database, ("minimalTlsVersion", "1.0"));
        Assert.Equal("Hit", Cfg.Where(report, "Q4"));
        Assert.NotNull(Sec.NotChecked(report, NotCheckedWhat.DatabaseLevelSettings, NotCheckedWhy.NotRead));
        Assert.Contains("- Firewall rules and auditing settings of the database itself (the settings above are those of its server): NotRead. azops does not read this.", Sec.Text(report));
        Assert.Contains("- The resource is a SQL database. The setting checks read the settings of its logical server, not of the database; Defender and Policy rows are those of the database.", Sec.Text(report));
        Assert.Contains("\"settingsOfServer\":true", SecurityOutput.Json(report));
        Assert.DoesNotContain("The resource is a SQL database", Sec.Text(Cfg.With(Cfg.Server)));
        Assert.Null(Sec.NotChecked(Cfg.With(Cfg.Server), NotCheckedWhat.DatabaseLevelSettings, NotCheckedWhy.NotRead));
        // The settings are the server's and the assessments are the database's: for a database nothing is merged and nothing contradicts.
        Assert.All(SecurityRules.For(Cfg.DatabaseType), r => Assert.Equal((null, false), (r.AssessmentKey, r.CanContradict)));
        var q1 = SecurityRules.For(Cfg.ServerType).Single(r => r.Id == "Q1");
        var unhealthy = Sec.Rows(Sec.Assessment(q1.AssessmentKey!, "Example recommendation with the key of the server rule", resource: Cfg.Database));
        var ofDatabase = Cfg.Report(Cfg.Database, assessments: unhealthy);
        Assert.False(Assert.Single(ofDatabase.Findings).Contradiction);
        Assert.Equal("NoHit", Cfg.Where(ofDatabase, "Q1"));
        Assert.True(Assert.Single(Cfg.Report(Cfg.Server, assessments: Sec.Rows(Sec.Assessment(q1.AssessmentKey!, "Example recommendation", resource: Cfg.Server))).Findings).Contradiction);
    }

    // ---- a reply must be about the resource, and one bad row spoils only itself ----

    [Theory]
    [InlineData("SiteConfig", "A2,A2s,A3,A4")]
    public void AnObjectThatIsNotTheOneAskedForIsNotUsed(string sourceName, string rules)
    {
        var source = Enum.Parse<SourceKind>(sourceName);
        var id = Cfg.Site;
        var wrong = new[] { Cfg.Config(Cfg.Site, tls: "1.0", id: Cfg.Site.Replace("app-example-01", "app-example-02") + "/config/web"), Cfg.Config(Cfg.Site, tls: "1.0", type: "Microsoft.Web/sites/slots/config"),
                Cfg.Config(Cfg.Site, tls: "1.0", id: Cfg.Site + "/config/appsettings"), """{"minTlsVersion":"1.0"}""", "[]" };
        foreach (var reply in wrong)
        {
            var report = Cfg.Report(id, arm: (source, new SecurityRead(Sec.Elements([reply]), 1, ReadProblem.None)));
            foreach (var rule in rules.Split(','))
            {
                Assert.Equal("NotRead", Cfg.Where(report, rule));
                Assert.Equal(NotCheckedWhy.NotThisResource, Cfg.Unchecked(report, rule)!.Why);
            }
        }
    }

    [Theory]
    [InlineData("SiteConfig", "Denied", 403, "A2,A2s,A3,A4", "A1,A5")]
    [InlineData("SiteConfig", "Timeout", null, "A2,A2s,A3,A4", "A1,A5")]
    public void AnArmReadThatWasRefusedLeavesItsRulesNotCheckedAndTheOthersJudged(string sourceName, string problemName, int? status, string unread, string judged)
    {
        var source = Enum.Parse<SourceKind>(sourceName);
        var problem = Enum.Parse<ReadProblem>(problemName);
        var id = Cfg.Site;
        var report = Cfg.Report(id, arm: (source, SecurityRead.Failure(problem) with { HttpStatus = status, Code = status == 403 ? ErrorCode.AuthorizationFailed : null }));
        Assert.All(unread.Split(','), r => Assert.Equal("NotRead", Cfg.Where(report, r)));
        Assert.All(unread.Split(','), r => Assert.Equal(status, Cfg.Unchecked(report, r)!.HttpStatus));
        Assert.All(judged.Split(','), r => Assert.Equal("NoHit", Cfg.Where(report, r)));
        Assert.Equal(SecurityStatus.Partial, report.Status);
        if (status == 403)
            Assert.Contains("Denied (HTTP 403, AuthorizationFailed)", Sec.Text(report));
    }

    [Fact]
    public void ARowThatIsNotTheResourceIsNotUsedAndNothingIsCalledSafe()
    {
        var other = Cfg.Row(Cfg.Storage.Replace("stexample01", "stexample02"), Cfg.StorageType, ("supportsHttpsTrafficOnly", false));
        var wrongType = Cfg.Row(Cfg.Storage, Cfg.VaultType);
        foreach (var rows in new[] { new[] { other }, [wrongType], ["""{"type":"microsoft.storage/storageaccounts"}"""], [other, wrongType] })
        {
            var report = Cfg.Report(Cfg.Storage, Sec.Rows(rows));
            Assert.Empty(report.Findings);
            Assert.DoesNotContain(report.CheckedNoneFound, n => n.Rule is not null);
            Assert.All(SecurityRules.For(Cfg.StorageType), r => Assert.Equal(NotCheckedWhy.NotThisResource, Cfg.Unchecked(report, r.Id)!.Why));
        }
        // With the resource's own row among them, the others are counted. A value of the own row that meets a rule is
        // kept and says the reply was not whole; nothing of that reply is a "no hit".
        var mixed = Cfg.Report(Cfg.Storage, Sec.Rows(other, Cfg.Row(Cfg.Storage.ToUpperInvariant(), Cfg.StorageType, ("allowSharedKeyAccess", true))));
        Assert.Equal("Hit", Cfg.Where(mixed, "S5"));
        Assert.Equal(NotCheckedWhy.NotThisResource, Cfg.Found(mixed, "S5")!.Evidence[0].Gap);
        Assert.Equal(("NotRead", NotCheckedWhy.NotThisResource), (Cfg.Where(mixed, "S1"), Cfg.Unchecked(mixed, "S1")!.Why));
        Assert.DoesNotContain(mixed.CheckedNoneFound, n => n.Rule is not null);
        Assert.Equal((SourceState.RowsNotUsed, 1, 1), mixed.Sources.Where(x => x.Source == SourceKind.ResourceSettings).Select(x => (x.State, x.Rows, x.NotUsed)).Single());
    }

    [Theory]
    [InlineData("None", "ZeroRows")]
    [InlineData("Denied", "Denied")]
    [InlineData("Timeout", "Timeout")]
    [InlineData("Failed", "Failed")]
    public void WithoutTheResourceRowEveryRuleThatReadsItIsNotCheckedAndTheArmRulesAreStillJudged(string problemName, string whyName)
    {
        var problem = Enum.Parse<ReadProblem>(problemName);
        var why = Enum.Parse<NotCheckedWhy>(whyName);
        var report = Cfg.Report(Cfg.Site, new SecurityRead([], problem == ReadProblem.None ? 1 : 0, problem));
        Assert.All(new[] { "A1", "A5" }, r => Assert.Equal(why, Cfg.Unchecked(report, r)!.Why));
        Assert.All(new[] { "A2", "A2s", "A3", "A4" }, r => Assert.Equal("NoHit", Cfg.Where(report, r)));
        // The kind was not read, so the names claim neither an app nor a function app, and nothing can be merged.
        Assert.Equal("App Service app should use TLS 1.2 or newer", Cfg.None(report, "A2")!.Rule!.Name);
        Assert.Null(Cfg.None(report, "A2")!.Rule!.AssessmentKey);
    }

    [Fact]
    public void AFaultInTheSettingChecksCostsOnlyTheSettingChecks()
    {
        var general = Sec.Ev(assessments: Sec.Rows(Sec.Assessment("k1", "Example unhealthy")), roles: Sec.Rows(Sec.Role(1, $"/subscriptions/{Azops.Sub}", role: Sec.Owner)));
        var report = SecurityCheck.Evaluate(SecurityRules.Guarded(general, _ => throw new InvalidOperationException("unexpected")));
        Assert.Equal(SecurityStatus.Complete, report.Status);
        Assert.Equal("Example unhealthy", Assert.Single(report.Findings).Name!.Value);
        Assert.Equal(1, report.RoleAssignments!.Owner);
        Assert.NotNull(Sec.NotChecked(report, NotCheckedWhat.TypeSettings, NotCheckedWhy.Failed));
        Assert.Contains("- Settings of this resource type: Failed. The read failed.", Sec.Text(report));
        Assert.DoesNotContain("unexpected", Sec.Everything(report));
        // A cancel by the user is not swallowed.
        Assert.Throws<OperationCanceledException>(() => SecurityRules.Guarded(general, _ => throw new OperationCanceledException()));
    }

    [Fact]
    public void ATypeWithoutSettingChecksSaysSoAndASupportedTypeDoesNot()
    {
        const string DiskType = "microsoft.compute/disks";
        Assert.Null(SecurityRules.Plan(Sec.Vm.Replace("virtualMachines", "disks"), DiskType));
        Assert.Null(SecurityRules.Plan(Sec.Vm, null));
        Assert.NotNull(SecurityRules.Plan(Sec.Vm, Sec.VmType));
        var disk = SecurityCheck.Evaluate(Sec.Ev(type: DiskType));
        Assert.Contains("- Settings of this resource type (azops has no setting checks for this type): NotSupported. azops has no check for this.", Sec.Text(disk));
        var storage = Cfg.With(Cfg.Storage);
        Assert.Null(Sec.NotChecked(storage, NotCheckedWhat.TypeSettings, NotCheckedWhy.NotSupported));
        Assert.Equal(SecurityStatus.Complete, storage.Status);
        Assert.Equal(5, storage.CheckedNoneFound.Count(n => n.Rule is not null));
    }

    [Theory]
    [InlineData("/subscriptions/not-a-guid/resourceGroups/rg-example/providers/Microsoft.Storage/storageAccounts/stexample01", Cfg.StorageType)]
    [InlineData($"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers/Microsoft.Web/sites/app-example-01/config/appsettings/list", Cfg.SiteType)]
    [InlineData($"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers/Microsoft.Web/sites/app%2Fx", Cfg.SiteType)]
    [InlineData($"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers/Microsoft.Sql/servers/sql-example-01/databases", Cfg.DatabaseType)]
    [InlineData($"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers/Microsoft.KeyVault/vaults/kv/../x", Cfg.VaultType)]
    [InlineData($"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers/Microsoft.Storage/storageAccounts/stexample01", Cfg.VaultType)]
    public void AnIdThatDoesNotHaveTheFormOfItsTypeSendsNoSettingRequest(string id, string type)
    {
        var plan = SecurityRules.Plan(id, type)!;
        Assert.True(plan.Unusable);
        Assert.Empty(plan.Arm);
        var report = SecurityCheck.Evaluate(SecurityRules.Apply(Sec.Ev(type: type) with { Id = id }, plan, new Dictionary<SourceKind, SecurityRead>()));
        Assert.NotNull(Sec.NotChecked(report, NotCheckedWhat.TypeSettings, NotCheckedWhy.TargetNotRecognized));
        Assert.Empty(report.Findings);
        Assert.DoesNotContain(report.CheckedNoneFound, n => n.Rule is not null);
    }

    // ---- rows of the general sources must be about the resource (left from phase 1) ----

    [Fact]
    public void RowsOfAnotherResourceAreCountedApartAndForbidANoneFoundSummary()
    {
        var mine = Sec.Assessment("k1", "Example healthy", "Healthy");
        var theirs = Sec.Assessment("k2", "Example of another resource", "Unhealthy", resource: Cfg.Storage);
        var unnamed = Sec.Assessment("k3", "Example without a resource", "Unhealthy").Replace("\"resourceId\"", "\"other\"");
        var report = SecurityCheck.Evaluate(Sec.Ev(assessments: Sec.Rows(mine, theirs, unnamed),
            policy: Sec.Rows(Sec.Policy("Compliant"), Sec.Policy("NonCompliant", resource: Cfg.Storage)),
            alerts: Sec.Rows(Sec.Alert("/alerts/1", "Example alert one"), Sec.Alert("/alerts/2", "Example alert two", resource: Cfg.Storage))));
        // What is confirmed to be about the resource stays; the rest is in no number and no item.
        Assert.Equal(1, report.Assessments!.Total);
        Assert.Empty(report.Findings);
        Assert.Single(report.Alerts);
        Assert.Equal(1, report.Policy!.Total);
        Assert.Equal(2, Sec.NotChecked(report, NotCheckedWhat.DefenderAssessments, NotCheckedWhy.NotThisResource)!.Count);
        Assert.Equal(1, Sec.NotChecked(report, NotCheckedWhat.PolicyStates, NotCheckedWhy.NotThisResource)!.Count);
        Assert.Equal(1, Sec.NotChecked(report, NotCheckedWhat.DefenderAlerts, NotCheckedWhy.NotThisResource)!.Count);
        // Rows that could not be tied to the resource may hold a finding, so nothing is said to be without one.
        Assert.Empty(report.CheckedNoneFound);
        var printed = Sec.Everything(report);
        Assert.DoesNotContain("Example of another resource", printed);
        Assert.DoesNotContain("resourceId", printed);
        Assert.DoesNotContain(Cfg.Storage, printed, StringComparison.OrdinalIgnoreCase);

        // A positive that is confirmed is kept beside rows that are not.
        var kept = SecurityCheck.Evaluate(Sec.Ev(assessments: Sec.Rows(Sec.Assessment("k1", "Example unhealthy"), theirs)));
        Assert.Equal("Example unhealthy", Assert.Single(kept.Findings).Name!.Value);
        // The ID is compared without regard to case.
        var upper = SecurityCheck.Evaluate(Sec.Ev(assessments: Sec.Rows(Sec.Assessment("k1", "Example healthy", "Healthy", resource: Sec.Vm.ToUpperInvariant()))));
        Assert.Single(upper.CheckedNoneFound);
    }
}
