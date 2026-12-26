using System.Net;
using System.Text.Json;

namespace AzOps;

internal sealed record ProfileSubscription(string Id, string Name);
internal sealed record ProfileHost(string Name, string Role);
internal sealed record ProfileProxy(string Ip, int Port);
internal sealed record ProfileWorkspace(string ResourceId, string CustomerId);

internal sealed record OpsProfile(Dictionary<string, ProfileSubscription> Subscriptions, string FirewallResourceId,
    string FirewallPolicyResourceId, ProfileWorkspace SocWorkspace, Dictionary<string, ProfileHost> Hosts,
    ProfileProxy Proxy, Dictionary<string, string> Identities, string? FirewallDnsProxy)
{
    public string[] SubscriptionIds => Subscriptions.Values.Select(s => s.Id).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    public ProfileHost? Host(string ip) => IPAddress.TryParse(ip, out var parsed) ? Hosts.GetValueOrDefault(parsed.ToString()) : null;
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);
    internal static string DefaultPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        ".config", "azops", "profile.json");

    // optional: a file that is not there gives the empty profile. A file that is there but cannot be read is still an error.
    public static async Task<OpsProfile> LoadAsync(string? path, CancellationToken ct, string? needs = null, bool optional = false)
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        path ??= Environment.GetEnvironmentVariable("AZOPS_PROFILE") ?? Path.Combine(home, ".config", "azops", "profile.json");
        if (path.StartsWith("~/", StringComparison.Ordinal))
            path = Path.Combine(home, path[2..]);
        try
        {
            return Parse(await File.ReadAllTextAsync(path, ct));
        }
        catch (Exception ex) when (optional && ex is FileNotFoundException or DirectoryNotFoundException) { return Empty; }
        catch (FileNotFoundException) { throw NotFound(path, needs); }
        catch (DirectoryNotFoundException) { throw NotFound(path, needs); }
        catch (JsonException ex) { throw new UsageException($"Invalid JSON in the azops profile: {path} (field {ex.Path ?? "$"})."); }
        catch (UsageException ex) { throw new UsageException($"azops profile {path}: {ex.Message}"); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        { throw new UsageException($"Couldn't read the azops profile: {path}. Check the path and permissions."); }
    }

    // `changes` uses a profile only for the name lookup scope and the identity map, so it runs without one.
    internal static readonly OpsProfile Empty = new([], "", "", new("", ""), [], new("", 0),
        new(StringComparer.OrdinalIgnoreCase), null);

    internal static Task<OpsProfile> LoadForAsync(Cli cli, AppHost host, CancellationToken ct) =>
        LoadAsync(cli.ProfilePath ?? host.ProfileEnvPath ?? host.ProfileDefaultPath, ct, cli.Command switch
        {
            Command.FwDeny => "fw-deny reads firewallResourceId, socWorkspace and hosts from it.",
            Command.NetPath => "net-path reads subscriptions, firewallResourceId, socWorkspace and proxy from it.",
            _ => null
        }, optional: cli.Command == Command.Changes && cli.ProfilePath is null && host.ProfileEnvPath is null);

    private static UsageException NotFound(string path, string? needs) => new(
        $"Couldn't find the azops profile: {path}. {needs} ".Replace("  ", " ", StringComparison.Ordinal) +
        "Copy profiles/azops.example.json from the azure-sre plugin, fill it in, and pass it with --profile <file>.");

    internal static OpsProfile Parse(string json)
    {
        var p = JsonSerializer.Deserialize<OpsProfile>(json, Options) ?? throw Invalid("$");
        var subs = p.Subscriptions ?? throw Invalid("subscriptions");
        foreach (var key in new[] { "sandbox", "connectivity", "management" })
            if (!subs.ContainsKey(key))
                throw Invalid($"subscriptions.{key}");
        foreach (var (key, sub) in subs)
        {
            if (!ValidGuid(sub?.Id))
                throw Invalid($"subscriptions.{key}.id");
            if (string.IsNullOrWhiteSpace(sub!.Name))
                throw Invalid($"subscriptions.{key}.name");
        }
        CheckId(p.FirewallResourceId, "Microsoft.Network", "azureFirewalls", subs["connectivity"].Id, "firewallResourceId");
        CheckId(p.FirewallPolicyResourceId, "Microsoft.Network", "firewallPolicies", subs["connectivity"].Id, "firewallPolicyResourceId");
        CheckId(p.SocWorkspace?.ResourceId, "Microsoft.OperationalInsights", "workspaces", subs["management"].Id, "socWorkspace.resourceId");
        if (!ValidGuid(p.SocWorkspace!.CustomerId))
            throw Invalid("socWorkspace.customerId");
        if (!ValidIp(p.Proxy?.Ip))
            throw Invalid("proxy.ip");
        if (p.Proxy!.Port is < 1 or > 65535)
            throw Invalid("proxy.port");
        if (p.FirewallDnsProxy is not null && !ValidIp(p.FirewallDnsProxy))
            throw Invalid("firewallDnsProxy");
        if (p.Hosts is null || p.Hosts.Count == 0)
            throw Invalid("hosts");
        var hosts = new Dictionary<string, ProfileHost>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, host) in p.Hosts)
        {
            if (!ValidIp(key) || string.IsNullOrWhiteSpace(host?.Name) || string.IsNullOrWhiteSpace(host.Role) ||
                !hosts.TryAdd(IPAddress.Parse(key).ToString(), host))
                throw Invalid($"hosts.{key}");
        }
        var identities = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, name) in p.Identities ?? throw Invalid("identities"))
            if (!ValidGuid(key) || string.IsNullOrWhiteSpace(name) || !identities.TryAdd(key, name))
                throw Invalid($"identities.{key}");
        return p with { Hosts = hosts, Identities = identities, Proxy = p.Proxy with { Ip = IPAddress.Parse(p.Proxy.Ip).ToString() } };
    }

    private static bool ValidGuid(string? value) => Guid.TryParseExact(value, "D", out var id) && id != Guid.Empty;
    private static bool ValidIp(string? value) => value is not null && !value.Contains('%') && IPAddress.TryParse(value, out _);
    private static UsageException Invalid(string field) => new($"Missing field or invalid value: {field}.");
    private static void CheckId(string? value, string provider, string type, string subscription, string field)
    {
        if (value is null || !Cli.IsResourceId(value, provider, type) ||
            !value.Split('/')[2].Equals(subscription, StringComparison.OrdinalIgnoreCase))
            throw Invalid(field);
    }
}
