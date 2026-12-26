using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace AzOps;

internal sealed class UsageException(string message) : Exception(message);
internal sealed class OperationException(string message) : Exception(message);

internal enum Command { WhoAmI, Arg, Kql, RunCmd, VmStatus, FwDeny, Changes, NetPath }
internal enum AuthMode { Sp, Cli }
internal enum ScriptKind { PowerShell, Shell }
internal enum ExitCode { Success, Failure, Validation }
internal enum ProxyMode { Auto, Yes, No }

internal sealed record Cli(
    Command Command, AuthMode Auth, bool Json, TimeSpan Timeout, string? AuthSubscription,
    string? Query, string? Workspace, TimeSpan? Since, DateTimeOffset? From, DateTimeOffset? To,
    TimeZoneInfo? Zone, string[] Subscriptions, string[] Targets, string? ResourceGroup,
    ScriptKind? ScriptKind, string? Script, string? ScriptFile, int Parallel, bool Managed, bool Full, int FullMaxChunks,
    bool TimeoutSpecified)
{
    public const int DefaultFullMaxChunks = 50;
    public bool AutoFullTimeout => Full && !TimeoutSpecified;
    public bool IsScenario => Command is Command.FwDeny or Command.Changes or Command.NetPath;
    public string? ProfilePath { get; init; }
    public int Top { get; init; }
    public string? Fqdn { get; init; }
    public string? SourceIp { get; init; }
    public int Days { get; init; }
    public bool IncludeChildren { get; init; }
    public int Port { get; init; }
    public ProxyMode ViaProxy { get; init; }
    public bool AllSubscriptions { get; init; }
    public string? DestinationIp { get; init; }
    public int? DestinationPort { get; init; }

    public const string Help = """
        Usage: azops <command> [options]

        Read-only commands:
          whoami
          arg "<KQL>" [--subs all|id,...]   (default scope: the --subscription; --subs all: every readable one)
          kql "<KQL>"|@file --workspace <resource ID or customer ID>
              [--since 2h | --from <ISO timestamp> --to <ISO timestamp>] [--tz Asia/Taipei]
          vm-status [<VM name or ID> ...] [--rg <resource group>] [--sub <id>] [--parallel 4]
          fw-deny [--since 2h] [--top 5] [--src <IP>] [--fqdn <name> | --dst <IP>] [--port <n>]
          changes <resource name or ID> [--days 7] [--include-children]

        Read-only preview commands (no profile needed):
          conn | check | run   see azops conn --help

        Commands that run inside a VM:
        These change guest state and need VM Run Command permission. Get approval before you run one.
          runcmd <VM name or ID>[,...] (--ps "<script>" | --file x.ps1 | --sh "<script>")
                 [--rg <resource group>] [--sub <id>] [--parallel 4] [--managed]
                 [--full [--full-max-chunks 50]]
          net-path <Windows VM name or ID> <FQDN> [--port 443] [--via-proxy auto|yes|no]

        All commands: [--auth sp|cli] [--subscription <CLI auth subscription ID>]
                      [--json] [--timeout <seconds or 2m>]
        Scenario commands: [--profile <file>] (or AZOPS_PROFILE; default ~/.config/azops/profile.json)
        fw-deny and net-path need a profile; changes runs without one.
        By default --full adds 90s per chunk retrieval call to the 5m per-VM timeout.
        The default is --auth cli. Provide --subscription unless a single subscription can be inferred.
        """;

    // conn, check and run have their own arguments. This carries what the sign-in needs from them.
    internal static Cli ForSignIn(string? subscription, bool json, TimeSpan timeout) =>
        new(Command.WhoAmI, AuthMode.Cli, json, timeout, string.IsNullOrWhiteSpace(subscription) ? null : subscription,
            null, null, null, null, null, null, [], [], null, null, null, null, 4, false, false, DefaultFullMaxChunks, true);

    public static Cli? Parse(string[] args)
    {
        if (args.Length == 0)
            throw new UsageException("Specify a command. See azops --help.");
        if (args[0] is "--help" or "-h")
            return null;

        var command = args[0] switch
        {
            "whoami" => Command.WhoAmI, "arg" => Command.Arg, "kql" => Command.Kql,
            "runcmd" => Command.RunCmd, "vm-status" => Command.VmStatus,
            "fw-deny" => Command.FwDeny, "changes" => Command.Changes, "net-path" => Command.NetPath,
            _ => throw new UsageException("Unknown command. See azops --help.")
        };
        var values = new Dictionary<string, string>();
        var positional = new List<string>();
        var json = false;
        var managed = false;
        var full = false;
        var includeChildren = false;
        var allSubscriptions = false;
        var optionsEnded = false;
        for (var i = 1; i < args.Length; i++)
        {
            var arg = args[i];
            if (!optionsEnded && arg == "--")
            {
                optionsEnded = true;
                continue;
            }
            if (optionsEnded || !arg.StartsWith('-'))
            {
                positional.Add(arg);
                continue;
            }
            if (arg is "--help" or "-h")
                return null;
            if (arg == "--json")
            {
                Require(!json, "--json can only be specified once.");
                json = true;
                continue;
            }
            if (arg == "--managed" && command == Command.RunCmd)
            {
                Require(!managed, "--managed can only be specified once.");
                managed = true;
                continue;
            }
            if (arg == "--full" && command == Command.RunCmd)
            {
                Require(!full, "--full can only be specified once.");
                full = true;
                continue;
            }
            if (arg == "--include-children" && command == Command.Changes)
            {
                Require(!includeChildren, "--include-children can only be specified once.");
                includeChildren = true;
                continue;
            }
            var key = arg.Split('=', 2)[0];
            Require(key is "--auth" or "--subscription" or "--timeout" || Allowed(command, key),
                "Unknown option for this command. See azops --help.");
            Require(!values.ContainsKey(key), $"{key} can only be specified once.");
            var value = arg.Length > key.Length ? arg[(key.Length + 1)..] :
                i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal) ? args[++i] : "";
            Require(!string.IsNullOrWhiteSpace(value), $"{key} requires a value.");
            values.Add(key, value);
        }

        string? Get(string key) => values.GetValueOrDefault(key);
        var auth = Get("--auth") switch
        {
            null or "cli" => AuthMode.Cli, "sp" => AuthMode.Sp,
            _ => throw new UsageException("--auth must be sp or cli.")
        };
        var authSubscription = Get("--subscription") is { } a ? GuidValue(a, "--subscription") : null;
        Require(authSubscription is null || auth == AuthMode.Cli, "--subscription requires --auth cli; use --sub or --subs to scope queries.");
        var timeoutValue = Get("--timeout");
        var timeout = timeoutValue is { } t ? Duration(t, "--timeout", TimeSpan.FromDays(1), true)
            : TimeSpan.FromMinutes(command is Command.RunCmd or Command.NetPath ? 5 : 2);
        var parallel = 4;
        if (Get("--parallel") is { } p)
            Require(int.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out parallel) &&
                parallel is >= 1 and <= 32, "--parallel must be an integer from 1 to 32.");
        var fullMaxChunks = DefaultFullMaxChunks;
        if (Get("--full-max-chunks") is { } chunks)
        {
            Require(full, "--full-max-chunks requires --full.");
            Require(int.TryParse(chunks, NumberStyles.None, CultureInfo.InvariantCulture, out fullMaxChunks) &&
                fullMaxChunks > 0, "--full-max-chunks must be a positive integer.");
        }

        string? query = null, workspace = null, script = null, scriptFile = null;
        string[] subscriptions = [], targets = [];
        TimeSpan? since = null;
        DateTimeOffset? from = null, to = null;
        TimeZoneInfo? zone = null;
        ScriptKind? scriptKind = null;
        string? fqdn = null, sourceIp = null, destinationIp = null;
        int? destinationPort = null;
        var top = 5;
        var days = 7;
        var port = 443;
        var viaProxy = ProxyMode.Auto;
        switch (command)
        {
            case Command.WhoAmI:
                Require(positional.Count == 0, "whoami does not take positional arguments.");
                break;
            case Command.Arg:
            case Command.Kql:
                Require(positional.Count == 1 && !string.IsNullOrWhiteSpace(positional[0]),
                    "Provide exactly one nonempty KQL argument.");
                query = positional[0];
                if (command == Command.Arg)
                {
                    allSubscriptions = Get("--subs")?.Equals("all", StringComparison.OrdinalIgnoreCase) == true;
                    if (Get("--subs") is { } subs && !allSubscriptions)
                        subscriptions = Csv(subs).Select(s => GuidValue(s, "--subs")).Distinct().ToArray();
                    break;
                }
                Require(query != "@", "Provide a file path after @.");
                workspace = Get("--workspace") ?? throw new UsageException("kql requires --workspace.");
                Require((Guid.TryParseExact(workspace, "D", out var customerId) && customerId != Guid.Empty) ||
                    IsResourceId(workspace, "Microsoft.OperationalInsights", "workspaces"),
                    "--workspace must be a workspace resource ID or customer ID.");
                var sinceValue = Get("--since");
                var fromValue = Get("--from");
                var toValue = Get("--to");
                Require((fromValue is null) == (toValue is null) && (sinceValue is null || fromValue is null),
                    "Use --since or supply both --from and --to, not both forms.");
                if (fromValue is not null)
                {
                    from = Timestamp(fromValue);
                    to = Timestamp(toValue!);
                    Require(from < to, "--from must be earlier than --to.");
                }
                else
                    since = sinceValue is null ? TimeSpan.FromHours(1) : Duration(sinceValue, "--since", TimeSpan.FromDays(36500));
                if (Get("--tz") is { } tz)
                {
                    try { zone = TimeZoneInfo.FindSystemTimeZoneById(tz); }
                    catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException)
                    { throw new UsageException("Unknown --tz time zone. Use an IANA name such as Asia/Taipei."); }
                }
                break;
            case Command.RunCmd:
            case Command.VmStatus:
                Require(command == Command.VmStatus || positional.Count == 1,
                    "runcmd requires one comma-separated VM list.");
                targets = positional.SelectMany(Csv).ToArray();
                Require(targets.All(IsVmTarget), "Invalid VM name or VM resource ID.");
                if (Get("--sub") is { } sub)
                    subscriptions = [GuidValue(sub, "--sub")];
                if (command == Command.VmStatus)
                    break;
                Require(new[] { "--ps", "--file", "--sh" }.Count(values.ContainsKey) == 1,
                    "Choose exactly one of --ps, --file, or --sh.");
                scriptKind = Get("--sh") is null ? AzOps.ScriptKind.PowerShell : AzOps.ScriptKind.Shell;
                script = Get("--ps") ?? Get("--sh");
                scriptFile = Get("--file");
                break;
            case Command.FwDeny:
                Require(positional.Count == 0, "fw-deny does not take positional arguments.");
                since = Get("--since") is { } fwSince ? Duration(fwSince, "--since", TimeSpan.FromDays(36500))
                    : TimeSpan.FromHours(2);
                top = Integer(Get("--top"), "--top", top, 1000);
                if (Get("--fqdn") is { } filter)
                    fqdn = Hostname(filter);
                Require(Get("--src") is null || Get("--source") is null, "--src and --source are the same option. Give only one.");
                if ((Get("--src") ?? Get("--source")) is { } source)
                    sourceIp = IpText(source)
                        ?? throw new UsageException($"{(Get("--src") is null ? "--source" : "--src")} requires an IP address.");
                if (Get("--dst") is { } destination)
                    destinationIp = IpText(destination)
                        ?? throw new UsageException("--dst requires an IP address. Use --fqdn for a host name.");
                Require(destinationIp is null || fqdn is null, "--dst and --fqdn can't be combined: --dst reads only network rules " +
                    "and --fqdn reads only application rules, so together they would read neither. Run fw-deny once with each.");
                if (Get("--port") is { } destinationPortValue)
                    destinationPort = Integer(destinationPortValue, "--port", 0, 65535);
                break;
            case Command.Changes:
                Require(positional.Count == 1 && (positional[0].StartsWith('/') ? IsArmResourceId(positional[0])
                    : IsIdPart(positional[0])), "changes requires one resource name or ARM resource ID.");
                targets = [positional[0]];
                days = Integer(Get("--days"), "--days", days, 90);
                break;
            case Command.NetPath:
                Require(positional.Count == 2 && IsVmTarget(positional[0]), "net-path requires a VM name or ID and an FQDN.");
                targets = [positional[0]];
                fqdn = Hostname(positional[1]);
                port = Integer(Get("--port"), "--port", port, 65535);
                viaProxy = Get("--via-proxy") switch
                {
                    null or "auto" => ProxyMode.Auto, "yes" => ProxyMode.Yes, "no" => ProxyMode.No,
                    _ => throw new UsageException("--via-proxy must be auto, yes, or no.")
                };
                break;
        }

        if (auth == AuthMode.Cli && authSubscription is null)
        {
            var scope = subscriptions.Length > 0 ? subscriptions :
                workspace?.StartsWith('/') == true ? [workspace.Split('/')[2]] :
                targets.Length > 0 && targets.All(s => s.StartsWith('/'))
                    ? targets.Select(s => s.Split('/')[2]).Distinct(StringComparer.OrdinalIgnoreCase).ToArray() : [];
            if (scope.Length != 1)
                throw new UsageException("--auth cli requires --subscription when a single subscription cannot be inferred.");
            authSubscription = scope[0];
        }
        // arg without --subs queries the sign-in subscription. --auth sp has none and keeps every readable subscription.
        if (command == Command.Arg && Get("--subs") is null && authSubscription is not null)
            subscriptions = [authSubscription];

        return new(command, auth, json, timeout, authSubscription, query, workspace, since, from, to,
            zone, subscriptions, targets, Get("--rg"), scriptKind, script, scriptFile, parallel, managed, full, fullMaxChunks,
            timeoutValue is not null)
        {
            ProfilePath = Get("--profile"), Top = top, Fqdn = fqdn, SourceIp = sourceIp, Days = days,
            IncludeChildren = includeChildren, Port = port, ViaProxy = viaProxy,
            AllSubscriptions = allSubscriptions, DestinationIp = destinationIp, DestinationPort = destinationPort
        };
    }

    private static bool Allowed(Command command, string key) => command switch
    {
        Command.Arg => key == "--subs",
        Command.Kql => key is "--workspace" or "--since" or "--from" or "--to" or "--tz",
        Command.RunCmd => key is "--ps" or "--file" or "--sh" or "--rg" or "--sub" or "--parallel" or "--full-max-chunks",
        Command.VmStatus => key is "--rg" or "--sub" or "--parallel",
        Command.FwDeny => key is "--profile" or "--since" or "--top" or "--fqdn" or "--source" or "--src" or "--dst" or "--port",
        Command.Changes => key is "--profile" or "--days",
        Command.NetPath => key is "--profile" or "--port" or "--via-proxy",
        _ => false
    };

    private static string[] Csv(string value)
    {
        var items = value.Split(',', StringSplitOptions.TrimEntries);
        Require(items.All(s => s.Length > 0), "Comma-separated lists cannot contain empty entries.");
        return items;
    }

    private static string GuidValue(string value, string option) => Guid.TryParseExact(value, "D", out var guid) &&
        guid != Guid.Empty ? guid.ToString("D") : throw new UsageException($"{option} requires a subscription ID (GUID).");

    private static bool IsVmTarget(string value) => value.StartsWith('/')
        ? IsResourceId(value, "Microsoft.Compute", "virtualMachines")
        : Regex.IsMatch(value, @"\A[A-Za-z0-9_.-]{1,64}\z");

    // An IP address in its usual written form. IPAddress.TryParse alone also takes 443, 10.1 and 010.0.0.1
    // and reads them as other addresses than the user meant.
    internal static string? IpText(string value)
    {
        if (value.Contains('%') || !IPAddress.TryParse(value, out var ip))
            return null;
        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var parts = value.Split('.');
            if (parts.Length != 4 || parts.Any(p => p.Length is 0 or > 3 || !p.All(char.IsAsciiDigit) ||
                (p.Length > 1 && p[0] == '0') || int.Parse(p, CultureInfo.InvariantCulture) > 255))
                return null;
        }
        return ip.ToString();
    }

    internal static bool IsArmResourceId(string value)
    {
        var s = value.Split('/');
        return s.Length >= 9 && s.Length % 2 == 1 && s[0] == "" &&
            s[1].Equals("subscriptions", StringComparison.OrdinalIgnoreCase) &&
            Guid.TryParseExact(s[2], "D", out var id) && id != Guid.Empty &&
            s[3].Equals("resourceGroups", StringComparison.OrdinalIgnoreCase) && IsIdPart(s[4]) &&
            s[5].Equals("providers", StringComparison.OrdinalIgnoreCase) && s.Skip(6).All(IsIdPart);
    }

    internal static bool IsResourceId(string value, string provider, string type) => IsArmResourceId(value) &&
        value.Split('/') is ["", _, _, _, _, _, var actualProvider, var actualType, _] &&
        actualProvider.Equals(provider, StringComparison.OrdinalIgnoreCase) &&
        actualType.Equals(type, StringComparison.OrdinalIgnoreCase);

    private static bool IsIdPart(string s) => !string.IsNullOrWhiteSpace(s) &&
        s is not ("." or "..") && !s.Any(c => char.IsControl(c) || c is '?' or '#' or '\\' or '%' or '/');

    private static string Hostname(string host)
    {
        var value = host.EndsWith('.') ? host[..^1] : host;
        Require(value.Length <= 253 && value.Contains('.') && !IPAddress.TryParse(value, out _) &&
            value.Split('.').All(label => Regex.IsMatch(label, @"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z")),
            "Provide an FQDN without a scheme, port, or wildcard.");
        return value.ToLowerInvariant();
    }

    private static int Integer(string? value, string option, int defaultValue, int maximum)
    {
        if (value is null)
            return defaultValue;
        Require(int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var number) &&
            number >= 1 && number <= maximum, $"{option} must be an integer from 1 to {maximum}.");
        return number;
    }

    private static TimeSpan Duration(string value, string option, TimeSpan maximum, bool bareSeconds = false)
    {
        var m = Regex.Match(value, bareSeconds ? @"\A([0-9]+)([smhd]?)\z" : @"\A([0-9]+)([smhd])\z");
        if (!m.Success || !int.TryParse(m.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var n))
            throw new UsageException($"{option} requires a positive duration such as 30s, 5m, 2h or 1d.");
        var seconds = (long)n * (m.Groups[2].Value switch { "m" => 60, "h" => 3600, "d" => 86400, _ => 1 });
        Require(seconds > 0 && seconds <= maximum.TotalSeconds, $"{option} is out of range.");
        return TimeSpan.FromSeconds(seconds);
    }

    private static DateTimeOffset Timestamp(string value)
    {
        if (!Regex.IsMatch(value, @"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,7})?)?(Z|[+-]\d{2}:\d{2})\z") ||
            !DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.None, out var time))
            throw new UsageException("--from and --to require ISO 8601 timestamps with Z or an explicit offset.");
        return time.ToUniversalTime();
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new UsageException(message);
    }
}
