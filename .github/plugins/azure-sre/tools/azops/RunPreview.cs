using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzOps;

// azops run: preview only. It reads the targets from Resource Graph and describes what
// a script would do. This file has no way to submit anything to a VM: it can only call
// IAzureReader, whose requests are limited to reads (see ArmRead).

internal sealed record RunTarget(string ResourceId, string Name, string ResourceGroup, string SubscriptionId, string Location,
    string OsType, string PowerState, string Power, string SelectedBy);
// The script text is never part of the output: a script can hold secrets.
internal sealed record RunScript(string Kind, int Lines, int Bytes, string Sha256);
internal sealed record RunEta(int VirtualMachines, int Parallel, int MinimumSeconds, int MaximumSecondsPerVm, string Confidence, string Basis);
internal sealed record RunDetails(bool Executed, RunTarget[] Targets, string[] NotFound, RunScript Script, string RiskLevel,
    string[] RiskFindings, RunEta Eta, bool ConfirmationRequired);

internal static class RunPreview
{
    public const string Usage = "Use: azops run <VM resource ID or name>[,...] --script \"<text>\" (or --file <path>). " +
        "A resource group ID selects every VM in it. This is a preview: it shows targets, script, risks and expected time, and runs nothing.";
    public const string TypeUnsupported = "TargetTypeUnsupported";
    private const string VmType = "microsoft.compute/virtualmachines";
    private const int Parallel = 4;
    internal const string RestrictionsUrl = "https://learn.microsoft.com/azure/virtual-machines/windows/run-command#restrictions";

    // Patterns that suggest a script changes the machine. A script with none of them is not proven read-only.
    private static readonly (string Finding, Regex Pattern)[] Patterns =
    [
        ("restarts or shuts down the machine", Word(@"shutdown|reboot|poweroff|halt|init\s+[06]|Restart-Computer|Stop-Computer")),
        ("stops, restarts or kills services or processes", Word(@"Stop-Service|Restart-Service|Stop-Process|taskkill|kill|pkill|killall|systemctl\s+(stop|restart|disable|mask)|service\s+\S+\s+(stop|restart)|sc\s+(stop|delete|config)|net\s+stop")),
        ("deletes or overwrites files or disks", Word(@"rm|rmdir|del|erase|Remove-Item|Clear-Content|format|mkfs\S*|dd|truncate|shred|Clear-Disk|Format-Volume")),
        ("writes files, settings or the registry", Word(@"Set-\w+|New-\w+|Add-\w+|Out-File|reg\s+(add|delete|import)|sed\s+-i|tee|chmod|chown|mv|cp|move|copy|ln|touch|mkdir|sysctl\s+-w|crontab|schtasks")),
        ("writes through shell redirection", new Regex(@"(?<![0-9&|<>-])>>?(?![&|>])", RegexOptions.CultureInvariant)),
        ("changes users, groups or passwords", Word(@"useradd|userdel|usermod|passwd|chpasswd|net\s+user|net\s+localgroup|New-LocalUser|Add-LocalGroupMember")),
        ("changes firewall or network settings", Word(@"iptables|nft|ufw|firewall-cmd|netsh|route\s+(add|delete|del)|ip\s+(route|link|addr)\s+(add|del|set|replace)|Set-NetFirewall\w*|New-NetFirewallRule|Disable-NetAdapter")),
        ("installs, removes or updates software", Word(@"apt|apt-get|yum|dnf|zypper|rpm|dpkg|pip|npm|msiexec|winget|choco|Install-\w+|Uninstall-\w+")),
        ("downloads or runs remote content", Word(@"curl|wget|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|Invoke-Expression|iex|Start-BitsTransfer|bash\s+-c|sh\s+-c"))
    ];

    private static Regex Word(string alternatives) =>
        new($@"(?<![\w-])(?:{alternatives})(?![\w-])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static async Task<TriageReport> RunAsync(TriageContext context)
    {
        var a = context.Args;
        TriageArgs.Require(a.Positional.Length == 1, Usage);
        TriageArgs.Require(a.Script is null != a.ScriptFile is null, "Give the script once, with --script \"<text>\" or --file <path>. " + Usage);
        var text = a.Script ?? ReadScript(a.ScriptFile!);
        TriageArgs.Require(!string.IsNullOrWhiteSpace(text), "The script is empty.");
        TriageArgs.Require(text.Length <= 256 * 1024, "The script is longer than 256 KB.");

        var inputs = a.Positional[0].Split(',', StringSplitOptions.TrimEntries);
        TriageArgs.Require(inputs.All(i => i.Length > 0) && inputs.Length <= 50, "Give 1 to 50 targets separated by commas, with no empty entry.");
        var filter = new NameFilter([VmType], null, a.ResourceGroup, a.Sub);
        // Every ID in the list is checked before the first lookup, whatever its position.
        // The script's facts and risk are shown on every report, whatever happens to the targets.
        TriageReport Stopped(TriageReport report)
        {
            var (info, level, findings) = Describe(text, "undetermined");
            return report with
            {
                Conclusion = [ScriptLine(info), RiskLine(level, findings), "Nothing was run. The risk above is for the script text alone; no target was accepted."],
                Details = new { executed = false, script = info, riskLevel = level, riskFindings = findings }
            };
        }
        TriageReport Unsupported(string message) => Stopped(new("run", TriageReport.NeedsInput, TypeUnsupported, message)
        {
            Issue = new(TypeUnsupported, null, message, [], 0, null),
            NextSteps = ["Give the resource ID or name of an Azure virtual machine. For the state of another kind of resource, use azops check with its name."],
            ExitCode = (int)ExitCode.Validation
        });
        if (NameResolver.Preflight(inputs, filter, input => GroupId(input) is not null) is { } bad)
            return Stopped(Triage.NameProblem("run", bad));
        // A resource ID of another type is refused before anything is read. Its type is read from the ID itself.
        if (inputs.FirstOrDefault(i => NameResolver.LooksLikeId(i) && GroupId(i) is null && NameResolver.TypeOf(i) != VmType) is { } other)
            return Unsupported($"The resource ID {other} is of type {NameResolver.TypeOf(other) ?? "unknown"}, which is not an Azure virtual machine. " +
                $"azops did not look it up. {OnlyVms}");
        var selected = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);   // VM resource ID -> how it was selected
        var groups = new List<(string Subscription, string Group)>();
        var resolved = new List<Resolution>();
        foreach (var input in inputs)
        {
            if (GroupId(input) is { } group)
            {
                groups.Add(group);
                continue;
            }
            var (resolution, issue) = await NameResolver.ResolveAsync(context, input, filter);
            if (issue is { Code: NameResolver.NotFound })
            {
                // No VM has the name. One more read says whether a resource of another type does, so the user is not sent to check the spelling.
                var any = await context.CaptureAsync(t => context.Azure.GraphFirstPageAsync(
                    NameResolver.Query(input, filter with { Types = null }), a.Sub is null ? [] : [a.Sub], t));
                // A VM that appeared between the two reads is left out: this answer is about what is not a VM.
                var others = any.Ok ? any.Value!.Rows.Where(r => Connectivity.Text(r, "match") == "exact" &&
                    !Connectivity.Text(r, "type").Equals(VmType, StringComparison.OrdinalIgnoreCase)).Take(3).ToArray() : [];
                var cutShort = any.Ok && (any.Value!.Truncated || any.Value.ScopeLimited || any.Value.TotalRecords > any.Value.Rows.Count)
                    ? " This lookup was cut short or did not cover every subscription, so other resources with this name may exist, a virtual machine included." : "";
                if (others.Length > 0)
                    return Unsupported($"'{input}' was found, but not as an Azure virtual machine: " +
                        string.Join("; ", others.Select(r => $"{Connectivity.Text(r, "id")} is of type {Connectivity.Text(r, "type")}")) + $".{cutShort} {OnlyVms}") with { Resolved = resolved };
            }
            if (issue is not null)
                return Stopped(Triage.NameProblem("run", issue, "Choose one and ask for the preview again with its resource ID. A partial match is never used as a target.")) with { Resolved = resolved };
            resolved.Add(resolution!);
            selected.TryAdd(resolution!.ResourceId, resolution.InputKind == "Name" ? "name" : "resource ID");
        }

        var clauses = groups.Select(g => $"(subscriptionId =~ {Kql.Str(g.Subscription.ToLowerInvariant())} and resourceGroup =~ {Kql.Str(g.Group.ToLowerInvariant())})").ToList();
        if (selected.Count > 0)
            clauses.Add($"tolower(id) in ({string.Join(", ", selected.Keys.Select(id => Kql.Str(id.ToLowerInvariant())))})");
        var scope = selected.Keys.Select(id => id.Split('/')[2]).Concat(groups.Select(g => g.Subscription))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var rows = await context.Azure.GraphAllAsync(Kql.Load("run-targets", ("selector", string.Join(" or ", clauses))), scope, context.Deadline);
        return Build(text, rows, selected, groups.Select(g => $"/subscriptions/{g.Subscription}/resourceGroups/{g.Group}").ToArray()) with { Resolved = resolved };
    }

    private const string OnlyVms = "azops run previews scripts for Azure virtual machines (Microsoft.Compute/virtualMachines) only, so this is not a target. Nothing was run.";

    private static (RunScript Info, string Level, string[] Findings) Describe(string script, string kind)
    {
        var normalized = script.Replace("\r\n", "\n", StringComparison.Ordinal);
        // A newline at the end closes the last line; it does not start another one.
        var lines = normalized.Length == 0 ? 0 : normalized.Split('\n').Length - (normalized.EndsWith('\n') ? 1 : 0);
        var info = new RunScript(kind, lines, Encoding.UTF8.GetByteCount(normalized),
            Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(normalized))));
        var findings = Patterns.Where(p => p.Pattern.IsMatch(normalized)).Select(p => p.Finding).ToArray();
        return (info, findings.Length > 0 ? "ChangesState" : "NoChangePatternFound", findings);
    }

    private static string ScriptLine(RunScript info) =>
        $"Script: {info.Kind}, {info.Lines} line(s), {info.Bytes} bytes, SHA-256 {info.Sha256}. The script text is not shown.";

    private static string RiskLine(string level, string[] findings) => level == "ChangesState"
        ? $"Risk: ChangesState. The script matches patterns for a script that {string.Join("; ", findings)}."
        : "Risk: NoChangePatternFound. No pattern for a change was matched. This is a text check only and does not prove the script is read-only.";

    private static (string Subscription, string Group)? GroupId(string input) =>
        Regex.Match(input, @"\A/subscriptions/([0-9a-fA-F-]{36})/resourceGroups/([A-Za-z0-9._()\-]{1,90})/?\z", RegexOptions.IgnoreCase) is { Success: true } group
            && TriageArgs.IsGuid(group.Groups[1].Value) ? (group.Groups[1].Value, group.Groups[2].Value) : null;

    internal static TriageReport Build(string script, IReadOnlyList<Dictionary<string, JsonElement>> rows,
        IReadOnlyDictionary<string, string> selected, string[] groups)
    {
        var targets = rows.Select(r =>
        {
            var id = Connectivity.Text(r, "id");
            var power = Connectivity.Text(r, "powerState");
            return new RunTarget(id, Connectivity.Text(r, "name"), Connectivity.Text(r, "resourceGroup"), Connectivity.Text(r, "subscriptionId"),
                Connectivity.Text(r, "location"), Connectivity.Text(r, "osType"), power.Length == 0 ? "not reported" : power,
                power.Length == 0 ? "unknown" : power.Equals("PowerState/running", StringComparison.OrdinalIgnoreCase) ? "running" : "notRunning",
                selected.GetValueOrDefault(id) ?? "resource group");
        }).ToArray();
        var found = targets.Select(t => t.ResourceId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var missing = selected.Keys.Where(id => !found.Contains(id)).ToArray();
        // One script kind is named only when every target reports the same OS.
        var systems = targets.Select(t => t.OsType).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var kind = systems is [{ Length: > 0 } os] ? os.Equals("Windows", StringComparison.OrdinalIgnoreCase) ? "PowerShell" : "shell" : "undetermined";
        var (info, level, findings) = Describe(script, kind);
        var waves = Math.Max(1, (int)Math.Ceiling(targets.Length / (double)Parallel));
        var eta = new RunEta(targets.Length, Parallel, waves * 20, 90 * 60, "Low",
            "Not measured for this script. Run Command takes about 20 seconds at minimum and stops a script after 90 minutes (Microsoft Learn); " +
            $"{Parallel} VMs at a time is the azops default.");
        var byName = targets.Where(t => t.SelectedBy == "name").ToArray();
        var running = targets.Count(t => t.Power == "running");
        var notRunning = targets.Where(t => t.Power == "notRunning").ToArray();
        var powerUnknown = targets.Where(t => t.Power == "unknown").ToArray();
        var counts = $"{running} reported running, {notRunning.Length} reported not running, {powerUnknown.Length} with no power state reported";

        var conclusion = new List<string>
        {
            $"Targets ({targets.Length}): " + (targets.Length == 0 ? "none found." : string.Join("; ", targets.Select(t =>
                $"{t.ResourceId} ({(t.OsType.Length == 0 ? "OS not reported" : t.OsType)}, {t.PowerState}, selected by {t.SelectedBy})"))),
            ScriptLine(info),
            RiskLine(level, findings),
            targets.Length == 0 ? "Expected time: not estimated, because there is no target."
                : $"Expected time: at least about {eta.MinimumSeconds} seconds for {targets.Length} VM(s), and up to 90 minutes per VM if the script runs long. Confidence: Low. {eta.Basis}"
        };
        var basis = new List<string>
        {
            $"Run Command restrictions that apply to any script: it runs as SYSTEM on Windows and as root on Linux; only the last 4,096 bytes of output come back; one script runs at a time per VM; a running script can't be cancelled; the limit is 90 minutes ({RestrictionsUrl})."
        };

        var unknown = new List<string> { "What the script actually does on the machine. Only its text was checked, against a fixed list of patterns." };
        if (missing.Length > 0)
            unknown.Add($"Not found in Resource Graph, so not a target: {string.Join(", ", missing)}. The ID may be mistyped, deleted, or not readable.");
        if (notRunning.Length > 0)
            unknown.Add($"{notRunning.Length} target(s) are reported as not running: {string.Join(", ", notRunning.Select(t => $"{t.Name} ({t.PowerState})"))}. Run Command needs a running VM.");
        if (powerUnknown.Length > 0)
            unknown.Add($"{powerUnknown.Length} target(s) report no power state, so whether they are running is unknown: {string.Join(", ", powerUnknown.Select(t => t.Name))}.");
        if (kind == "undetermined" && targets.Length > 0)
            unknown.Add("The targets mix operating systems or at least one does not report its OS, so the script kind is not assumed and one script cannot be assumed to fit all of them.");
        unknown.Add("Whether any target is ready for Run Command. VM agent status and outbound connectivity were not checked, so a running VM is not known to be ready.");
        if (groups.Length > 0)
            unknown.Add($"Resource group scope {string.Join(", ", groups)} was expanded to the VMs Resource Graph lists now; VMs created since may be missing.");

        var next = new List<string>();
        if (byName.Length > 0)
            next.Add($"Confirm these are the VMs you mean. They were found by name: {string.Join("; ", byName.Select(t => t.ResourceId))}");
        next.Add("Review the targets, the script and the risks above with the person who owns these VMs.");
        next.Add("This trial version only previews. Running the script is not available here.");

        var answer = targets.Length == 0
            ? "Preview only, nothing was run, and no target VM was found."
            : $"Preview only, nothing was run. {targets.Length} VM(s) selected ({counts}); risk level {level}; expected time at least about {eta.MinimumSeconds} seconds (confidence Low).";
        return new("run", TriageReport.Complete, "PreviewOnly", answer)
        {
            Query = new { targets = selected.Keys.Concat(groups).ToArray(), scriptSha256 = info.Sha256 },
            Conclusion = conclusion,
            Basis = basis,
            Sources = [new("Resource Graph (virtual machines)", SourceWords.Queried, $"{targets.Length} VM(s) read. No request was sent to any VM.")],
            Unknown = unknown,
            NextSteps = next,
            Details = new RunDetails(false, targets, missing, info, level, findings, eta, true),
            // A preview is a report and exits 0. Only when every named VM was not found is there no result.
            ExitCode = targets.Length == 0 && groups.Length == 0 ? (int)ExitCode.Validation : (int)ExitCode.Success
        };
    }

    private static string ReadScript(string path)
    {
        try
        {
            // PowerShell passes ~ to a program as it is, so it is expanded here as it is for --profile.
            return File.ReadAllText(Platform.ExpandHome(path, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                OperatingSystem.IsWindows()));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new UsageException("Cannot read the script file. Check its path and permissions.");
        }
    }
}
