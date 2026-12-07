using System.Diagnostics;
using System.Text.Json;
using Azure;
using Azure.Core;
using Azure.ResourceManager.Compute;
using Azure.ResourceManager.Compute.Models;

namespace AzOps;

internal sealed partial class AzureOperations
{
    private const string InventoryProjection = """
        | extend vmKey=tolower(id), os=tostring(properties.storageProfile.osDisk.osType),
                 power=tostring(properties.extended.instanceView.powerState.code),
                 agent=tostring(properties.extended.instanceView.vmAgent.statuses[0].code)
        | project id, name, vmKey, os, power, agent
        """;
    private const string InventoryNetwork = """
        | join kind=leftouter (
            Resources
            | where type =~ 'microsoft.network/networkinterfaces'
            | extend vmKey=tolower(tostring(properties.virtualMachine.id))
            | where isnotempty(vmKey)
            | mv-expand config=properties.ipConfigurations limit 2000
            | extend ip=tostring(config.properties.privateIPAddress)
            | where isnotempty(ip)
            | summarize privateIps=make_set(ip) by vmKey
        ) on vmKey
        | project id, name, os, power, agent, privateIps
        """;

    private sealed record Selection(string Target, Vm? Vm, string? Error);

    public async Task<VmStatusResult[]> StatusAsync(Cli cli, CancellationToken ct)
    {
        var selections = await ResolveAsync(cli, withNetwork: true, ct);
        return await ForEachVmAsync(selections, cli.Parallel, async (s, token) =>
        {
            var vm = s.Vm!;
            if (!string.IsNullOrEmpty(vm.Power) && (!Running(vm.Power) || !string.IsNullOrEmpty(vm.Agent)))
                return new VmStatusResult(s.Target, vm, null);
            try
            {
                var view = await GetViewAsync(vm.Id, token);
                var power = Power(view);
                return new(s.Target, vm with { Power = power, Agent = Agent(view) },
                    string.IsNullOrEmpty(power) ? "VM instance view did not report power state." : null);
            }
            catch (Exception ex) when (Errors.Expected(ex))
            {
                return new(s.Target, vm, Errors.Describe(ex, cli.Auth, token));
            }
        }, (s, error) => new(s.Target, s.Vm, error), ct);
    }

    public async Task<RunResult[]> RunAsync(Cli cli, string script, CancellationToken ct, CancellationToken cancel)
    {
        var marker = "AZOPS_" + Guid.NewGuid().ToString("N");
        var scriptLines = cli.Managed || cli.Full ? [] : ActionRunCommand.Wrap(script, cli.ScriptKind!.Value, marker);
        var selections = await ResolveAsync(cli, withNetwork: false, ct);
        return await ForEachVmAsync(selections, cli.Parallel, async (s, batchToken) =>
        {
            var watch = Stopwatch.StartNew();
            // Extend only the VM that needs more time; discovery and other VMs keep their own deadlines.
            using var fullDeadline = cli.AutoFullTimeout ? CancellationTokenSource.CreateLinkedTokenSource(batchToken) : null;
            fullDeadline?.CancelAfter(cli.Timeout);
            var token = fullDeadline?.Token ?? batchToken;
            var vm = s.Vm!;
            RunResult Fail(string status, string error) =>
                new(s.Target, vm.Id, status, null, Seconds(watch), "", "", "not-available", error);
            var expectedOs = cli.ScriptKind == ScriptKind.PowerShell ? "Windows" : "Linux";
            if (!vm.Os.Equals(expectedOs, StringComparison.OrdinalIgnoreCase))
                return Fail("invalid-target", $"Expected {expectedOs}; Resource Graph reported {Display(vm.Os)}.");
            try
            {
                var resource = arm.GetVirtualMachineResource(new ResourceIdentifier(vm.Id));
                var power = Power((await resource.InstanceViewAsync(token)).Value);
                if (string.IsNullOrEmpty(power))
                    return Fail("power-unknown", "VM instance view did not report power state; no command was submitted.");
                if (!Running(power))
                    return Fail("not-running", $"VM must be running; instance view reported {Display(power)}.");
                if (cli.Full)
                {
                    async Task<RunResult> InvokeAction(string guestScript, CancellationToken guestToken)
                    {
                        var messages = await InvokeActionAsync(resource, cli.ScriptKind!.Value, guestScript.Split('\n'), guestToken);
                        var (stdout, stderr) = ActionRunCommand.ReadStreams(messages);
                        return new(s.Target, vm.Id, "succeeded", null, Seconds(watch), stdout, stderr, "unverified", null);
                    }

                    return await FullRunCommand.RunAsync(s.Target, vm.Id, script, cli, watch,
                        cli.Managed
                            ? (guestScript, guestToken) => ManagedRunCommand.RunAsync(arm, resource, s.Target, guestScript, cli, watch, guestToken)
                            : InvokeAction,
                        InvokeAction, Console.Error.WriteLine, token,
                        fullDeadline is null ? null : chunks =>
                        {
                            var remaining = FullRunCommand.DefaultTimeout(cli.Timeout, chunks) - watch.Elapsed;
                            fullDeadline.CancelAfter(remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero);
                        });
                }
                if (cli.Managed)
                    return await ManagedRunCommand.RunAsync(arm, resource, s.Target, script, cli, watch, token);

                var output = ActionRunCommand.Parse(await InvokeActionAsync(resource, cli.ScriptKind!.Value, scriptLines, token), marker);
                var status = output.ExitCode is not null and not 0 ? "script-failed" :
                    output.State == "complete" ? "succeeded" : "output-incomplete";
                var error = output.State switch
                {
                    "complete" => status == "script-failed" ? "The script returned a nonzero exit code." : null,
                    "truncated" => "Azure truncated the output (action Run Command limit: 4096 bytes).",
                    "possibly-truncated" => "Output may have been truncated (action Run Command limit: 4096 bytes).",
                    _ => "Missing output boundaries; script result or output completeness could not be verified."
                };
                return new(s.Target, vm.Id, status, output.ExitCode, Seconds(watch), output.Stdout, output.Stderr, output.State, error);
            }
            catch (Exception ex) when (Errors.Expected(ex))
            {
                return RunFailure(s.Target, vm.Id, watch, cli, ex, token);
            }
        }, (s, error) => new(s.Target, s.Vm?.Id, s.Vm is null ? "invalid-target" : "cancelled",
            null, 0, "", "", "not-available", error), cli.AutoFullTimeout ? cancel : ct);
    }

    private static async Task<ActionMessage[]> InvokeActionAsync(VirtualMachineResource resource, ScriptKind kind,
        IEnumerable<string> lines, CancellationToken ct)
    {
        var input = new RunCommandInput(kind == ScriptKind.PowerShell ? "RunPowerShellScript" : "RunShellScript");
        foreach (var line in lines)
            input.Script.Add(line);
        var operation = await StartRunCommandWithRetryAsync(token => resource.RunCommandAsync(WaitUntil.Started, input, token), ct);
        var response = await operation.WaitForCompletionAsync(ct);
        return response.Value.Value.Select(s => new ActionMessage(s.Code, s.Message)).ToArray();
    }

    internal static RunResult RunFailure(string target, string id, Stopwatch watch, Cli cli, Exception ex, CancellationToken ct)
    {
        var status = ct.IsCancellationRequested ? "cancelled" : ex is RequestFailedException { Status: 409 } ? "conflict" : "failed";
        var error = Errors.Describe(ex, cli.Auth, ct);
        if (status == "cancelled" && !cli.Managed)
            error += " A submitted script may still be running on the VM.";
        return new(target, id, status, null, Seconds(watch), "", "", "not-available", error);
    }

    internal static async Task<T> StartRunCommandWithRetryAsync<T>(Func<CancellationToken, Task<T>> start,
        CancellationToken ct, Func<TimeSpan, CancellationToken, Task>? delay = null, Func<double>? jitter = null)
    {
        const int conflictRetries = 7;
        delay ??= Task.Delay;
        jitter ??= Random.Shared.NextDouble;
        for (var attempt = 0; ; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            try { return await start(ct); }
            catch (RequestFailedException ex) when (ex.Status == 409 && attempt < conflictRetries)
            {
                var seconds = Math.Min(24, (2 << attempt) * (0.8 + 0.4 * jitter()));
                await delay(TimeSpan.FromSeconds(seconds), ct);
            }
        }
    }

    private async Task<Selection[]> ResolveAsync(Cli cli, bool withNetwork, CancellationToken ct)
    {
        var lines = new List<string> { "Resources", "| where type =~ 'microsoft.compute/virtualmachines'" };
        if (cli.ResourceGroup is not null)
            lines.Add($"| where resourceGroup =~ {Kusto(cli.ResourceGroup)}");
        var names = cli.Targets.Where(s => !s.StartsWith('/')).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var ids = cli.Targets.Where(s => s.StartsWith('/')).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var filters = new List<string>();
        if (names.Length > 0)
            filters.Add($"name in~ ({string.Join(", ", names.Select(Kusto))})");
        if (ids.Length > 0)
            filters.Add($"id in~ ({string.Join(", ", ids.Select(Kusto))})");
        if (filters.Count > 0)
            lines.Add("| where " + string.Join(" or ", filters));
        lines.Add(InventoryProjection);
        lines.Add(withNetwork ? InventoryNetwork : "| project id, name, os, power, agent");
        lines.Add("| order by id asc");

        // Full IDs carry their own scope; name lookups must still search all visible subscriptions.
        var subscriptions = cli.Subscriptions.Length > 0 || ids.Length == 0 || names.Length > 0 ?
            cli.Subscriptions : ids.Select(id => id.Split('/')[2]).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var inventory = await GraphAsync(string.Join('\n', lines), subscriptions, ct);
        if (inventory.Warning is { } warning)
            throw new OperationException(warning);
        var vms = inventory.Rows.Select(row => new Vm(Text(row, "id"), Text(row, "name"),
            Text(row, "os"), Text(row, "power"), Text(row, "agent"),
            row.TryGetValue("privateIps", out var ips) && ips.ValueKind == JsonValueKind.Array
                ? ips.EnumerateArray().Select(ip => ip.GetString()!).Order(StringComparer.Ordinal).ToArray() : []))
            .DistinctBy(vm => vm.Id, StringComparer.OrdinalIgnoreCase).ToArray();
        if (cli.Targets.Length == 0)
            return vms.Select(vm => new Selection(vm.Name, vm, null)).ToArray();
        var byName = vms.ToLookup(vm => vm.Name, StringComparer.OrdinalIgnoreCase);
        var byId = vms.ToDictionary(vm => vm.Id, StringComparer.OrdinalIgnoreCase);
        return cli.Targets.Select(target =>
        {
            if (target.StartsWith('/'))
                return byId.TryGetValue(target, out var vm) ? new Selection(target, vm, null) :
                    new Selection(target, null, "VM resource ID not found or not visible in the selected scope.");
            var matching = byName[target].Take(2).ToArray();
            return matching.Length switch
            {
                0 => new Selection(target, null, "VM not found or not visible in the selected scope."),
                1 => new Selection(target, matching[0], null),
                _ => new Selection(target, null, "VM name is ambiguous; use a resource ID, --rg, or --sub.")
            };
        }).ToArray();
    }

    private static async Task<T[]> ForEachVmAsync<T>(Selection[] selections, int parallel,
        Func<Selection, CancellationToken, Task<T>> work, Func<Selection, string, T> failure, CancellationToken ct) where T : class
    {
        var results = new T?[selections.Length];
        var grouped = selections.Select((s, i) => (s, i)).Where(item =>
        {
            if (item.s.Vm is not null)
                return true;
            results[item.i] = failure(item.s, item.s.Error!);
            return false;
        }).GroupBy(item => item.s.Vm!.Id, StringComparer.OrdinalIgnoreCase).ToArray();
        try
        {
            await Parallel.ForEachAsync(grouped, new ParallelOptions { MaxDegreeOfParallelism = parallel, CancellationToken = ct },
                async (group, token) =>
                {
                    foreach (var (s, i) in group)
                    {
                        token.ThrowIfCancellationRequested();
                        results[i] = await work(s, token);
                    }
                });
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        return results.Select((r, i) => r ?? failure(selections[i], "Not started before cancellation or timeout.")).ToArray();
    }

    private async Task<VirtualMachineInstanceView> GetViewAsync(string id, CancellationToken ct) =>
        (await arm.GetVirtualMachineResource(new ResourceIdentifier(id)).InstanceViewAsync(ct)).Value;

    private static bool Running(string power) => power.Equals("PowerState/running", StringComparison.OrdinalIgnoreCase);
    private static string Display(string value) => value.Length == 0 ? "unknown" : value;
    private static string Power(VirtualMachineInstanceView view) => view.Statuses
        .FirstOrDefault(s => s.Code?.StartsWith("PowerState/", StringComparison.OrdinalIgnoreCase) == true)?.Code ?? "";
    private static string Agent(VirtualMachineInstanceView view) => view.VmAgent?.Statuses
        .Select(s => s.Code).FirstOrDefault(code => !string.IsNullOrEmpty(code)) ?? "";
    private static string Text(Dictionary<string, JsonElement> row, string key) =>
        row.TryGetValue(key, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString()! : "";
    private static string Kusto(string text) => JsonSerializer.Serialize(text);
    internal static double Seconds(Stopwatch watch) => Math.Round(watch.Elapsed.TotalSeconds, 3);
}
