using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Azure;
using Azure.Core;
using Azure.ResourceManager;
using Azure.ResourceManager.Compute;
using Azure.ResourceManager.Compute.Models;

namespace AzOps;

internal static class ManagedRunCommand
{
    private const int OutputLimit = 4096;
    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(2);

    public static string CreateName(DateTimeOffset now) =>
        $"azops-{now.UtcDateTime.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture)}-{RandomNumberGenerator.GetHexString(12, lowercase: true)}";

    private static string Marker(string name, string stream) => $"{name}:{stream}";

    private static string Wrap(string script, ScriptKind kind, string name)
    {
        var stdout = Marker(name, "stdout");
        var stderr = Marker(name, "stderr");
        return kind == ScriptKind.Shell
            ? $"#!/bin/sh\nprintf '%s\\n' '{stdout}'\nprintf '%s\\n' '{stderr}' >&2\n{script.ReplaceLineEndings("\n")}"
            : $"[Console]::Out.WriteLine('{stdout}')\n[Console]::Error.WriteLine('{stderr}')\n" +
                ActionRunCommand.PowerShellChild(script);
    }

    public static async Task<RunResult> RunAsync(ArmClient arm, VirtualMachineResource vm, string target,
        string script, Cli cli, Stopwatch watch, CancellationToken ct, Func<TimeSpan, CancellationToken, Task>? delay = null,
        TimeSpan? deletionTimeout = null)
    {
        delay ??= Task.Delay;
        var location = (await vm.GetAsync(cancellationToken: ct)).Value.Data.Location;
        var name = CreateName(DateTimeOffset.UtcNow);
        var resource = arm.GetVirtualMachineRunCommandResource(new ResourceIdentifier($"{vm.Id}/runCommands/{name}"));
        var commands = vm.GetVirtualMachineRunCommands();
        var data = new VirtualMachineRunCommandData(location)
        {
            Source = new VirtualMachineRunCommandScriptSource
            {
                Script = cli.Full ? script : Wrap(script, cli.ScriptKind!.Value, name)
            },
            AsyncExecution = true,
            TimeoutInSeconds = (int)cli.Timeout.TotalSeconds,
            TreatFailureAsDeploymentFailure = false
        };

        RunResult result;
        string? warning;
        var mayExist = false;
        try
        {
            await AzureOperations.StartRunCommandWithRetryAsync(async token =>
            {
                mayExist = true;
                try
                {
                    return await commands.CreateOrUpdateAsync(WaitUntil.Started, name, data, token);
                }
                catch (RequestFailedException ex) when (ex.Status is >= 400 and < 500 and not 408)
                {
                    mayExist = false;
                    throw;
                }
            }, ct, delay);
            var view = await WaitForResultAsync(resource, delay, ct);
            result = Assemble(target, vm.Id.ToString(), name, view, AzureOperations.Seconds(watch), cli.Full);
        }
        catch (Exception ex) when (Errors.Expected(ex))
        {
            result = AzureOperations.RunFailure(target, vm.Id.ToString(), watch, cli, ex, ct);
        }
        finally
        {
            warning = mayExist
                ? await DeleteAsync(resource, cli.Auth, delay, deletionTimeout ?? TimeSpan.FromMinutes(2))
                : null;
        }
        return result with { Warning = warning };
    }

    private static async Task<VirtualMachineRunCommandInstanceView> WaitForResultAsync(
        VirtualMachineRunCommandResource resource, Func<TimeSpan, CancellationToken, Task> delay, CancellationToken ct)
    {
        // The regional ARM operation URL can require broader RBAC than reading the named command.
        while (true)
        {
            var data = await ReadAsync(resource, "instanceView", ct);
            var view = data?.InstanceView;
            var state = view?.ExecutionState;
            if (view is not null && (state == ExecutionState.Succeeded || state == ExecutionState.Failed ||
                state == ExecutionState.TimedOut || state == ExecutionState.Canceled))
                return view;
            if (string.Equals(data?.ProvisioningState, "Failed", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(data?.ProvisioningState, "Canceled", StringComparison.OrdinalIgnoreCase))
                throw new OperationException("Azure could not provision the managed Run Command.");
            await delay(PollInterval, ct);
        }
    }

    private static async Task<VirtualMachineRunCommandData?> ReadAsync(
        VirtualMachineRunCommandResource resource, string? expand, CancellationToken ct)
    {
        try { return (await resource.GetAsync(expand, ct)).Value.Data; }
        catch (RequestFailedException ex) when (ex.Status == 404) { return null; }
    }

    private static async Task<string?> DeleteAsync(VirtualMachineRunCommandResource resource, AuthMode auth,
        Func<TimeSpan, CancellationToken, Task> delay, TimeSpan timeout)
    {
        // Cleanup must still run after the command's deadline or Ctrl+C.
        using var cleanup = new CancellationTokenSource(timeout);
        try
        {
            var operation = await AzureOperations.StartRunCommandWithRetryAsync(
                ct => resource.DeleteAsync(WaitUntil.Started, ct), cleanup.Token, delay);
            if (operation.GetRawResponse().Status is not (200 or 204))
                while (await ReadAsync(resource, null, cleanup.Token) is not null)
                    await delay(PollInterval, cleanup.Token);
            return null;
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            return null;
        }
        catch (Exception ex) when (Errors.Expected(ex))
        {
            var reason = cleanup.IsCancellationRequested ? "Deletion confirmation timed out." :
                Errors.Describe(ex, auth, cleanup.Token);
            return $"Could not confirm deletion of {resource.Id}. {reason}";
        }
    }

    internal static RunResult Assemble(string target, string id, string name, VirtualMachineRunCommandInstanceView view,
        double seconds, bool full = false)
    {
        var (stdout, stdoutComplete) = full ? (view.Output ?? "", false) : ReadStream(view.Output, Marker(name, "stdout"));
        var (stderr, stderrComplete) = full ? (view.Error ?? "", false) : ReadStream(view.Error, Marker(name, "stderr"));
        var outputState = full ? "unverified" : stdoutComplete && stderrComplete ? "complete" :
            (!stdoutComplete && NearTailLimit(stdout)) || (!stderrComplete && NearTailLimit(stderr)) ? "truncated" :
            "possibly-truncated";
        var outputError = outputState switch
        {
            "truncated" => "Azure truncated a stream (managed Run Command instance view limit: 4096 bytes per stream).",
            "possibly-truncated" => "Output may be truncated; a stream is missing its start marker.",
            _ => null
        };
        var (status, executionError) = view.ExecutionState switch
        {
            var state when state == ExecutionState.TimedOut => ("timed-out", "Azure reported that the script timed out."),
            var state when state == ExecutionState.Canceled => ("cancelled", "Azure reported that the script was cancelled."),
            _ when view.ExitCode is not null and not 0 => ("script-failed", "The script returned a nonzero exit code."),
            var state when state != ExecutionState.Succeeded => ("failed", "Azure did not report successful script execution."),
            _ when view.ExitCode is null || (!full && (view.StartOn is null || view.EndOn is null)) =>
                ("output-incomplete", "Managed Run Command did not return the exit code or execution timestamps."),
            _ when outputError is not null => ("output-incomplete", null),
            _ => ("succeeded", null)
        };
        var error = executionError is null ? outputError : outputError is null ? executionError : $"{executionError} {outputError}";
        return new(target, id, status, view.ExitCode, seconds, stdout, stderr, outputState, error,
            view.StartOn?.ToUniversalTime(), view.EndOn?.ToUniversalTime());
    }

    private static (string Text, bool Complete) ReadStream(string? value, string marker)
    {
        if (value == marker)
            return ("", true);
        if (value?.StartsWith(marker + "\r\n", StringComparison.Ordinal) == true)
            return (value[(marker.Length + 2)..], true);
        if (value?.StartsWith(marker + "\n", StringComparison.Ordinal) == true)
            return (value[(marker.Length + 1)..], true);
        return (value ?? "", false);
    }

    private static bool NearTailLimit(string value) => Encoding.UTF8.GetByteCount(value) >= OutputLimit - 3;
}
