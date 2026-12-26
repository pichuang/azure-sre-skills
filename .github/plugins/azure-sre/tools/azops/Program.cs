using System.Text.Json;
using Azure;
using Azure.Identity;

namespace AzOps;

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        Cli? cli = null;
        using var cancel = new CancellationTokenSource();
        ConsoleCancelEventHandler onCancel = (_, e) => { e.Cancel = true; cancel.Cancel(); };
        Console.CancelKeyPress += onCancel;
        try
        {
            if (TriageArgs.Handles(args))
                return await Triage.RunAsync(args, Console.Out, cancel.Token);
            cli = Cli.Parse(args);
            if (cli is null)
            {
                Console.WriteLine(Cli.Help);
                return (int)ExitCode.Success;
            }
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancel.Token);
            deadline.CancelAfter(cli.Timeout);
            var ct = deadline.Token;
            var query = cli.Query;
            if (cli.Command == Command.Kql && query?.StartsWith('@') == true)
                query = await ReadInputAsync(query[1..], "KQL query", ct);
            var script = cli.Script;
            if (cli.ScriptFile is not null)
                script = await ReadInputAsync(cli.ScriptFile, "PowerShell script", ct);
            if (cli.Command == Command.RunCmd && !cli.Managed && !cli.Full && cli.ScriptKind == ScriptKind.PowerShell)
                ActionRunCommand.ValidatePowerShellLength(script!);
            var profile = cli.IsScenario ? await OpsProfile.LoadAsync(cli.ProfilePath, ct) : null;
            using var auth = await Authentication.CreateAsync(cli, ct);
            var azure = new AzureOperations(auth.Credential);
            if (profile is not null)
                return (int)await azure.RunScenarioAsync(cli, profile, Console.Out, ct);
            return (int)await ExecuteAsync(azure, auth, cli, query, script, ct, cancel.Token);
        }
        catch (Exception ex) when (Errors.Expected(ex))
        {
            var code = Errors.Exit(ex);
            var message = cancel.IsCancellationRequested ? "Cancelled." : Errors.Describe(ex, cli?.Auth ?? AuthMode.Cli);
            if (cli?.Json == true || (cli is null && args.TakeWhile(a => a != "--").Contains("--json")))
                Output.Json(Console.Out, new ErrorResult(message, (int)code));
            else
                Console.Error.WriteLine($"azops: {message}");
            return (int)code;
        }
        finally
        {
            Console.CancelKeyPress -= onCancel;
        }
    }

    private static async Task<ExitCode> ExecuteAsync(AzureOperations azure, Authentication auth, Cli cli,
        string? query, string? script, CancellationToken ct, CancellationToken cancel)
    {
        var writer = Console.Out;
        switch (cli.Command)
        {
            case Command.WhoAmI:
            {
                var identity = await auth.GetIdentityAsync(ct);
                var subscriptions = await azure.SubscriptionsAsync(ct);
                if (cli.Json)
                    Output.Json(writer, new WhoAmIResult(identity, subscriptions));
                else
                {
                    Output.Table(writer, ["AUTH", "IDENTITY", "TENANT", "APP ID"],
                        [ [identity.Auth, identity.Name, identity.TenantId, identity.AppId] ]);
                    writer.WriteLine();
                    Output.Table(writer, ["SUBSCRIPTION ID", "NAME"],
                        subscriptions.Select(s => new object?[] { s.Id, s.Name }));
                }
                return ExitCode.Success;
            }
            case Command.Arg:
            {
                var result = await azure.GraphAsync(query!, cli.Subscriptions, ct);
                if (cli.Json)
                    Output.Json(writer, result);
                else
                {
                    var keys = result.Rows.SelectMany(row => row.Keys).Distinct().ToArray();
                    Output.Table(writer, keys, result.Rows.Select(row => keys.Select(key =>
                        row.TryGetValue(key, out var value) ? (object)value : null).ToArray()));
                    if (result.Warning is not null)
                        Console.Error.WriteLine(result.Warning);
                }
                return result.Truncated ? ExitCode.Failure : ExitCode.Success;
            }
            case Command.Kql:
            {
                var result = await azure.LogsAsync(cli, query!, ct);
                if (cli.Json)
                    Output.Json(writer, result);
                else
                {
                    if (result.Tables.Count == 0)
                        writer.WriteLine("(no tables)");
                    foreach (var table in result.Tables)
                    {
                        writer.WriteLine($"[{Output.SafeText(table.Name)}]");
                        Output.Table(writer, table.Columns, table.Rows.Select(row => table.Columns.Select(key => row[key]).ToArray()));
                    }
                    if (result.Error is not null)
                        Console.Error.WriteLine(result.Error);
                }
                return result.Partial ? ExitCode.Failure : ExitCode.Success;
            }
            case Command.VmStatus:
            {
                var result = await azure.StatusAsync(cli, ct);
                if (cli.Json)
                    Output.Json(writer, result);
                else
                    Output.Table(writer, ["VM", "POWER", "AGENT", "OS", "PRIVATE IP", "ERROR"],
                        result.Select(r => new object?[] { r.Target, r.Vm?.Power, r.Vm?.Agent, r.Vm?.Os,
                            r.Vm is null ? null : string.Join(", ", r.Vm.PrivateIps), r.Error }));
                if (result.All(r => r.Error is null))
                    return ExitCode.Success;
                return result.All(r => r.Vm is null) ? ExitCode.Validation : ExitCode.Failure;
            }
            case Command.RunCmd:
            {
                var result = await azure.RunAsync(cli, script!, ct, cancel);
                if (cli.Json)
                    Output.Json(writer, result);
                else
                    Output.Runs(writer, result, cli.Managed, cli.Full);
                return RunExit(result);
            }
            default:
                throw new InvalidOperationException("Unhandled command.");
        }
    }

    internal static ExitCode RunExit(IEnumerable<RunResult> results)
    {
        if (results.All(r => r.Status == "succeeded" || (r.Status == "complete" && r.ExitCode == 0)))
            return ExitCode.Success;
        return results.All(r => r.Status == "invalid-target") ? ExitCode.Validation : ExitCode.Failure;
    }

    private static async Task<string> ReadInputAsync(string path, string kind, CancellationToken ct)
    {
        try
        {
            var text = await File.ReadAllTextAsync(path, ct);
            return string.IsNullOrWhiteSpace(text) ? throw new UsageException($"The {kind} file is empty.") : text;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new UsageException($"Cannot read the {kind} file. Check its path and permissions.");
        }
    }
}

internal static class Errors
{
    public static bool Expected(Exception ex) => ex is UsageException or OperationException or
        RequestFailedException or AuthenticationFailedException or OperationCanceledException or JsonException or HttpRequestException;

    public static ExitCode Exit(Exception ex) => ex is UsageException or AuthenticationFailedException or
        RequestFailedException { Status: 400 or 401 or 403 or 404 } ? ExitCode.Validation : ExitCode.Failure;

    public static string Describe(Exception ex, AuthMode auth, CancellationToken ct = default)
    {
        if (ct.IsCancellationRequested)
            return "Cancelled or timed out.";
        return ex switch
        {
            UsageException or OperationException => ex.Message,
            OperationCanceledException => "Operation cancelled or timed out; check --timeout and connectivity.",
            AuthenticationFailedException => auth == AuthMode.Cli
                ? "Azure CLI authentication failed. Check az login and the intended --subscription."
                : "SP authentication failed. Check the app registration, tenant, and Keychain certificate validity.",
            RequestFailedException azure => $"Azure request failed (HTTP {azure.Status}, {SafeCode(azure.ErrorCode)}). " +
                (azure.Status switch
                {
                    400 => "Check the query syntax, resource identifiers, and options.",
                    401 or 403 => "Check the tenant, Azure permissions, and private endpoint access.",
                    404 => "Check that the target exists in the specified scope.",
                    409 => "The request conflicts with another operation; check the target state and try again.",
                    429 => "Azure throttled the request; try again later.",
                    _ => "Check Azure service health and try again if safe."
                }),
            JsonException => "A command or Azure service returned an unexpected JSON response.",
            HttpRequestException => "Azure could not be reached. Check DNS and network connectivity.",
            _ => "Unexpected operation failure."
        };
    }

    public static string SafeCode(string? code) => code is { Length: > 0 and <= 128 } &&
        code.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-') ? code : "unknown-error";
}
