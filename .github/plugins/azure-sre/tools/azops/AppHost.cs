using Azure.Core.Pipeline;

namespace AzOps;

// What Program takes from its surroundings. Tests replace these to record requests and inject failures.
internal sealed class AppHost
{
    public TextWriter Out { get; init; } = Console.Out;
    public TextWriter Error { get; init; } = Console.Error;
    public Func<Cli, CancellationToken, Task<Authentication>> Authenticate { get; init; } = Authentication.CreateAsync;
    // Asks the Azure CLI what a failed sign-in was. Main sets it; a host built for a test starts no process unless it sets one.
    public CliSignInProbe? CliSignIn { get; init; }
    public HttpPipelineTransport? Transport { get; init; }
    public int MaxRetries { get; init; } = 3;
    // An empty AZOPS_PROFILE counts as not set.
    public string? ProfileEnvPath { get; init; } =
        Environment.GetEnvironmentVariable("AZOPS_PROFILE") is { Length: > 0 } path ? path : null;
    public string ProfileDefaultPath { get; init; } = OpsProfile.DefaultPath;
    public Func<DateTimeOffset> Now { get; init; } = () => DateTimeOffset.UtcNow;
    public Func<TimeSpan, CancellationToken, Task> Delay { get; init; } = Task.Delay;
    // Time that only moves forward, for the request rate limit. The wall clock can jump.
    public Func<TimeSpan> Elapsed { get; init; } = () => System.Diagnostics.Stopwatch.GetElapsedTime(0);
    // Cancels the command the way Ctrl-C does.
    public CancellationToken UserCancel { get; init; }
    // Starts the --timeout countdown on the command's cancellation source.
    public Action<CancellationTokenSource, TimeSpan> StartDeadline { get; init; } = (source, timeout) => source.CancelAfter(timeout);
    // Starts the time budget of the security part of check, which begins after the health report is final.
    public Action<CancellationTokenSource, TimeSpan> StartSecurityBudget { get; init; } = (source, time) => source.CancelAfter(time);
}
