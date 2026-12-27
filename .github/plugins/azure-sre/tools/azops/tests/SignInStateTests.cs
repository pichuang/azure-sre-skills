using System.Diagnostics;
using Azure.Core;
using Azure.Identity;

namespace AzOps.Tests;

// "Not signed in" is said only when the Azure CLI says there is no account or that the sign-in expired. Every other
// failure behind the SDK's "no account" sentence is "could not read the sign-in state", and only the ones another try
// can get past are tried again, twice at most.
public class SignInStateTests
{
    private const string NotSetUp = TokenCheck.NotSetUp;
    private const string Scope = "https://management.azure.com/.default";
    private const string Account = "someone@example.com";

    // What a fake az prints on stderr for each failure. The lock and cache lines are modelled on the Python errors the
    // Azure CLI can pass on; the account line and the no-account line are the Azure CLI's own sentences.
    private const string MissingInCache = $"ERROR: User '{Account}' does not exist in MSAL token cache. Run `az login`.";
    private const string NoAccount = "ERROR: Please run 'az login' to setup account.";
    private const string Locked = "portalocker.exceptions.LockException: [Errno 35] Resource temporarily unavailable";
    private const string HalfRead = "json.decoder.JSONDecodeError: Expecting value: line 1 column 1 (char 0)";
    private const string Expired = "ERROR: AADSTS700082: The refresh token has expired due to inactivity. Interactive authentication is needed. Please run:\naz login";
    private const string Mfa = "ERROR: AADSTS50076: Due to a configuration change you must use multi-factor authentication. Please run:\naz login --scope https://management.core.windows.net//.default";

    [Theory]
    [InlineData(0, "", CliSignInState.Works)]
    [InlineData(0, MissingInCache, CliSignInState.Works)]
    [InlineData(1, NoAccount, CliSignInState.NoAccount)]
    [InlineData(1, Expired, CliSignInState.Expired)]
    [InlineData(1, "AADSTS50173: The provided grant has expired due to it being revoked.", CliSignInState.Expired)]
    [InlineData(1, MissingInCache, CliSignInState.AccountNotInCache)]
    [InlineData(1, Locked, CliSignInState.CacheLocked)]
    [InlineData(1, "portalocker.exceptions.AlreadyLocked", CliSignInState.CacheLocked)]
    // Words that only sound like a lock, a number with a letter after it, and a quoted sentence are not evidence.
    [InlineData(1, "az login required. Resource temporarily unavailable", CliSignInState.Unknown)]
    [InlineData(1, "msal_extensions: could not acquire lock", CliSignInState.Unknown)]
    [InlineData(1, "AADSTS700082x: other", CliSignInState.Unknown)]
    [InlineData(1, "The old message was: Please run 'az login' to setup account. It no longer applies.", CliSignInState.Unknown)]
    [InlineData(1, "Please run 'az login' to set up account.", CliSignInState.Unknown)]
    [InlineData(1, "Please run 'az login' to setup account.", CliSignInState.NoAccount)]
    [InlineData(1, HalfRead, CliSignInState.CacheUnreadable)]
    [InlineData(1, "Unterminated string starting at: line 1 column 4000", CliSignInState.CacheUnreadable)]
    // Signed in, and something else is wrong: never "no account", never "expired".
    [InlineData(1, Mfa, CliSignInState.Unknown)]
    [InlineData(1, "AADSTS7000822: other", CliSignInState.Unknown)]
    [InlineData(1, "Access was blocked by Conditional Access. Run az login.", CliSignInState.Unknown)]
    [InlineData(1, "", CliSignInState.Unknown)]
    public void TheAzureCliErrorBecomesACategoryAndNothingElse(int exit, string stderr, CliSignInState expected) =>
        Assert.Equal(expected, CliSignIn.Categorize(exit, stderr));

    [Fact]
    public void OnlyAFailureAnotherTryCanPassIsTriedAgain()
    {
        foreach (var state in Enum.GetValues<CliSignInState>())
            Assert.Equal(state is CliSignInState.Works or CliSignInState.AccountNotInCache or CliSignInState.CacheLocked or CliSignInState.CacheUnreadable,
                CliSignIn.Passing(state));
        // Two waits, under a second together.
        Assert.Equal(2, CliSignIn.Waits.Length);
        Assert.True(CliSignIn.Waits.Sum(w => w.TotalMilliseconds) <= 1000);
    }

    // ---- The credential: retries, waits, and what is said. ----

    internal sealed class Run
    {
        public int Tokens;
        public int Probes;
        public List<TimeSpan> Waits { get; } = [];
        public List<(string Scope, string? Tenant, string? Subscription)> Asked { get; } = [];
    }

    private static (CommandCredential Credential, Run Run) Credential(Func<int, Exception?> fail, Func<int, CliSignInState>? states,
        AuthMode auth = AuthMode.Cli, string? subscription = null)
    {
        var run = new Run();
        var inner = new FakeCredential((_, _) => fail(++run.Tokens) is { } ex ? throw ex : new("local-test-token", DateTimeOffset.UtcNow.AddHours(1)));
        CliSignInProbe? probe = states is null ? null : (scope, tenant, sub, _) =>
        {
            run.Asked.Add((scope, tenant, sub));
            return Task.FromResult(states(++run.Probes));
        };
        return (new CommandCredential(inner, auth, CancellationToken.None, probe, subscription,
            (time, _) => { run.Waits.Add(time); return Task.CompletedTask; }), run);
    }

    private static async Task<TokenFailure?> Ask(CommandCredential credential) =>
        await TokenCheck.RunAsync(credential, Scope, CancellationToken.None);

    [Fact]
    public async Task ATokenThatWorksAsksTheAzureCliNothingAndWaitsForNothing()
    {
        var (credential, run) = Credential(_ => null, _ => CliSignInState.NoAccount);
        Assert.Null(await Ask(credential));
        Assert.Equal((1, 0), (run.Tokens, run.Probes));
        Assert.Empty(run.Waits);
    }

    [Theory]
    [InlineData(CliSignInState.AccountNotInCache)]
    [InlineData(CliSignInState.CacheLocked)]
    [InlineData(CliSignInState.CacheUnreadable)]
    [InlineData(CliSignInState.Works)]
    public async Task AFailureThatPassesIsTriedAgainOnceAndTheCommandGoesOn(CliSignInState state)
    {
        var (credential, run) = Credential(n => n == 1 ? new CredentialUnavailableException(NotSetUp) : null, _ => state, subscription: Azops.Sub);
        Assert.Null(await Ask(credential));
        Assert.Equal((2, 1), (run.Tokens, run.Probes));
        Assert.Equal([TimeSpan.FromMilliseconds(250)], run.Waits);
        // The Azure CLI is asked for the same resource and subscription.
        Assert.Equal((Scope, null, Azops.Sub), Assert.Single(run.Asked));
    }

    [Theory]
    [InlineData(CliSignInState.AccountNotInCache, "did not find the account in its token cache")]
    [InlineData(CliSignInState.CacheLocked, "token cache was locked")]
    [InlineData(CliSignInState.CacheUnreadable, "could not read its token cache or profile")]
    [InlineData(CliSignInState.Works, "gave a token when asked again")]
    public async Task AFailureThatStaysIsTriedThreeTimesAndIsNotCalledSignedOut(CliSignInState state, string reason)
    {
        var (credential, run) = Credential(_ => new CredentialUnavailableException(NotSetUp), _ => state);
        var failure = await Ask(credential);
        Assert.Equal((3, 3), (run.Tokens, run.Probes));
        Assert.Equal([TimeSpan.FromMilliseconds(250), TimeSpan.FromMilliseconds(500)], run.Waits);
        Assert.Equal("FAILED: could not read the sign-in state", failure!.FirstLine);
        Assert.Contains(reason, failure.Reason);
        Assert.EndsWith($"(category: {state})", failure.Reason);
        Assert.Equal(ExitCode.Failure, failure.Exit);
        Assert.StartsWith("Run the command again.", failure.Fix);
        Assert.DoesNotContain("az login", failure.FirstLine + failure.Reason + failure.Fix);
    }

    [Theory]
    [InlineData(CliSignInState.NoAccount, "No account is set up in the Azure CLI.")]
    [InlineData(CliSignInState.Expired, "The Azure CLI sign-in has expired.")]
    public async Task NoAccountOrAnExpiredSignInIsNotSignedInAtOnce(CliSignInState state, string reason)
    {
        var (credential, run) = Credential(_ => new CredentialUnavailableException(NotSetUp), _ => state);
        var failure = await Ask(credential);
        Assert.Equal((1, 1), (run.Tokens, run.Probes));
        Assert.Empty(run.Waits);
        Assert.Equal("FAILED: not signed in", failure!.FirstLine);
        Assert.Equal(reason, failure.Reason);
        Assert.Equal(ExitCode.Validation, failure.Exit);
        Assert.Contains("Run az login", failure.Fix);
    }

    [Theory]
    [InlineData(CliSignInState.TimedOut, "did not answer in time")]
    [InlineData(CliSignInState.NotStarted, "could not be started")]
    [InlineData(CliSignInState.Unknown, "an error that is not recognised")]
    public async Task AFailureWithNoKnownWayPastIsReportedAtOnceWithoutAskingForASignIn(CliSignInState state, string reason)
    {
        var (credential, run) = Credential(_ => new CredentialUnavailableException(NotSetUp), _ => state);
        var failure = await Ask(credential);
        Assert.Equal((1, 1), (run.Tokens, run.Probes));
        Assert.Empty(run.Waits);
        Assert.Equal("FAILED: could not read the sign-in state", failure!.FirstLine);
        Assert.Contains(reason, failure.Reason);
        Assert.Equal(ExitCode.Failure, failure.Exit);
        Assert.DoesNotContain("az login", failure.Reason + failure.Fix);
    }

    [Fact]
    public async Task OtherFailuresAndTheServicePrincipalNeverAskTheAzureCli()
    {
        foreach (var (ex, auth) in new (Exception, AuthMode)[]
        {
            (new CredentialUnavailableException("Azure CLI not installed"), AuthMode.Cli),
            (new AuthenticationFailedException(TokenCheck.CliTimedOut), AuthMode.Cli),
            (new AuthenticationFailedException("AADSTS50076: use multi-factor authentication"), AuthMode.Cli),
            (new AuthenticationFailedException(TokenCheck.CliNeedsInteractive), AuthMode.Cli),
            (new HttpRequestException("x"), AuthMode.Cli),
            (new CredentialUnavailableException(NotSetUp), AuthMode.Sp)
        })
        {
            var (credential, run) = Credential(_ => ex, _ => CliSignInState.AccountNotInCache, auth);
            var failure = await Ask(credential);
            Assert.Equal((1, 0), (run.Tokens, run.Probes));
            Assert.NotEqual("FAILED: could not read the sign-in state", failure!.FirstLine);
            Assert.NotEqual("FAILED: not signed in", failure.FirstLine);
        }
    }

    // A failure the SDK did not turn into its "no account" sentence gets the same categories.
    [Theory]
    [InlineData(CliSignInState.CacheLocked, 3, "FAILED: could not read the sign-in state", 1)]
    [InlineData(CliSignInState.CacheUnreadable, 3, "FAILED: could not read the sign-in state", 1)]
    [InlineData(CliSignInState.TimedOut, 1, "FAILED: could not read the sign-in state", 1)]
    [InlineData(CliSignInState.Expired, 1, "FAILED: not signed in", 2)]
    [InlineData(CliSignInState.NoAccount, 1, "FAILED: not signed in", 2)]
    // No category: the old line stays, with the error number and without a sign-in command.
    [InlineData(CliSignInState.Unknown, 1, "FAILED: cannot use the cli credential", 2)]
    public async Task AFailureTheSdkLeftAsItWasIsAskedAboutToo(CliSignInState state, int tokens, string first, int exit)
    {
        var (credential, run) = Credential(_ => new AuthenticationFailedException("Azure CLI authentication failed"), _ => state);
        var failure = await Ask(credential);
        Assert.Equal((tokens, tokens), (run.Tokens, run.Probes));
        Assert.Equal(first, failure!.FirstLine);
        Assert.Equal(exit, (int)failure.Exit);
        if (state == CliSignInState.Unknown)
            Assert.Equal("The cause is not recognised.", failure.Reason);
    }

    // ---- Several requests for the same token at the same time. ----

    // A credential whose first question to the Azure CLI waits until the test lets it go.
    internal sealed class Held
    {
        public readonly Run Run = new();
        public readonly TaskCompletionSource<CliSignInState> First = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public readonly TaskCompletionSource Asked = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public bool Fail = true;
        public CliSignInState Later = CliSignInState.AccountNotInCache;
        public readonly CommandCredential Credential;

        public Held()
        {
            var inner = new FakeCredential((_, _) => { Run.Tokens++; return Fail ? throw new CredentialUnavailableException(NotSetUp) : new("local-test-token", DateTimeOffset.UtcNow.AddHours(1)); });
            Credential = new CommandCredential(inner, AuthMode.Cli, CancellationToken.None, async (_, _, _, ct) =>
            {
                if (++Run.Probes > 1)
                    return Later;
                Asked.SetResult();
                return await First.Task.WaitAsync(ct);
            }, null, (_, _) => Task.CompletedTask);
        }

        public Task<TokenFailure?> Ask(CancellationToken ct = default) => TokenCheck.RunAsync(Credential, Scope, ct);
    }

    // The failure is not multiplied: four at once make one round of three tries, where they made four rounds before.
    [Fact]
    public async Task FourRequestsAtOnceMakeOneRoundOfTries()
    {
        var held = new Held();
        var waiters = Enumerable.Range(0, 4).Select(_ => held.Ask()).ToArray();
        await held.Asked.Task;
        held.First.SetResult(CliSignInState.AccountNotInCache);
        var failures = await Task.WhenAll(waiters);
        Assert.All(failures, f => Assert.Equal("FAILED: could not read the sign-in state", f!.FirstLine));
        Assert.Equal((3, 3), (held.Run.Tokens, held.Run.Probes));
        // A request that comes after the failure starts again: the failure is not kept.
        held.Fail = false;
        Assert.Null(await held.Ask());
        Assert.Equal(4, held.Run.Tokens);
    }

    [Fact]
    public async Task OneWaiterThatGivesUpDoesNotChangeTheAnswerOfTheOthers()
    {
        var held = new Held();
        using var leave = new CancellationTokenSource();
        var first = held.Ask();
        await held.Asked.Task;
        var waiters = Enumerable.Range(0, 3).Select(i => held.Ask(i == 0 ? leave.Token : default)).ToArray();
        leave.Cancel();
        Assert.Equal("Timed out.", (await waiters[0])!.Reason);
        Assert.False(first.IsCompleted || waiters[1].IsCompleted || waiters[2].IsCompleted);
        held.First.SetResult(CliSignInState.NoAccount);
        foreach (var failure in await Task.WhenAll(first, waiters[1], waiters[2]))
            Assert.Equal("FAILED: not signed in", failure!.FirstLine);
        Assert.Equal((1, 1), (held.Run.Tokens, held.Run.Probes));
    }

    // The reviewer's case: the only caller is cancelled while the Azure CLI is being asked, and a new caller with no
    // limit asks at once. It must get its own answer, not the first caller's time-out.
    [Fact]
    public async Task ARequestAfterACancelledOneAsksForItselfAndIsNotTimedOut()
    {
        var held = new Held { Later = CliSignInState.NoAccount };
        using var leave = new CancellationTokenSource();
        var first = held.Ask(leave.Token);
        await held.Asked.Task;
        var second = held.Ask();
        leave.Cancel();
        Assert.Equal("Timed out.", (await first)!.Reason);
        // The second caller was waiting when the first one left. It runs its own request and gets that request's answer.
        var failure = await second;
        Assert.Equal("FAILED: not signed in", failure!.FirstLine);
        Assert.Equal((2, 2), (held.Run.Tokens, held.Run.Probes));
        held.Fail = false;
        Assert.Null(await held.Ask());
        Assert.Equal(3, held.Run.Tokens);
    }

    [Fact]
    public async Task ACommandStoppedWhileItWaitsToTryAgainStops()
    {
        using var stop = new CancellationTokenSource();
        var run = new Run();
        var inner = new FakeCredential((_, _) => { run.Tokens++; throw new CredentialUnavailableException(NotSetUp); });
        var credential = new CommandCredential(inner, AuthMode.Cli, stop.Token,
            (_, _, _, _) => { run.Probes++; return Task.FromResult(CliSignInState.AccountNotInCache); }, null,
            async (_, ct) => { stop.Cancel(); await Task.Delay(Timeout.Infinite, ct); });
        var failure = await TokenCheck.RunAsync(credential, Scope, stop.Token);
        Assert.Equal("FAILED: could not get a token", failure!.FirstLine);
        Assert.Equal("Cancelled.", failure.Reason);
        Assert.Equal((1, 1), (run.Tokens, run.Probes));
    }

    [Fact]
    public async Task WithoutAProbeTheSdkSentenceStillMeansNotSignedIn()
    {
        var (credential, run) = Credential(_ => new CredentialUnavailableException(NotSetUp), null);
        Assert.Equal("FAILED: not signed in", (await Ask(credential))!.FirstLine);
        Assert.Equal(1, run.Tokens);
    }

    [Fact]
    public void TheBlockingTokenCallRetriesTheSameWay()
    {
        var (credential, run) = Credential(n => n == 1 ? new CredentialUnavailableException(NotSetUp) : null, _ => CliSignInState.AccountNotInCache);
        Assert.Equal("local-test-token", credential.GetToken(new TokenRequestContext([Scope]), CancellationToken.None).Token);
        Assert.Equal((2, 1), (run.Tokens, run.Probes));
    }

    [Fact]
    public async Task AStoppedCommandDoesNotAskAndDoesNotWait()
    {
        using var stop = new CancellationTokenSource();
        var run = new Run();
        var inner = new FakeCredential((_, _) => { run.Tokens++; stop.Cancel(); throw new CredentialUnavailableException(NotSetUp); });
        var credential = new CommandCredential(inner, AuthMode.Cli, stop.Token,
            (_, _, _, _) => { run.Probes++; return Task.FromResult(CliSignInState.AccountNotInCache); });
        var failure = await TokenCheck.RunAsync(credential, Scope, stop.Token);
        Assert.Equal((1, 0), (run.Tokens, run.Probes));
        Assert.Equal("FAILED: could not get a token", failure!.FirstLine);
        Assert.Equal("Cancelled.", failure.Reason);
    }

    // ---- The whole command: both families of commands print the new line and its exit code. ----

    [Theory]
    [InlineData("arg")]
    [InlineData("check")]
    public async Task TheWholeCommandSaysItCouldNotReadTheSignInStateAndExitsWithOne(string command)
    {
        string[] args = command == "arg" ? ["arg", "Resources", "--subscription", Azops.Sub] : ["check", "vm-example", "--sub", Azops.Sub];
        var credential = new FakeCredential((_, _) => throw new CredentialUnavailableException(NotSetUp));
        var run = await Azops.RunAsync(args, new RecordingHandler(_ => RecordingHandler.Ok("{}")), credential,
            clock: new TestClock(DateTimeOffset.UnixEpoch.AddYears(56)),
            signIn: (_, _, _, _) => Task.FromResult(CliSignInState.AccountNotInCache));
        Assert.Equal(1, run.Exit);
        Assert.Empty(run.Requests);
        Assert.Equal(3, credential.Scopes.Length);
        Assert.StartsWith("FAILED: could not read the sign-in state\n", (run.Error + run.Out).Replace("\r", ""));
        Assert.DoesNotContain("not signed in", run.Error + run.Out);
        Assert.DoesNotContain("az login", run.Error + run.Out);
    }

    [Fact]
    public async Task TheWholeCommandGoesOnWhenTheSecondTokenRequestWorks()
    {
        var calls = 0;
        var credential = new FakeCredential((_, _) => ++calls == 1 ? throw new CredentialUnavailableException(NotSetUp)
            : new("local-test-token", DateTimeOffset.UtcNow.AddHours(1)));
        var run = await Azops.RunAsync(["arg", "Resources", "--subscription", Azops.Sub],
            new RecordingHandler(_ => RecordingHandler.Ok("""{"data":[],"totalRecords":0,"count":0,"resultTruncated":"false"}""")), credential,
            clock: new TestClock(DateTimeOffset.UnixEpoch.AddYears(56)),
            signIn: (_, _, _, _) => Task.FromResult(CliSignInState.AccountNotInCache));
        Assert.Equal(0, run.Exit);
        Assert.NotEmpty(run.Requests);
        Assert.DoesNotContain("FAILED", run.Error + run.Out);
    }

    // ---- A fake az on disk: what the probe starts, and what it makes of each failure. ----

    private static string FakeAz(string body)
    {
        var folder = Path.Combine(Path.GetTempPath(), "azops-fake-az-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        var path = Path.Combine(folder, "az");
        File.WriteAllText(path, "#!/bin/sh\n" + body + "\n");
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return path;
    }

    private static string Fails(string stderr) => $"cat >&2 <<'AZOPS_EOF'\n{stderr}\nAZOPS_EOF\nexit 1";

    [Theory]
    [InlineData("lock", CliSignInState.CacheLocked)]
    [InlineData("half", CliSignInState.CacheUnreadable)]
    [InlineData("missing", CliSignInState.AccountNotInCache)]
    [InlineData("none", CliSignInState.NoAccount)]
    [InlineData("expired", CliSignInState.Expired)]
    [InlineData("mfa", CliSignInState.Unknown)]
    public async Task AFakeAzThatFailsGivesItsCategory(string kind, CliSignInState expected)
    {
        if (OperatingSystem.IsWindows()) return;
        var az = FakeAz(Fails(kind switch { "lock" => Locked, "half" => HalfRead, "missing" => MissingInCache, "none" => NoAccount, "expired" => Expired, _ => Mfa }));
        Assert.Equal(expected, await CliSignIn.ProbeAsync(az, TimeSpan.FromSeconds(20), Scope, null, null, CancellationToken.None));
    }

    [Fact]
    public async Task AFakeAzThatHangsIsStoppedAtTheLimit()
    {
        if (OperatingSystem.IsWindows()) return;
        var az = FakeAz("sleep 60");
        var watch = Stopwatch.StartNew();
        Assert.Equal(CliSignInState.TimedOut, await CliSignIn.ProbeAsync(az, TimeSpan.FromMilliseconds(400), Scope, null, null, CancellationToken.None));
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(20), $"took {watch.Elapsed}");
    }

    [Fact]
    public async Task AMissingAzIsNotStarted() =>
        Assert.Equal(CliSignInState.NotStarted, await CliSignIn.ProbeAsync(Path.Combine(Path.GetTempPath(), "azops-no-such-az-" + Guid.NewGuid().ToString("N")),
            TimeSpan.FromSeconds(5), Scope, null, null, CancellationToken.None));

    [Fact]
    public async Task TheProbeAsksForNoOutputAndForTheSameResourceTenantAndSubscription()
    {
        if (OperatingSystem.IsWindows()) return;
        var az = FakeAz("for a in \"$@\"; do printf '%s\\n' \"$a\"; done > \"$(dirname \"$0\")/args.txt\"\necho not-a-token-but-never-read");
        Assert.Equal(CliSignInState.Works, await CliSignIn.ProbeAsync(az, TimeSpan.FromSeconds(20), "https://api.loganalytics.io//.default",
            "00000000-0000-0000-0000-00000000000a", Azops.Sub, CancellationToken.None));
        Assert.Equal(["account", "get-access-token", "--output", "none", "--resource", "https://api.loganalytics.io/",
            "--tenant", "00000000-0000-0000-0000-00000000000a", "--subscription", Azops.Sub],
            File.ReadAllLines(Path.Combine(Path.GetDirectoryName(az)!, "args.txt")));
    }

    // ---- The built azops with the real Azure CLI credential and a fake az first on PATH. ----
    // This is the path of the failure that was seen. The SDK passes some Azure CLI errors on and turns others into its
    // "no account" sentence; either way azops must give the category and must not call the user signed out without cause.

    private static async Task<(int Exit, string Out, string Error, string[] Calls)> RunBuiltAsync(string az, string pathBefore, params string[] args)
    {
        var folder = Path.GetDirectoryName(az)!;
        var info = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet")
        {
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (var arg in new[] { Path.Combine(AppContext.BaseDirectory, "azops.dll") }.Concat(args))
            info.ArgumentList.Add(arg);
        info.Environment["PATH"] = pathBefore + folder + Path.PathSeparator + (OperatingSystem.IsWindows() ? Environment.SystemDirectory : "/usr/bin:/bin");
        info.Environment["AZOPS_PROFILE"] = "";
        info.Environment["AZURE_CONFIG_DIR"] = Path.Combine(folder, "config");
        using var process = Process.Start(info)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        var calls = Path.Combine(folder, "calls.txt");
        return (process.ExitCode, await stdout, await stderr, File.Exists(calls) ? File.ReadAllLines(calls) : []);
    }

    private static Task<(int Exit, string Out, string Error, string[] Calls)> RunBuiltAsync(string stderr, params string[] args) =>
        RunBuiltAsync(FakeAz($"echo \"$*\" >> \"$(dirname \"$0\")/calls.txt\"\n{Fails(stderr)}"), "", args);

    private static readonly string[] Arg = ["arg", "Resources", "--subscription", Azops.Sub, "--timeout", "60s"];
    private static readonly string[] Check = ["check", "vm-example", "--sub", Azops.Sub, "--timeout", "60s"];

    // calls: the SDK's token requests plus the questions azops asks. Six is three of each.
    [Theory]
    [InlineData(MissingInCache, 6, 1, "FAILED: could not read the sign-in state", "(category: AccountNotInCache)")]
    [InlineData(Locked, 6, 1, "FAILED: could not read the sign-in state", "(category: CacheLocked)")]
    [InlineData(HalfRead, 6, 1, "FAILED: could not read the sign-in state", "(category: CacheUnreadable)")]
    [InlineData(NoAccount, 2, 2, "FAILED: not signed in", "No account is set up in the Azure CLI.")]
    [InlineData(Expired, 1, 2, "FAILED: not signed in", "The Azure CLI sign-in has expired.")]
    // An error number the SDK passes on decides by itself: one call, no question, no retry.
    [InlineData(Mfa, 1, 2, "FAILED: cannot use the cli credential", "The sign-in must be repeated (MFA or Conditional Access). (AADSTS50076)")]
    [InlineData("ERROR: AADSTS53003: Access has been blocked by Conditional Access policies.", 1, 2, "FAILED: cannot use the cli credential", "The cause is not recognised. (AADSTS53003)")]
    public async Task TheBuiltCommandWithTheRealCredentialGivesTheCategory(string stderr, int calls, int exit, string first, string second)
    {
        if (OperatingSystem.IsWindows()) return;
        foreach (var args in new[] { Arg, Check })
        {
            var run = await RunBuiltAsync(stderr, args);
            var lines = run.Error.ReplaceLineEndings("\n").Split('\n');
            Assert.Equal(first, lines[0]);
            Assert.EndsWith(second, lines[1]);
            Assert.Equal(exit, run.Exit);
            Assert.Equal("", run.Out);
            Assert.Equal(calls, run.Calls.Length);
            Assert.DoesNotContain(Account, run.Error);
            Assert.Equal(first == "FAILED: not signed in", run.Error.Contains("Run az login"));
            // The SDK asks for JSON and azops asks for no output; nothing else is run.
            Assert.All(run.Calls, c => Assert.StartsWith("account get-access-token --output ", c));
            // azops asks for the same resource and subscription as the SDK did, whatever those are for the command.
            Assert.Single(run.Calls.Select(c => c.Replace("--output json", "--output none")).Distinct());
            Assert.Equal(args == Arg, run.Calls[0].EndsWith($"--subscription {Azops.Sub}", StringComparison.Ordinal));
        }
    }

    [Theory]
    [InlineData(Locked, 1, "FAILED: could not read the sign-in state. The Azure CLI's token cache was locked by another command. (category: CacheLocked) Run the command again.")]
    [InlineData(HalfRead, 1, "FAILED: could not read the sign-in state. The Azure CLI could not read its token cache or profile. (category: CacheUnreadable) Run the command again.")]
    [InlineData(Expired, 2, "FAILED: not signed in. The Azure CLI sign-in has expired. Run az login")]
    public async Task TheBuiltCommandGivesTheSameInJson(string stderr, int exit, string error)
    {
        if (OperatingSystem.IsWindows()) return;
        foreach (var args in new[] { Arg, Check })
        {
            var run = await RunBuiltAsync(stderr, [.. args, "--json"]);
            Assert.Equal(exit, run.Exit);
            Assert.Equal("", run.Error);
            using var json = System.Text.Json.JsonDocument.Parse(run.Out);
            Assert.StartsWith(error, json.RootElement.GetProperty("error").GetString());
            Assert.Equal(exit, json.RootElement.GetProperty("exitCode").GetInt32());
        }
    }

    private static bool Alive(int pid)
    {
        try { using var found = Process.GetProcessById(pid); return !found.HasExited; }
        catch (ArgumentException) { return false; }
    }

    // The reviewer's case: the first az call fails, the question azops asks hangs, and --timeout ends the command.
    // When azops has exited, the az it started must be gone too.
    [Fact]
    public async Task ATimedOutCommandLeavesNoAzBehind()
    {
        if (OperatingSystem.IsWindows()) return;
        var az = FakeAz("d=\"$(dirname \"$0\")\"\ncase \"$*\" in *'--output none'*) echo $$ > \"$d/pid.txt\"; exec /bin/sleep 45;; esac\n" + Fails(MissingInCache));
        var watch = Stopwatch.StartNew();
        var run = await RunBuiltAsync(az, "", "check", "vm-example", "--sub", Azops.Sub, "--timeout", "3s", "--json");
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(30), $"took {watch.Elapsed}");
        Assert.Equal(1, run.Exit);
        using var json = System.Text.Json.JsonDocument.Parse(run.Out);
        Assert.StartsWith("FAILED: could not get a token. Timed out.", json.RootElement.GetProperty("error").GetString());
        var pid = int.Parse(File.ReadAllText(Path.Combine(Path.GetDirectoryName(az)!, "pid.txt")).Trim());
        Assert.False(Alive(pid), $"az {pid} is still running after azops exited");
    }

    [Fact]
    public async Task AQuestionThatIsCancelledEndsItsAzBeforeItReturns()
    {
        if (OperatingSystem.IsWindows()) return;
        var az = FakeAz("echo $$ > \"$(dirname \"$0\")/pid.txt\"\nexec /bin/sleep 45");
        var file = Path.Combine(Path.GetDirectoryName(az)!, "pid.txt");
        using var stop = new CancellationTokenSource();
        var asking = CliSignIn.ProbeAsync(az, TimeSpan.FromSeconds(40), Scope, null, null, stop.Token);
        for (var i = 0; i < 200 && !(File.Exists(file) && File.ReadAllText(file).Trim().Length > 0); i++)
            await Task.Delay(50);
        var pid = int.Parse(File.ReadAllText(file).Trim());
        Assert.True(Alive(pid));
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => asking);
        Assert.False(Alive(pid));
    }

    // Ending a process that is already gone, or was never started, must not throw.
    [Fact]
    public async Task EndingAProcessThatCannotBeEndedDoesNotFail()
    {
        using var never = new Process();
        await CliSignIn.StopAsync(never);
        if (OperatingSystem.IsWindows()) return;
        using var gone = Process.Start(new ProcessStartInfo("/bin/sh") { ArgumentList = { "-c", "exit 0" } })!;
        await gone.WaitForExitAsync();
        await CliSignIn.StopAsync(gone);
        gone.Dispose();
        await CliSignIn.StopAsync(gone);
    }

    // Windows only: the SDK starts az through cmd and azops starts az.cmd itself,
    // so both must reach the same file with the same arguments, also from a folder with a space and brackets in its name
    // and with other entries before it on PATH.
    [Fact]
    public async Task OnWindowsTheSdkAndTheQuestionRunTheSameAzCmd()
    {
        if (!OperatingSystem.IsWindows()) return;
        var folder = Path.Combine(Path.GetTempPath(), "azops fake (az) " + Guid.NewGuid().ToString("N"));
        var empty = Path.Combine(folder, "empty first");
        Directory.CreateDirectory(empty);
        var az = Path.Combine(folder, "az.cmd");
        File.WriteAllText(az, "@echo off\r\n>>\"%~dp0calls.txt\" echo %~f0 %*\r\necho ERROR: User 'someone' does not exist in MSAL token cache. Run `az login`. 1>&2\r\nexit /b 1\r\n");
        var run = await RunBuiltAsync(az, empty + Path.PathSeparator + Path.Combine(folder, "missing") + Path.PathSeparator, Arg);
        Assert.StartsWith("FAILED: could not read the sign-in state", run.Error);
        Assert.Equal(1, run.Exit);
        Assert.Equal(6, run.Calls.Length);
        Assert.All(run.Calls, c => Assert.StartsWith(az + " account get-access-token --output ", c, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(3, run.Calls.Count(c => c.Contains("--output none --resource https://management.azure.com", StringComparison.Ordinal)));
        // AzureCliCredential (in Azure.Core 1.64.0, the version azops references) builds one command line for cmd and
        // writes the subscription as --subscription "<id>". cmd's %* hands the quotes to az.cmd as typed, where az itself
        // takes them off. azops's own question passes the value as an argument of its own, without quotes. Each call
        // must name the subscription once, as this whole value in one of these two spellings; the call is shown otherwise.
        var subscription = new System.Text.RegularExpressions.Regex("(?<= )--subscription (?:\"(?<id>[^\" ]*)\"|(?<id>[^\" ]+))(?= |$)");
        Assert.All(run.Calls, c =>
        {
            var named = subscription.Matches(c.TrimEnd());
            Assert.True(c.Split("--subscription").Length == 2 && named.Count == 1 && named[0].Groups["id"].Value == Azops.Sub, c);
        });
    }
}

// The event this test listens to belongs to the whole process, so it runs while no other test does.
[CollectionDefinition("AzOps unobserved task check", DisableParallelization = true)]
public class UnobservedTaskCollection;

[Collection("AzOps unobserved task check")]
public class SignInUnobservedTests
{
    private static void Drain()
    {
        for (var i = 0; i < 3; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }
    }

    // A cancelled caller leaves no work behind, so no exception is left for the finalizer to report.
    [Fact]
    public async Task ACancelledCallerLeavesNoUnobservedFailure()
    {
        var unobserved = 0;
        var text = "";
        // What earlier tests left behind is reported before this test starts to count.
        Drain();
        void Count(object? _, UnobservedTaskExceptionEventArgs e)
        {
            if (e.Exception.Flatten().InnerExceptions.Any(x => x is TokenFailureException))
                { Interlocked.Increment(ref unobserved); text = e.Exception.ToString(); }
        }
        TaskScheduler.UnobservedTaskException += Count;
        try
        {
            async Task OnceAsync()
            {
                var held = new SignInStateTests.Held();
                using var leave = new CancellationTokenSource();
                var only = held.Ask(leave.Token);
                await held.Asked.Task;
                leave.Cancel();
                Assert.Equal("Timed out.", (await only)!.Reason);
                held.First.SetResult(CliSignInState.AccountNotInCache);
            }
            await OnceAsync();
            await Task.Delay(100);
            Drain();
            Assert.True(unobserved == 0, text);
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= Count;
        }
    }
}
