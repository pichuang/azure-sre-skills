using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Azure.Core;
using Azure.Identity;

namespace AzOps;

internal sealed record TokenFailure(string FirstLine, string Reason, string Fix, ExitCode Exit);

// A token request that failed. BeforeData is true while no token has been used for a data request,
// and then the command prints the failure alone instead of a result.
internal sealed class TokenFailureException(TokenFailure failure, bool beforeData) : Exception(failure.FirstLine)
{
    public TokenFailure Failure => failure;
    public bool BeforeData => beforeData;
}

// The credential every client of one command uses. It keeps each valid token for the command's run, so a second
// request for the same resource cannot fail where the first one worked, and it reports every failure the same way.
internal sealed class CommandCredential(TokenCredential inner, AuthMode auth, CancellationToken userCancel,
    CliSignInProbe? probe = null, string? subscription = null, Func<TimeSpan, CancellationToken, Task>? delay = null) : TokenCredential
{
    private static readonly TimeSpan Margin = TimeSpan.FromMinutes(5);
    private readonly ConcurrentDictionary<string, AccessToken> tokens = new(StringComparer.Ordinal);
    private volatile bool checkedFirst;
    private volatile bool dataStarted;

    // Called once the first token is there. A token handed out after this is used for a data request.
    public void StartData() => checkedFirst = true;

    public override AccessToken GetToken(TokenRequestContext request, CancellationToken ct) =>
        GetAsync(request, ct).AsTask().GetAwaiter().GetResult();

    public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext request, CancellationToken ct) => GetAsync(request, ct);

    // One at a time for each key. Whoever holds the turn asks for the token on its own call and with its own
    // cancellation, so nothing runs in the background and nobody inherits another caller's cancellation.
    private sealed class Turn
    {
        public readonly SemaphoreSlim Gate = new(1, 1);
        // Counts the failures. A caller that arrived before the last one gets that failure and does not ask again.
        public int Failures;
        public TokenFailure? Last;
    }

    private readonly ConcurrentDictionary<string, Turn> turns = new(StringComparer.Ordinal);

    private async ValueTask<AccessToken> GetAsync(TokenRequestContext request, CancellationToken ct)
    {
        var key = string.Join(' ', request.Scopes) + "\n" + request.TenantId + "\n" + request.Claims + "\n" + request.IsCaeEnabled;
        if (!Cached(key, out var token))
        {
            var turn = turns.GetOrAdd(key, _ => new());
            var seen = Volatile.Read(ref turn.Failures);
            try
            {
                await turn.Gate.WaitAsync(ct);
            }
            // Stopped while waiting for the turn. Once data is being read, a command that was stopped keeps its own
            // "cancelled or timed out" line.
            catch (OperationCanceledException ex) when (!dataStarted)
            {
                throw new TokenFailureException(TokenCheck.Classify(ex, auth, true, userCancel.IsCancellationRequested), true);
            }
            try
            {
                if (!Cached(key, out token))
                {
                    // The caller before this one failed while this one waited: the same answer, and no second round.
                    // A caller that was cancelled or timed out leaves nothing here, so the next one asks for itself.
                    if (turn.Failures != seen && turn.Last is { } last)
                        throw new TokenFailureException(last, !dataStarted);
                    token = await FetchAsync(request, key, turn, ct);
                }
            }
            finally
            {
                turn.Gate.Release();
            }
        }
        if (checkedFirst)
            dataStarted = true;
        return token;
    }

    private bool Cached(string key, out AccessToken token) =>
        tokens.TryGetValue(key, out token) && token.ExpiresOn - DateTimeOffset.UtcNow > Margin;

    private async Task<AccessToken> FetchAsync(TokenRequestContext request, string key, Turn turn, CancellationToken ct)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                return tokens[key] = await inner.GetTokenAsync(request, ct);
            }
            // Once data is being read, a command that was stopped keeps its own "cancelled or timed out" line.
            catch (Exception ex) when (!(dataStarted && ex is OperationCanceledException && ct.IsCancellationRequested))
            {
                // The Azure CLI is asked once more what the failure was, and nothing of its answer is kept but the
                // category. Only a failure another try can get past is tried again, and only twice.
                CliSignInState? state = null;
                if (probe is not null && TokenCheck.AsksCli(ex, auth) && !ct.IsCancellationRequested)
                {
                    state = await AskAsync(request, ct);
                    if (CliSignIn.Passing(state.Value) && attempt < CliSignIn.Waits.Length && await WaitAsync(CliSignIn.Waits[attempt], ct))
                        continue;
                }
                var failure = TokenCheck.Classify(ex, auth, ct.IsCancellationRequested, userCancel.IsCancellationRequested, state);
                // Only a failure of the request itself is passed on to those who wait, not this caller's own stop.
                if (!ct.IsCancellationRequested)
                {
                    turn.Last = failure;
                    Interlocked.Increment(ref turn.Failures);
                }
                throw new TokenFailureException(failure, !dataStarted);
            }
        }
    }

    private async Task<CliSignInState> AskAsync(TokenRequestContext request, CancellationToken ct)
    {
        try
        {
            return await probe!(request.Scopes.FirstOrDefault() ?? "", request.TenantId, subscription, ct);
        }
        catch (OperationCanceledException)
        {
            return CliSignInState.TimedOut;
        }
    }

    // False when the command was stopped while it waited.
    private async Task<bool> WaitAsync(TimeSpan time, CancellationToken ct)
    {
        try
        {
            await (delay ?? Task.Delay)(time, ct);
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }
}

// What the Azure CLI itself says about the sign-in when it is asked for a token and its output is thrown away.
public enum CliSignInState { Works, NoAccount, Expired, AccountNotInCache, CacheLocked, CacheUnreadable, TimedOut, NotStarted, Unknown }

internal delegate Task<CliSignInState> CliSignInProbe(string scope, string? tenant, string? subscription, CancellationToken ct);

internal static class CliSignIn
{
    // The waits before the second and the third token request. There is no fourth.
    internal static readonly TimeSpan[] Waits = [TimeSpan.FromMilliseconds(250), TimeSpan.FromMilliseconds(500)];
    internal static readonly TimeSpan Limit = TimeSpan.FromSeconds(15);

    // Entra ID error numbers for a refresh token that expired or was revoked.
    internal static readonly string[] ExpiredNumbers = ["50173", "70008", "70043", "700082", "700084"];

    // A state another try can get past: the Azure CLI rewrites its token cache while other commands read it.
    internal static bool Passing(CliSignInState state) =>
        state is CliSignInState.Works or CliSignInState.AccountNotInCache or CliSignInState.CacheLocked or CliSignInState.CacheUnreadable;

    // The category only. The text is never kept or printed: it names the account and can carry tenant details.
    internal static CliSignInState Categorize(int exit, string stderr)
    {
        if (exit == 0)
            return CliSignInState.Works;
        bool Has(string text) => stderr.Contains(text, StringComparison.OrdinalIgnoreCase);
        // The Azure CLI's whole sentence on a line of its own. A message that only quotes it is not this.
        if (Regex.IsMatch(stderr, @"^(ERROR: )?Please run 'az login' to setup account\.?\s*$", RegexOptions.Multiline))
            return CliSignInState.NoAccount;
        if (ExpiredNumbers.Any(n => Regex.IsMatch(stderr, $"(?<![A-Za-z0-9])AADSTS{n}(?![A-Za-z0-9])")))
            return CliSignInState.Expired;
        if (Has("does not exist in MSAL token cache"))
            return CliSignInState.AccountNotInCache;
        if (Regex.IsMatch(stderr, @"portalocker|LockException|AlreadyLocked|CrossPlatLock"))
            return CliSignInState.CacheLocked;
        if (Regex.IsMatch(stderr, @"JSONDecodeError|Expecting (value|property name|',' delimiter)|Unterminated string|Extra data", RegexOptions.IgnoreCase))
            return CliSignInState.CacheUnreadable;
        return CliSignInState.Unknown;
    }

    public static Task<CliSignInState> ProbeAsync(string scope, string? tenant, string? subscription, CancellationToken ct) =>
        ProbeAsync(Platform.ResolveExecutable("az"), Limit, scope, tenant, subscription, ct);

    // Asks the Azure CLI for the same token and keeps none of it: no output is requested, and stdout is not read into a string.
    internal static async Task<CliSignInState> ProbeAsync(string executable, TimeSpan limit, string scope, string? tenant, string? subscription, CancellationToken ct)
    {
        const string suffix = "/.default";
        var resource = scope.EndsWith(suffix, StringComparison.Ordinal) ? scope[..^suffix.Length] : scope;
        var info = new System.Diagnostics.ProcessStartInfo(executable)
        {
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true
        };
        string[] args = ["account", "get-access-token", "--output", "none", "--resource", resource,
            .. tenant is null ? Array.Empty<string>() : ["--tenant", tenant],
            .. subscription is null ? Array.Empty<string>() : ["--subscription", subscription]];
        foreach (var arg in args)
            info.ArgumentList.Add(arg);
        using var process = new System.Diagnostics.Process { StartInfo = info };
        try
        {
            if (!process.Start())
                return CliSignInState.NotStarted;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return CliSignInState.NotStarted;
        }
        using var timer = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timer.CancelAfter(limit);
        Task? stdout = null;
        Task<string>? stderr = null;
        try
        {
            process.StandardInput.Close();
            stdout = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, timer.Token);
            stderr = process.StandardError.ReadToEndAsync(timer.Token);
            await process.WaitForExitAsync(timer.Token);
            await stdout;
            return Categorize(process.ExitCode, await stderr);
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException)
        {
            await StopAsync(process);
            // The two readers end with the process or with the limit. Their errors are looked at here and dropped.
            foreach (var reader in new Task?[] { stdout, stderr })
            {
                try { if (reader is not null) await reader; }
                catch (Exception read) when (read is OperationCanceledException or IOException or ObjectDisposedException) { }
            }
            ct.ThrowIfCancellationRequested();
            return CliSignInState.TimedOut;
        }
    }

    internal static readonly TimeSpan StopLimit = TimeSpan.FromSeconds(3);

    // Ends the Azure CLI and what it started, and waits a short time for it to be gone, so the command does not leave
    // it running. A process that cannot be ended must not fail the command.
    internal static async Task StopAsync(System.Diagnostics.Process process)
    {
        try
        {
            process.Kill(entireProcessTree: true);
            using var limit = new CancellationTokenSource(StopLimit);
            await process.WaitForExitAsync(limit.Token);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException
            or OperationCanceledException or AggregateException)
        {
        }
    }
}

// Asks for a token before any data request, so a failure to get one is never printed as a result.
internal static class TokenCheck
{
    // Azure.Identity's own sentences for the Azure CLI credential. A test pins them to the SDK version in use.
    internal const string NotSetUp = "Please run 'az login' to set up account";
    internal const string NotInstalled = "Azure CLI not installed";
    internal const string CliTimedOut = "Azure CLI authentication timed out";
    internal const string CliNeedsMfa = "requires multi-factor authentication or additional claims";
    internal const string CliNeedsInteractive = "Interactive login is required";
    // Entra ID error numbers that ask for the sign-in to be repeated with MFA or another challenge.
    private static readonly string[] RepeatSignIn = ["50076", "50078", "50079", "50158"];

    // The first resource the command reads. The Logs scope is the one the Logs client asks for.
    internal static string Scope(Cli cli) =>
        cli.Command == Command.FwDeny || (cli.Command == Command.Kql && cli.Workspace?.StartsWith('/') == false)
            ? "https://api.loganalytics.io//.default" : ManagementScope;

    internal const string ManagementScope = "https://management.azure.com/.default";

    public static Task<TokenFailure?> RunAsync(CommandCredential credential, Cli cli, CancellationToken ct) =>
        RunAsync(credential, Scope(cli), ct);

    public static async Task<TokenFailure?> RunAsync(CommandCredential credential, string scope, CancellationToken ct)
    {
        try
        {
            // Asked for the way the Azure clients ask, so the data requests reuse this token.
            await credential.GetTokenAsync(new TokenRequestContext([scope], isCaeEnabled: true), ct);
            credential.StartData();
            return null;
        }
        catch (TokenFailureException ex)
        {
            return ex.Failure;
        }
    }

    // The first match decides, and every exception gets an answer. The reason is one of a fixed list and never the
    // exception's own text, which can carry a claims challenge, tenant and account details.
    // The SDK's exact "no account" sentence from the Azure CLI credential.
    internal static bool SaysNotSetUp(Exception ex, AuthMode auth) =>
        auth == AuthMode.Cli && ex is CredentialUnavailableException && ex.Message.Trim().TrimEnd('.') == NotSetUp;

    // The Azure CLI is asked again for every failure of its credential that has no cause of its own below:
    // not a timeout or the network, not a missing Azure CLI, and not a sign-in that must be repeated.
    internal static bool AsksCli(Exception ex, AuthMode auth)
    {
        var chain = Chain(ex).ToArray();
        // An error number the SDK passed on already says what the failure is.
        return auth == AuthMode.Cli && ex is AuthenticationFailedException && Interrupted(chain, false) is null &&
            Number(chain) is null && CliCause(ex.Message, null, true) is null;
    }

    // The whole error number, and only where it stands alone: AADSTS50076x and xAADSTS50076 are not numbers.
    private static string? Number(Exception[] chain) =>
        chain.Select(e => Regex.Match(e.Message, @"(?<![A-Za-z0-9])AADSTS([0-9]{3,12})(?![A-Za-z0-9])"))
            .FirstOrDefault(m => m.Success)?.Groups[1].Value;

    private static string? Interrupted(Exception[] chain, bool stopped) =>
        stopped || chain.Any(e => e is OperationCanceledException or TimeoutException ||
            (e is AuthenticationFailedException && e.Message.StartsWith(CliTimedOut, StringComparison.Ordinal))) ? "Timed out." :
        chain.Any(e => e is HttpRequestException or SocketException) ? "Network error." : null;

    // A repeated sign-in is named only on evidence: the Azure CLI's own sentences, or an error number that says so.
    // The Azure CLI's sentences say nothing about a service principal.
    private static string? CliCause(string message, string? number, bool cli) =>
        cli && message.Contains(NotInstalled, StringComparison.Ordinal) ? "The Azure CLI is not installed or not on the path." :
        (number is not null && RepeatSignIn.Contains(number)) || (cli && (message.Contains(CliNeedsMfa, StringComparison.Ordinal) ||
            message.Contains(CliNeedsInteractive, StringComparison.Ordinal) || message.Contains("--claims-challenge", StringComparison.Ordinal)))
            ? "The sign-in must be repeated (MFA or Conditional Access)." : null;

    internal const string NoSignInState = "FAILED: could not read the sign-in state";

    internal static TokenFailure Classify(Exception ex, AuthMode auth, bool stopped, bool byUser = false, CliSignInState? asked = null)
    {
        const string noToken = "FAILED: could not get a token";
        var chain = Chain(ex).ToArray();
        var number = Number(chain);
        var code = number is null ? "" : $" (AADSTS{number})";
        // 1. Ctrl-C.
        if (byUser)
            return new(noToken, "Cancelled.", "Run the command again.", ExitCode.Failure);
        // 2. Time or network. Before the rest, because a credential can wrap these in an AuthenticationFailedException.
        if (Interrupted(chain, stopped) is { } interrupted)
            return new(noToken, interrupted + code, "Check the network and --timeout, then run the command again.", ExitCode.Failure);
        // 3. Not an authentication failure at all. Nothing is known about the sign-in, so nothing is said about it.
        if (ex is not AuthenticationFailedException)
            return new(noToken, "The cause is not recognised.",
                "Run the command again. If it fails the same way, check how the credential is set up.", ExitCode.Failure);

        // 4. What the Azure CLI said when it was asked again, or else the SDK's "no account" sentence (a message that only
        // mentions az login does not match). "Not signed in" is said only when the Azure CLI says there is no account or
        // that the sign-in expired; without that second answer the SDK's sentence stands.
        var message = ex.Message;
        var notSetUp = SaysNotSetUp(ex, auth);
        var expired = asked == CliSignInState.Expired ||
            (auth == AuthMode.Cli && number is not null && CliSignIn.ExpiredNumbers.Contains(number));
        if (expired || asked is CliSignInState.NoAccount || (asked is null && notSetUp))
            return new("FAILED: not signed in",
                expired ? "The Azure CLI sign-in has expired." : "No account is set up in the Azure CLI.",
                "Run az login, or az login --tenant <tenant-id> for a subscription in another tenant. Then run the command again.",
                ExitCode.Validation);
        // Nothing here says the user is signed out, so no az login is asked for. An error the Azure CLI gave that has no
        // category falls to 5, which keeps its number, unless the SDK called it "no account".
        if (asked is not null && (asked != CliSignInState.Unknown || notSetUp))
            return new(NoSignInState, asked switch
                {
                    CliSignInState.Works => "The Azure CLI gave a token when asked again, but the command still got none.",
                    CliSignInState.AccountNotInCache => "The Azure CLI did not find the account in its token cache. Another command may have been updating the cache.",
                    CliSignInState.CacheLocked => "The Azure CLI's token cache was locked by another command.",
                    CliSignInState.CacheUnreadable => "The Azure CLI could not read its token cache or profile.",
                    CliSignInState.TimedOut => "The Azure CLI did not answer in time.",
                    CliSignInState.NotStarted => "The Azure CLI could not be started.",
                    _ => "The Azure CLI reported an error that is not recognised."
                } + $" (category: {asked})",
                "Run the command again. If it fails the same way, run az account get-access-token --query expiresOn -o tsv to see what the Azure CLI reports.",
                ExitCode.Failure);

        // 5. Every other authentication failure. No az login command is printed here: the user may be signed in.
        var cli = auth == AuthMode.Cli;
        var reason = CliCause(message, number, cli) ?? "The cause is not recognised.";
        var fix = !cli ? "Check the app registration, tenant, and Keychain certificate validity." :
            reason.StartsWith("The Azure CLI is not", StringComparison.Ordinal) ? "Install the Azure CLI, or add it to PATH, and run the command again." :
            "The Azure CLI needs a new sign-in or another fix. Run az account get-access-token --query expiresOn -o tsv to see what it asks for.";
        return new($"FAILED: cannot use the {(cli ? "cli" : "sp")} credential", reason + code, fix, ExitCode.Validation);
    }

    private static IEnumerable<Exception> Chain(Exception ex)
    {
        yield return ex;
        var inner = ex is AggregateException many ? many.InnerExceptions : ex.InnerException is { } one ? [one] : [];
        foreach (var next in inner.SelectMany(Chain))
            yield return next;
    }
}
