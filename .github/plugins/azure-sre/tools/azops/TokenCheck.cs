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
internal sealed class CommandCredential(TokenCredential inner, AuthMode auth, CancellationToken userCancel) : TokenCredential
{
    private static readonly TimeSpan Margin = TimeSpan.FromMinutes(5);
    private readonly ConcurrentDictionary<string, AccessToken> tokens = new(StringComparer.Ordinal);
    private volatile bool checkedFirst;
    private volatile bool dataStarted;

    // Called once the first token is there. A token handed out after this is used for a data request.
    public void StartData() => checkedFirst = true;

    public override AccessToken GetToken(TokenRequestContext request, CancellationToken ct) =>
        GetAsync(request, ct, wait: false).AsTask().GetAwaiter().GetResult();

    public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext request, CancellationToken ct) => GetAsync(request, ct, wait: true);

    private async ValueTask<AccessToken> GetAsync(TokenRequestContext request, CancellationToken ct, bool wait)
    {
        var key = string.Join(' ', request.Scopes) + "\n" + request.TenantId + "\n" + request.Claims + "\n" + request.IsCaeEnabled;
        if (!tokens.TryGetValue(key, out var token) || token.ExpiresOn - DateTimeOffset.UtcNow <= Margin)
        {
            try
            {
                token = wait ? await inner.GetTokenAsync(request, ct) : inner.GetToken(request, ct);
            }
            // Once data is being read, a command that was stopped keeps its own "cancelled or timed out" line.
            catch (Exception ex) when (!(dataStarted && ex is OperationCanceledException && ct.IsCancellationRequested))
            {
                throw new TokenFailureException(
                    TokenCheck.Classify(ex, auth, ct.IsCancellationRequested, userCancel.IsCancellationRequested), !dataStarted);
            }
            tokens[key] = token;
        }
        if (checkedFirst)
            dataStarted = true;
        return token;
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
    internal static TokenFailure Classify(Exception ex, AuthMode auth, bool stopped, bool byUser = false)
    {
        const string noToken = "FAILED: could not get a token";
        var chain = Chain(ex).ToArray();
        // The whole error number, and only where it stands alone: AADSTS50076x and xAADSTS50076 are not numbers.
        var number = chain.Select(e => Regex.Match(e.Message, @"(?<![A-Za-z0-9])AADSTS([0-9]{3,12})(?![A-Za-z0-9])"))
            .FirstOrDefault(m => m.Success)?.Groups[1].Value;
        var code = number is null ? "" : $" (AADSTS{number})";
        // 1. Ctrl-C.
        if (byUser)
            return new(noToken, "Cancelled.", "Run the command again.", ExitCode.Failure);
        // 2. Time or network. Before the rest, because a credential can wrap these in an AuthenticationFailedException.
        var timedOut = stopped || chain.Any(e => e is OperationCanceledException or TimeoutException ||
            (e is AuthenticationFailedException && e.Message.StartsWith(CliTimedOut, StringComparison.Ordinal)));
        if (timedOut || chain.Any(e => e is HttpRequestException or SocketException))
            return new(noToken, (timedOut ? "Timed out." : "Network error.") + code,
                "Check the network and --timeout, then run the command again.", ExitCode.Failure);
        // 3. Not an authentication failure at all. Nothing is known about the sign-in, so nothing is said about it.
        if (ex is not AuthenticationFailedException)
            return new(noToken, "The cause is not recognised.",
                "Run the command again. If it fails the same way, check how the credential is set up.", ExitCode.Failure);

        // 4. Confirmed: the Azure CLI has no account. A message that only mentions az login does not match.
        var message = ex.Message;
        if (auth == AuthMode.Cli && ex is CredentialUnavailableException && message.Trim().TrimEnd('.') == NotSetUp)
            return new("FAILED: not signed in", "No account is set up in the Azure CLI.",
                "Run az login, or az login --tenant <tenant-id> for a subscription in another tenant. Then run the command again.",
                ExitCode.Validation);

        // 5. Every other authentication failure. No az login command is printed here: the user may be signed in.
        // A repeated sign-in is named only on evidence: the Azure CLI's own sentences, or an error number that says so.
        // The Azure CLI's sentences say nothing about a service principal.
        var cli = auth == AuthMode.Cli;
        var reason =
            cli && message.Contains(NotInstalled, StringComparison.Ordinal) ? "The Azure CLI is not installed or not on the path." :
            (number is not null && RepeatSignIn.Contains(number)) || (cli && (message.Contains(CliNeedsMfa, StringComparison.Ordinal) ||
                message.Contains(CliNeedsInteractive, StringComparison.Ordinal) || message.Contains("--claims-challenge", StringComparison.Ordinal)))
                ? "The sign-in must be repeated (MFA or Conditional Access)." :
            "The cause is not recognised.";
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
