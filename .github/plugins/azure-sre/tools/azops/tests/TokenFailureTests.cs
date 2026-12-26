using System.Net;
using System.Text;
using Azure.Core;
using Azure.Identity;

namespace AzOps.Tests;

// MF item 6: a token is requested before any data request, and a failure is told apart by cause.
public class TokenFailureTests
{
    private const string Marker = "MARKER-7f3c";
    private const string Claims = "eyJhY2Nlc3NfdG9rZW4iOnsiYWNycyI6e319fQ";
    private const string NotSetUp = "Please run 'az login' to set up account";
    private const string Hint = "az account get-access-token --query expiresOn -o tsv";
    private const string Id = $"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers/Microsoft.Network/firewallPolicies/policy-example";

    public static TheoryData<string> Commands => new() { "changes", "fw-deny", "arg" };

    private static string[] Args(string command, bool sp) => (command switch
    {
        "changes" => new[] { "changes", Id },
        "fw-deny" => sp ? ["fw-deny"] : ["fw-deny", "--subscription", Azops.NetworkSub],
        _ => sp ? ["arg", "Resources"] : ["arg", "Resources", "--subscription", Azops.Sub]
    }).Concat(sp ? ["--auth", "sp"] : []).ToArray();

    private static async Task<RunOutput> RunAsync(string command, Exception failure, bool sp = false, bool json = false)
    {
        var credential = new FakeCredential((_, _) => throw failure);
        var run = await Azops.RunAsync([.. Args(command, sp), .. json ? ["--json"] : Array.Empty<string>()],
            new RecordingHandler(_ => RecordingHandler.Ok("{}")), credential, Azops.Profile);
        Assert.Empty(run.Requests);
        Assert.Equal(command == "fw-deny" ? "https://api.loganalytics.io//.default" : "https://management.azure.com/.default",
            Assert.Single(credential.Scopes));
        // Nothing of the exception's own text is shown, and nothing that looks like a result.
        Assert.DoesNotContain(Marker, run.Out + run.Error);
        Assert.DoesNotContain("Observed", run.Out + run.Error);
        Assert.DoesNotContain("you can rerun", run.Out + run.Error);
        return run;
    }

    private static string[] ErrorLines(RunOutput run) => run.Error.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.TrimEnd('\r')).ToArray();

    // Test 1.
    [Theory, MemberData(nameof(Commands))]
    public async Task AccountThatWasNeverSetUpIsNotSignedIn(string command)
    {
        // The outer message must stay the SDK's exact sentence, so the marker rides on the inner exception.
        var run = await RunAsync(command, new CredentialUnavailableException(NotSetUp, new InvalidOperationException(Marker)));
        Assert.Equal(2, run.Exit);
        Assert.Equal("", run.Out);
        Assert.DoesNotContain(NotSetUp, run.Error);
        Assert.Equal("FAILED: not signed in", ErrorLines(run)[0]);
        Assert.Contains(ErrorLines(run), l => l.Contains("Run az login"));
    }

    // Test 2.
    [Theory, MemberData(nameof(Commands))]
    public async Task MissingAzureCliIsNotASignInProblem(string command)
    {
        var run = await RunAsync(command, new CredentialUnavailableException($"Azure CLI not installed {Marker}"));
        Assert.Equal(2, run.Exit);
        Assert.Equal("FAILED: cannot use the cli credential", ErrorLines(run)[0]);
        Assert.Contains("not installed or not on the path", ErrorLines(run)[1]);
        Assert.DoesNotContain("az login", run.Error);
    }

    // Tests 3 and 4, and the SDK's own time-out sentence.
    [Theory]
    [InlineData("changes", "wrapped"), InlineData("fw-deny", "wrapped"), InlineData("arg", "wrapped")]
    [InlineData("changes", "network"), InlineData("fw-deny", "network"), InlineData("arg", "network")]
    [InlineData("arg", "timeout"), InlineData("arg", "cli-timeout"), InlineData("arg", "unavailable-wrapped")]
    public async Task TimeAndNetworkFailuresAreNotSignInFailures(string command, string kind)
    {
        Exception failure = kind switch
        {
            "wrapped" => new AuthenticationFailedException($"Azure CLI authentication failed {Marker}", new OperationCanceledException(Marker)),
            "network" => new HttpRequestException($"connection refused {Marker}"),
            "timeout" => new AuthenticationFailedException(Marker, new InvalidOperationException(Marker, new TimeoutException(Marker))),
            "cli-timeout" => new AuthenticationFailedException("Azure CLI authentication timed out."),
            // Time and network come first even when the outer message is the sign-in sentence.
            _ => new CredentialUnavailableException(NotSetUp, new System.Net.Sockets.SocketException(10060))
        };
        var run = await RunAsync(command, failure);
        Assert.Equal(1, run.Exit);
        Assert.Equal("FAILED: could not get a token", ErrorLines(run)[0]);
        Assert.Equal(kind is "network" or "unavailable-wrapped" ? "Network error." : "Timed out.", ErrorLines(run)[1]);
        Assert.Contains("--timeout", ErrorLines(run)[2]);
        Assert.DoesNotContain("az login", run.Error);
    }

    // Test 5. No --subscription: it is not accepted with --auth sp.
    [Theory, MemberData(nameof(Commands))]
    public async Task ServicePrincipalFailureNeverPointsAtAzLogin(string command)
    {
        var run = await RunAsync(command, new AuthenticationFailedException($"AADSTS700027: {Marker} run az login"), sp: true);
        Assert.Equal(2, run.Exit);
        Assert.Equal("FAILED: cannot use the sp credential", ErrorLines(run)[0]);
        Assert.Equal("The cause is not recognised. (AADSTS700027)", ErrorLines(run)[1]);
        Assert.Contains("app registration", ErrorLines(run)[2]);
        Assert.DoesNotContain("az login", run.Error);
        Assert.DoesNotContain("get-access-token", run.Error);
    }

    // Test 6: a message that mentions az login does not prove that nobody is signed in.
    [Theory, MemberData(nameof(Commands))]
    public async Task MfaChallengeIsARepeatedSignInAndItsClaimsAreNotPrinted(string command)
    {
        var run = await RunAsync(command, new AuthenticationFailedException(
            "Azure CLI authentication requires multi-factor authentication or additional claims. " +
            $"Please run 'az login --claims-challenge \"{Claims}\"' to re-authenticate with the required claims. AADSTS50076 {Marker}"));
        Assert.Equal(2, run.Exit);
        Assert.Equal("FAILED: cannot use the cli credential", ErrorLines(run)[0]);
        Assert.Equal("The sign-in must be repeated (MFA or Conditional Access). (AADSTS50076)", ErrorLines(run)[1]);
        Assert.DoesNotContain("FAILED: not signed in", run.Error);
        Assert.DoesNotContain(Claims, run.Error);
        Assert.DoesNotContain("az login", run.Error);
        Assert.DoesNotContain("multi-factor authentication or additional claims", run.Error);
        // The hint must not print a token: every get-access-token is the --query form.
        Assert.Contains(Hint, ErrorLines(run)[2]);
        Assert.Equal(run.Error.Split("get-access-token").Length, run.Error.Split("get-access-token --query expiresOn -o tsv").Length);
    }

    [Theory]
    [InlineData($"Please run 'az login' to set up account. {Marker}", "cause is not recognised")]
    [InlineData($"Subscription could not be found {Marker}", "cause is not recognised")]
    public async Task OtherCliFailuresAreNeverReportedAsNotSignedIn(string message, string reason)
    {
        // An AuthenticationFailedException is not the credential saying that no account was set up.
        var run = await RunAsync("arg", new AuthenticationFailedException(message));
        Assert.Equal(2, run.Exit);
        Assert.Equal("FAILED: cannot use the cli credential", ErrorLines(run)[0]);
        Assert.Contains(reason, ErrorLines(run)[1]);
        Assert.DoesNotContain("az login", run.Error);
        Assert.Contains(Hint, run.Error);
    }

    [Theory, MemberData(nameof(Commands))]
    public async Task JsonOutputIsOnlyTheErrorObject(string command)
    {
        var run = await RunAsync(command, new CredentialUnavailableException(NotSetUp), json: true);
        Assert.Equal(2, run.Exit);
        Assert.Equal("", run.Error);
        var error = run.Json();
        Assert.Equal(["error", "exitCode"], error.EnumerateObject().Select(p => p.Name).ToArray());
        Assert.StartsWith("FAILED: not signed in. ", error.GetProperty("error").GetString());
        Assert.Equal(2, error.GetProperty("exitCode").GetInt32());
    }

    // The two sentences the classification depends on are in the SDK this project builds with.
    [Theory]
    [InlineData(NotSetUp)]
    [InlineData("Azure CLI not installed")]
    [InlineData("Azure CLI authentication timed out.")]
    public void SdkStillCarriesTheSentencesTheClassificationReads(string sentence)
    {
        var assembly = File.ReadAllBytes(typeof(AzureCliCredential).Assembly.Location);
        Assert.True(assembly.AsSpan().IndexOf(Encoding.Unicode.GetBytes(sentence)) >= 0, $"The SDK no longer holds: {sentence}");
    }

    // Guard: a credential that works is asked once more, for the same resource, and the result is unchanged.
    [Fact]
    public async Task WorkingCredentialLeavesTheResultUnchanged()
    {
        var credential = new FakeCredential();
        var run = await Azops.RunAsync(["arg", "Resources | project name", "--subscription", Azops.Sub, "--json"],
            new RecordingHandler(_ => RecordingHandler.Ok("""{"data":[{"name":"vm-example"}]}""")), credential);
        Assert.Equal(0, run.Exit);
        Assert.Equal("vm-example", run.Json().GetProperty("rows")[0].GetProperty("name").GetString());
        Assert.All(credential.Scopes, scope => Assert.Equal("https://management.azure.com/.default", scope));
    }
}
