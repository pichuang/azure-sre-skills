using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using Azure.Core;
using Azure.Core.Pipeline;

namespace AzOps.Tests;

internal sealed record Recorded(string Method, Uri Uri, string? Body)
{
    public string Path => Uri.AbsolutePath;
    public string Query => Uri.UnescapeDataString(Uri.Query);
    public JsonElement Json()
    {
        using var doc = JsonDocument.Parse(Body!);
        return doc.RootElement.Clone();
    }
}

// Records every request in order and lets a test decide each reply, including failures and replies that never come.
internal sealed class RecordingHandler(Func<Recorded, CancellationToken, Task<HttpResponseMessage>> respond) : HttpMessageHandler
{
    private readonly ConcurrentQueue<Recorded> requests = new();
    public Recorded[] Requests => requests.ToArray();

    public RecordingHandler(Func<Recorded, HttpResponseMessage> respond) : this((r, _) => Task.FromResult(respond(r))) { }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
        var recorded = new Recorded(request.Method.Method, request.RequestUri!, body);
        requests.Enqueue(recorded);
        var reply = await respond(recorded, cancellationToken);
        reply.RequestMessage = request;
        return reply;
    }

    public static HttpResponseMessage Reply(HttpStatusCode status, string body) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    public static HttpResponseMessage Ok(string body) => Reply(HttpStatusCode.OK, body);
    public static HttpResponseMessage Error(HttpStatusCode status, string code) =>
        Reply(status, JsonSerializer.Serialize(new { error = new { code, message = "synthetic failure" } }));
}

// Records the scopes asked for and lets a test make the token request fail.
internal sealed class FakeCredential(Func<TokenRequestContext, CancellationToken, AccessToken>? get = null) : TokenCredential
{
    private readonly ConcurrentQueue<string> scopes = new();
    public string[] Scopes => scopes.ToArray();

    public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
    {
        foreach (var scope in requestContext.Scopes)
            scopes.Enqueue(scope);
        return get is null ? new("local-test-token", DateTimeOffset.UtcNow.AddHours(1)) : get(requestContext, cancellationToken);
    }

    public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
        ValueTask.FromResult(GetToken(requestContext, cancellationToken));
}

// A clock the test moves. A delay returns at once and moves the clock, and the test decides when --timeout runs out.
internal sealed class TestClock(DateTimeOffset start)
{
    private CancellationTokenSource? deadline;
    public DateTimeOffset Now { get; private set; } = start;
    public void Advance(TimeSpan time) => Now += time;
    public TimeSpan Timeout { get; private set; }
    public Task Delay(TimeSpan time, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        Now += time;
        return Task.CompletedTask;
    }
    public void Start(CancellationTokenSource source, TimeSpan timeout) => (deadline, Timeout) = (source, timeout);
    // Lets --timeout run out, then waits the way a reply that never comes does.
    public async Task<HttpResponseMessage> NeverAnswer(CancellationToken ct)
    {
        deadline!.Cancel();
        await Task.Delay(System.Threading.Timeout.Infinite, ct);
        throw new InvalidOperationException();
    }
}

internal sealed record RunOutput(int Exit, string Out, string Error, Recorded[] Requests)
{
    public string[] Lines => Out.Split('\n').Select(l => l.TrimEnd('\r')).ToArray();
    public JsonElement Json()
    {
        using var doc = JsonDocument.Parse(Out);
        return doc.RootElement.Clone();
    }
}

internal static class Azops
{
    public const string Sub = "00000000-0000-0000-0000-000000000001";
    public const string NetworkSub = "00000000-0000-0000-0000-000000000002";
    public const string MonitorSub = "00000000-0000-0000-0000-000000000003";
    public const string Customer = "00000000-0000-0000-0000-000000000004";
    public const string Firewall = $"/subscriptions/{NetworkSub}/resourceGroups/rg-example/providers/Microsoft.Network/azureFirewalls/fw-example";
    public const string Workspace = $"/subscriptions/{MonitorSub}/resourceGroups/rg-example/providers/Microsoft.OperationalInsights/workspaces/log-example";

    public const string Profile = $$$"""
        {
          "subscriptions": {
            "sandbox": {"id":"{{{Sub}}}", "name":"sandbox"},
            "connectivity": {"id":"{{{NetworkSub}}}", "name":"connect"},
            "management": {"id":"{{{MonitorSub}}}", "name":"manage"}
          },
          "firewallResourceId":"{{{Firewall}}}",
          "firewallPolicyResourceId":"/subscriptions/{{{NetworkSub}}}/resourceGroups/rg-example/providers/Microsoft.Network/firewallPolicies/policy-example",
          "socWorkspace": {"resourceId":"{{{Workspace}}}", "customerId":"{{{Customer}}}"},
          "hosts":{"2001:db8::2":{"name":"vm-example","role":"client"} },
          "proxy":{"ip":"2001:db8:1::3","port":8080},
          "identities": {}
        }
        """;

    // Runs the whole command the way Main does. No profile exists unless a test passes one.
    public static async Task<RunOutput> RunAsync(string[] args, RecordingHandler handler, FakeCredential? credential = null,
        string? profile = null, TestClock? clock = null, int retries = 0, bool profileIsDirectory = false,
        CancellationToken userCancel = default, CliSignInProbe? signIn = null,
        Action<CancellationTokenSource, TimeSpan>? securityBudget = null)
    {
        var folder = Path.Combine(Path.GetTempPath(), "azops-tests-" + Guid.NewGuid().ToString("N"));
        var path = Path.Combine(folder, "profile.json");
        if (profileIsDirectory)
            Directory.CreateDirectory(path);
        if (profile is not null)
        {
            Directory.CreateDirectory(folder);
            await File.WriteAllTextAsync(path, profile);
        }
        try
        {
            using var stdout = new StringWriter();
            using var stderr = new StringWriter();
            var token = credential ?? new FakeCredential();
            var real = new AppHost();
            var exit = await Program.RunAsync(args, new AppHost
            {
                Out = stdout, Error = stderr, MaxRetries = retries, ProfileEnvPath = null, ProfileDefaultPath = path,
                Now = clock is null ? real.Now : () => clock.Now, Delay = clock is null ? real.Delay : clock.Delay,
                StartDeadline = clock is null ? real.StartDeadline : clock.Start,
                StartSecurityBudget = securityBudget ?? real.StartSecurityBudget,
                Elapsed = clock is null ? real.Elapsed : () => clock.Now - DateTimeOffset.UnixEpoch, UserCancel = userCancel, CliSignIn = signIn,
                Transport = new HttpClientTransport(new HttpClient(handler)),
                Authenticate = (cli, _) => Task.FromResult(new Authentication(token, cli.Auth == AuthMode.Sp
                    ? new("sp", "service principal", "00000000-0000-0000-0000-00000000000a", "00000000-0000-0000-0000-00000000000b")
                    : null, cli.AuthSubscription))
            });
            return new(exit, stdout.ToString(), stderr.ToString(), handler.Requests);
        }
        finally
        {
            if (Directory.Exists(folder))
                Directory.Delete(folder, recursive: true);
        }
    }
}
