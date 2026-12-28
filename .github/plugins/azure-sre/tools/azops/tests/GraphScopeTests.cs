using System.Net;
using System.Text.Json;

namespace AzOps.Tests;

// MF item 5: `arg` without --subs queries the sign-in subscription, and says which scope it queried.
public class GraphScopeTests
{
    private static RecordingHandler Graph() => new(r => r.Path == "/providers/Microsoft.ResourceGraph/resources"
        ? RecordingHandler.Ok("""{"data":[{"name":"vm-example"}]}""") : RecordingHandler.Error(HttpStatusCode.NotFound, "UnexpectedTestRequest"));

    private static string[]? Subscriptions(RunOutput run) =>
        Assert.Single(run.Requests).Json().TryGetProperty("subscriptions", out var list)
            ? list.EnumerateArray().Select(e => e.GetString()!).ToArray() : null;

    [Fact]
    public async Task OmittedSubsQueriesOnlyTheSignInSubscription()
    {
        var run = await Azops.RunAsync(["arg", "Resources | project name", "--subscription", Azops.Sub], Graph());
        Assert.Equal(0, run.Exit);
        Assert.Equal([Azops.Sub], Subscriptions(run)!);
        Assert.Equal($"Scope: {Azops.Sub}", run.Error.Trim());
        Assert.StartsWith("name", run.Lines[0]);
    }

    [Fact]
    public async Task SubsAllQueriesEveryReadableSubscriptionAndSaysSo()
    {
        var run = await Azops.RunAsync(["arg", "Resources | project name", "--subscription", Azops.Sub, "--subs", "ALL"], Graph());
        Assert.Equal(0, run.Exit);
        Assert.Null(Subscriptions(run));
        Assert.Equal("Scope: all readable subscriptions", run.Error.Trim());
    }

    [Fact]
    public async Task ListedSubsAreQueriedAsGiven()
    {
        var run = await Azops.RunAsync(["arg", "Resources | project name", "--subscription", Azops.Sub,
            "--subs", $"{Azops.NetworkSub},{Azops.MonitorSub}", "--json"], Graph());
        Assert.Equal([Azops.NetworkSub, Azops.MonitorSub], Subscriptions(run)!);
        Assert.Equal("", run.Error);
        Assert.Equal([Azops.NetworkSub, Azops.MonitorSub],
            run.Json().GetProperty("scope").EnumerateArray().Select(e => e.GetString()!).ToArray());
    }

    [Fact]
    public async Task ServicePrincipalWithoutSubsKeepsEveryReadableSubscription()
    {
        // Guard: the request is the same before and after.
        var run = await Azops.RunAsync(["arg", "Resources | project name", "--auth", "sp", "--json"], Graph());
        Assert.Equal(0, run.Exit);
        Assert.Null(Subscriptions(run));
    }

    [Fact]
    public async Task ServicePrincipalWithoutSubsSaysItQueriedEveryReadableSubscription()
    {
        var run = await Azops.RunAsync(["arg", "Resources | project name", "--auth", "sp", "--json"], Graph());
        Assert.Equal("all readable subscriptions", run.Json().GetProperty("scope").GetString());
    }

    [Fact]
    public async Task JsonScopeIsTheSignInSubscriptionWhenSubsIsOmitted()
    {
        var run = await Azops.RunAsync(["arg", "Resources | project name", "--subscription", Azops.Sub, "--json"], Graph());
        Assert.Equal([Azops.Sub], run.Json().GetProperty("scope").EnumerateArray().Select(e => e.GetString()!).ToArray());
        Assert.Equal(JsonValueKind.Array, run.Json().GetProperty("rows").ValueKind);
    }
}
