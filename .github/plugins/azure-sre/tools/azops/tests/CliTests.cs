namespace AzOps.Tests;

public class CliTests
{
    private const string Id = "12345678-1234-1234-1234-123456789abc";
    private const string VmId = $"/subscriptions/{Id}/resourceGroups/example/providers/Microsoft.Compute/virtualMachines/vm01";

    [Fact]
    public void GraphScopeDefaultsToTheAuthSubscriptionAndQueriesCanBeLiteral()
    {
        var cli = Cli.Parse(["arg", "--subscription", Id, "--json", "--timeout=42", "--", "--query"])!;
        Assert.Equal(AuthMode.Cli, cli.Auth);
        Assert.Equal([Id], cli.Subscriptions);
        Assert.True(cli.Json);
        Assert.Equal("--query", cli.Query);
        Assert.Equal(TimeSpan.FromSeconds(42), cli.Timeout);
    }

    [Fact]
    public void SubsAllIsRecordedApartFromAnOmittedSubs()
    {
        var all = Cli.Parse(["arg", "Resources", "--subscription", Id, "--subs", "all"])!;
        Assert.True(all.AllSubscriptions);
        Assert.Empty(all.Subscriptions);
        var omitted = Cli.Parse(["arg", "Resources", "--subscription", Id])!;
        Assert.False(omitted.AllSubscriptions);
        Assert.Equal([Id], omitted.Subscriptions);
        var sp = Cli.Parse(["arg", "Resources", "--auth", "sp"])!;
        Assert.False(sp.AllSubscriptions);
        Assert.Empty(sp.Subscriptions);
    }

    [Fact]
    public void FirewallDenyTakesDestinationPortAndSrcAsSource()
    {
        var cli = Cli.Parse(["fw-deny", "--subscription", Id, "--src", "2001:0db8::1", "--dst", "2001:0db8:1::9", "--port", "8443"])!;
        Assert.Equal(("2001:db8::1", "2001:db8:1::9", 8443), (cli.SourceIp, cli.DestinationIp, cli.DestinationPort));
        var plain = Cli.Parse(["fw-deny", "--subscription", Id, "--source", "2001:db8::1"])!;
        Assert.Equal(("2001:db8::1", null, null), (plain.SourceIp, plain.DestinationIp, plain.DestinationPort));
    }

    [Fact]
    public void FullIdsProvideCliAuthScopeWithoutChangingContext()
    {
        var cli = Cli.Parse(["runcmd", $"vm02,{VmId}", "--auth", "cli", "--sub", Id, "--ps", "hostname", "--parallel", "2"])!;
        Assert.Equal(["vm02", VmId], cli.Targets);
        Assert.Equal(Id, cli.AuthSubscription);
        Assert.Equal(ScriptKind.PowerShell, cli.ScriptKind);
        Assert.Equal(2, cli.Parallel);
        Assert.False(cli.Managed);
    }

    [Theory]
    [InlineData("--ps", "PowerShell")]
    [InlineData("--sh", "Shell")]
    [InlineData("--file", "PowerShell")]
    public void ManagedKeepsRunCommandOptions(string option, string kind)
    {
        var cli = Cli.Parse(["runcmd", "vm1,vm2", "--subscription", Id, "--managed", option, "input", "--timeout", "2m", "--parallel", "2", "--json"])!;
        Assert.True(cli.Managed);
        Assert.Equal(kind, cli.ScriptKind.ToString());
        Assert.Equal(["vm1", "vm2"], cli.Targets);
        Assert.Equal(TimeSpan.FromMinutes(2), cli.Timeout);
        Assert.Equal(2, cli.Parallel);
        Assert.True(cli.Json);
    }

    [Theory]
    [InlineData(false, 50)]
    [InlineData(true, 12)]
    public void FullSupportsActionAndManaged(bool managed, int limit)
    {
        string[] options = managed ? ["--managed", "--full-max-chunks=12"] : [];
        var cli = Cli.Parse(["runcmd", "vm1", "--subscription", Id, "--full", "--sh", "hostname", .. options])!;
        Assert.True(cli.Full);
        Assert.Equal(managed, cli.Managed);
        Assert.Equal(limit, cli.FullMaxChunks);
    }

    [Fact]
    public void KqlAcceptsFileAndNormalizesExplicitTimeRange()
    {
        var cli = Cli.Parse(["kql", "@fw.kql", "--subscription", Id, "--workspace", Id, "--from", "2026-12-06T09:00+08:00",
            "--to", "2026-12-06T02:00:00Z", "--tz", "Asia/Taipei"])!;
        Assert.Equal("@fw.kql", cli.Query);
        Assert.Equal(DateTimeOffset.Parse("2026-12-06T01:00:00Z"), cli.From);
        Assert.Null(cli.Since);
        Assert.Equal("Asia/Taipei", cli.Zone!.Id);
    }

    [Fact]
    public void ScenarioOptionsNormalizeInputsAndKeepProfileOverrides()
    {
        var denial = Cli.Parse(["fw-deny", "--subscription", Id, "--fqdn", "Example.COM.", "--source", "2001:0db8::1", "--profile", "p.json"])!;
        Assert.Equal(("example.com", "2001:db8::1", "p.json", 5, TimeSpan.FromHours(2)),
            (denial.Fqdn, denial.SourceIp, denial.ProfilePath, denial.Top, denial.Since!.Value));
        var changes = Cli.Parse(["changes", "policy", "--subscription", Id, "--days", "7", "--include-children"])!;
        Assert.True(changes.IncludeChildren);
        var path = Cli.Parse(["net-path", VmId, "example.com", "--subscription", Id, "--port", "8443", "--via-proxy", "yes"])!;
        Assert.Equal((8443, ProxyMode.Yes), (path.Port, path.ViaProxy));
    }

    [Theory]
    [InlineData("whoami --timeout 0")]
    [InlineData("whoami --timeout 25h")]
    [InlineData("whoami --json --json")]
    [InlineData("whoami --parallel 2")]
    [InlineData("whoami --auth cli")]
    [InlineData("whoami")]
    [InlineData($"whoami --auth sp --subscription {Id}")]
    [InlineData("arg Resources --subs all,bad")]
    [InlineData("runcmd vm, --ps hostname")]
    [InlineData("runcmd vm --ps hostname --sh hostname")]
    [InlineData("runcmd vm --ps hostname --parallel 33")]
    [InlineData("runcmd vm --ps hostname --managed --managed")]
    [InlineData("runcmd vm --ps hostname --managed=false")]
    [InlineData("vm-status vm --managed")]
    [InlineData("vm-status vm --full")]
    [InlineData("runcmd vm --ps hostname --full --full")]
    [InlineData("runcmd vm --ps hostname --full-max-chunks 10")]
    [InlineData("runcmd vm --ps hostname --full --full-max-chunks 0")]
    [InlineData("runcmd vm --ps hostname --full --full-max-chunks -1")]
    [InlineData("vm-status /subscriptions/not-a-vm")]
    [InlineData("kql table --workspace 00000000-0000-0000-0000-000000000000")]
    [InlineData($"kql table --workspace {Id} --since 2h --from 2026-12-06T09:00Z --to 2026-12-06T10:00Z")]
    [InlineData($"kql table --workspace {Id} --from 2026-12-06T09:00 --to 2026-12-06T10:00Z")]
    [InlineData($"kql table --workspace {Id} --tz Not/A_TimeZone")]
    [InlineData("fw-deny --fqdn *.example.com")]
    [InlineData("fw-deny --source example.com")]
    [InlineData("fw-deny --dst 2001:db8:1::9 --fqdn example.com")]
    [InlineData("fw-deny --dst example.com")]
    [InlineData("fw-deny --port 0")]
    [InlineData("fw-deny --src 2001:db8::1 --source 2001:db8::1")]
    [InlineData("changes policy --dst 2001:db8:1::9")]
    [InlineData("changes policy --days 91")]
    [InlineData("net-path vm example.com --port 65536")]
    public void RejectsInvalidArguments(string args) => Assert.Throws<UsageException>(() => Cli.Parse(args.Split(' ')));
}
