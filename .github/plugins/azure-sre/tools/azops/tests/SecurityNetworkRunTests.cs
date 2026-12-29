using System.Net;
using System.Text.Json;

namespace AzOps.Tests;

/// <summary>The network checks of a machine through the whole command: what is sent, in which order, and what is printed.</summary>
public class SecurityNetworkRunTests
{
    private static SecAzure Azure(Net.Scene scene, Func<string, int, HttpResponseMessage?>? instead = null) => new()
    {
        NetworkOn = (source, _, n) => instead?.Invoke(source, n) ?? source switch
        {
            "config" => Sec.Graph(scene.Own), "nics" => Sec.Graph(scene.Nics), _ => Sec.Graph(n == 1 ? scene.Related : scene.SubnetNsgs)
        }
    };

    private static string[] Security(RunOutput run) => [.. run.Requests.Select(SecAzure.Source).Where(SecAzure.IsSecurity)];
    // The output has the line ending of the machine it was written on, so it is read with one kind of line ending.
    private static string Text(RunOutput run) => run.Out.ReplaceLineEndings("\n");
    private static int SecurityAt(string text)
    {
        var at = text.IndexOf("\nSecurity\n", StringComparison.Ordinal);
        Assert.True(at >= 0, "The report has no Security section.");
        return at;
    }
    private static string Section(RunOutput run) => Text(run)[SecurityAt(Text(run))..];
    private static string State(RunOutput run, string source) => SecAzure.SourceOf(run, source).GetProperty("state").GetString()!;
    private static JsonElement Finding(RunOutput run, string rule) => run.Json().GetProperty("security").GetProperty("findings").EnumerateArray()
        .Single(f => f.TryGetProperty("rule", out var r) && r.GetProperty("id").GetString() == rule);

    [Fact]
    public async Task AMachineWithAnAllowingRuleSendsFourNetworkRequestsInOrderAndListsTheRule()
    {
        var scene = Net.Vm(subnet: [Net.Allow()]);
        var azure = Azure(scene);
        var run = await azure.RunAsync();
        // Five reads of every type, then the machine's row, its network interfaces, what they name, and the NSGs of the subnets.
        Assert.Equal(9, Security(run).Length);
        Assert.Equal(["config", "nics", "related", "related"], Security(run).Where(s => s is "config" or "nics" or "related"));
        // Each step is sent after the reply of the step before it.
        var events = azure.Events.Where(e => e.Source is "config" or "nics" or "related").ToArray();
        Assert.Equal([("config", "sent"), ("config", "replied"), ("nics", "sent"), ("nics", "replied"), ("related", "sent"), ("related", "replied"), ("related", "sent"), ("related", "replied")], events);
        // Every one is a Resource Graph query: no GET of a network resource and no POST action on one.
        Assert.All(run.Requests.Where(r => SecAzure.Source(r) is "config" or "nics" or "related"), r =>
            Assert.Equal(("POST", "/providers/Microsoft.ResourceGraph/resources"), (r.Method, r.Path)));
        Assert.DoesNotContain(run.Requests, r => r.Path.Contains("/Microsoft.Network/", StringComparison.OrdinalIgnoreCase) || r.Path.Contains("effective", StringComparison.OrdinalIgnoreCase));

        var text = Section(run);
        Assert.Contains("Setting check V1 \"Management ports should be closed on your virtual machines\" [Medium]", text);
        Assert.Contains("TCP 3389 = NSG settings allow any Internet source (subnet NSG: rule \"allow-example\"; network interface: no NSG)", text);
        Assert.Contains("- Network interfaces (Resource Graph): Complete, 1 row in 1 page.", text);
        Assert.Contains("- NSGs of the subnets (Resource Graph): Complete, 1 row in 1 page.", text);
        Assert.Contains("The NSG lines say what the NSG settings allow, never whether a connection can be made: NotRead.", text);
        // The words the report never uses for this, and the address it compared.
        Assert.DoesNotMatch("(?i)reachable|can be reached|exposed to the internet|is secure|is safe|is closed to", text);
        Assert.DoesNotContain("10.0.0.4", run.Out);

        var json = await Azure(scene).RunAsync(json: true);
        Assert.Equal(("Complete", "Complete", "Complete", "Complete"), (State(json, "ResourceSettings"), State(json, "NetworkInterfaces"), State(json, "NetworkRelated"), State(json, "SubnetNsgs")));
        Assert.Equal(("NeedsConfirmation", "Medium", true), (Finding(json, "V1").GetProperty("class").GetString(), Finding(json, "V1").GetProperty("severity").GetString(), Finding(json, "V1").GetProperty("settingHit").GetBoolean()));
        Assert.Contains(json.Json().GetProperty("security").GetProperty("notChecked").EnumerateArray(), n => n.GetProperty("what").GetString() == "NetworkPathsNotRead");
        Assert.DoesNotContain("10.0.0.4", json.Out);
    }

    [Fact]
    public async Task TheHealthReportIsTheSameWhateverTheNetworkChecksRead()
    {
        static string Health(RunOutput run) => Text(run)[..SecurityAt(Text(run))];
        var none = await new SecAzure().RunAsync();
        var hit = await Azure(Net.Vm(subnet: [Net.Allow()])).RunAsync();
        var failed = await Azure(Net.Vm(), (source, _) => source == "nics" ? RecordingHandler.Error(HttpStatusCode.InternalServerError, "InternalServerError") : null).RunAsync();
        // Only the line that counts the security items differs.
        static string Same(string health) => string.Join("\n", health.Split('\n').Where(l => !l.StartsWith("  Security, a separate part:", StringComparison.Ordinal)));
        Assert.Equal(Same(Health(none)), Same(Health(hit)));
        Assert.Equal(Same(Health(none)), Same(Health(failed)));
        Assert.Equal((0, 0, 0), (none.Exit, hit.Exit, failed.Exit));
        Assert.All(new[] { none, hit, failed }, r => Assert.StartsWith("azops check | Complete", r.Out));
    }

    [Fact]
    public async Task AMachineWithoutAPublicAddressStopsAfterTheVirtualNetworkAndSaysTheCountIsZero()
    {
        var run = await Azure(Net.Vm(publicIp: false)).RunAsync();
        Assert.Equal(["config", "nics", "related"], Security(run).Where(s => s is "config" or "nics" or "related"));
        Assert.Contains("- Check V1 \"Management ports should be closed on your virtual machines\" found nothing to flag in the setting read this time", Section(run));
        Assert.Contains("IP configurations with a public IP attached directly (count) = 0", Section(run));
    }

    [Fact]
    public async Task WhenTheNetworkInterfacesCanNotBeReadNoLineSaysNoneAndTheFirstLineCountsTheChecks()
    {
        var azure = Azure(Net.Vm(subnet: [Net.DenyAll()]), (source, _) => source == "nics" ? RecordingHandler.Error(HttpStatusCode.Forbidden, "AuthorizationFailed") : null);
        var run = await azure.RunAsync();
        // The chain ends at the step that failed: nothing is asked for that it would have named.
        Assert.Equal(["config", "nics"], Security(run).Where(s => s is "config" or "nics" or "related"));
        var text = Section(run);
        Assert.Contains("  Security: Partial (1 source denied; 5 sources returned no data; 3 setting checks not checked)", text);
        Assert.Contains("- Network interfaces (Resource Graph): Denied", text);
        Assert.DoesNotContain("found nothing to flag", text);
        Assert.DoesNotContain("show no allow", text);
        Assert.DoesNotContain("attached directly (count) = 0", text);
        Assert.DoesNotContain("enableIPForwarding = true (count) = 0", text);

        var json = await Azure(Net.Vm(subnet: [Net.DenyAll()]), (source, _) => source == "nics" ? RecordingHandler.Error(HttpStatusCode.Forbidden, "AuthorizationFailed") : null).RunAsync(json: true);
        Assert.Equal(3, json.Json().GetProperty("security").GetProperty("settingsNotChecked").GetInt32());
        Assert.Equal("Denied", State(json, "NetworkInterfaces"));
        Assert.Equal(0, json.Json().GetProperty("security").GetProperty("checkedNoneFound").EnumerateArray().Count(n => n.TryGetProperty("rule", out _)));
    }

    [Fact]
    public async Task AnNsgThatLeavesItToTheDefaultRulesIsCountedOnTheFirstLineAsNotCheckedAndIsNoItem()
    {
        var scene = Net.Vm(subnet: [Net.Rule("dns", 300, "Allow", port: "53", protocol: "Udp")]);
        var run = await Azure(scene).RunAsync();
        var text = Section(run);
        Assert.Contains("  Security: Complete (reads finished; 5 sources returned no data; 2 setting checks not checked)", text);
        Assert.DoesNotContain("Setting check V", text);
        Assert.Contains("- Setting V1 \"Management ports should be closed on your virtual machines\": NotDecided (", text);
        Assert.Contains("its default rules decide; the default rule AllowVnetInBound uses the VirtualNetwork tag, whose range depends on routes, and azops does not read routes", text);
        Assert.Contains("or use Network Watcher > IP flow verify with a source address on the Internet.", text);
        Assert.DoesNotContain("show no allow", text);
        // The line of the conclusion counts no item for it.
        Assert.Contains("Security, a separate part: confirmed risk items 0; items that need confirmation 0; setting checks not checked 2;", run.Out);

        var json = (await Azure(scene).RunAsync(json: true)).Json().GetProperty("security");
        Assert.Equal(("Complete", 2), (json.GetProperty("status").GetString(), json.GetProperty("settingsNotChecked").GetInt32()));
        Assert.Equal(0, json.GetProperty("findings").GetArrayLength());
        Assert.Equal(["V1", "V2"], json.GetProperty("notChecked").EnumerateArray().Where(n => n.GetProperty("why").GetString() == "NotDecided").Select(n => n.GetProperty("rule").GetProperty("id").GetString()));
    }

    [Fact]
    public async Task ANetworkStepIsSentTwiceAtMostAndAThrottledStepEndsTheChain()
    {
        var azure = Azure(Net.Vm(subnet: [Net.Allow()]), (source, _) => source == "related" ? RecordingHandler.Error((HttpStatusCode)429, "TooManyRequests") : null);
        var run = await azure.RunAsync(json: true, clock: new TestClock(Sec.Now));
        Assert.Equal((1, 1, 2), (SecAzure.Sent(run, "config"), SecAzure.Sent(run, "nics"), SecAzure.Sent(run, "related")));
        Assert.Equal("Failed", State(run, "NetworkRelated"));
        Assert.Equal("Partial", run.Json().GetProperty("security").GetProperty("status").GetString());
        Assert.DoesNotContain(run.Json().GetProperty("security").GetProperty("findings").EnumerateArray(), f => f.TryGetProperty("rule", out var r) && r.GetProperty("id").GetString() is "V1" or "V2");
    }
}
