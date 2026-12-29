namespace AzOps.Tests;

// The cases of the fourth review of the network checks: the counts of load balancer and application gateway
// references of an IP configuration. The query gives 0 when the IP configuration has no such field, the length when
// the field is a list, and null when the field is there and is not a list. A count that is null, or that did not come
// back at all, is not 0: the front end is not known. All data is synthetic.
public class SecurityNetworkReview4Tests
{
    private const string FrontField = "load balancer and application gateway references of an IP configuration";

    private static Dictionary<string, object?>[] Rules(params Dictionary<string, object?>[] rules) => rules;

    private static Net.Scene With(Net.Scene scene, Net.Ip ip, params string[] absent)
    {
        var nsg = scene.Nics[0].Contains("nsg-nic", StringComparison.Ordinal) ? Net.NicNsg : null;
        scene.Nics.Clear();
        scene.Nics.AddRange(Net.NicRows(Net.Nic(1), false, nsg, ip).Select(row => Net.With(row, [.. absent.Select(a => (a, Cfg.Absent))])));
        return scene;
    }

    [Theory]
    [InlineData("loadBalancerPoolCount")]
    [InlineData("inboundNatRuleCount")]
    [InlineData("gatewayPoolCount")]
    public void ACountOfFrontEndReferencesThatIsNullOrDidNotComeBackIsNotZero(string field)
    {
        Net.Ip Null() => field switch
        {
            "loadBalancerPoolCount" => new Net.Ip(Pools: Net.NullCount), "inboundNatRuleCount" => new Net.Ip(NatRules: Net.NullCount), _ => new Net.Ip(GatewayPools: Net.NullCount)
        };
        // The query gave null: the field is there and is not a list. And the column did not come back at all.
        foreach (var scene in new[] { With(Net.Vm(publicIp: false), Null()), With(Net.Vm(publicIp: false), new Net.Ip(), field) })
        {
            var report = scene.Report();
            foreach (var rule in new[] { "V1", "V2" })
            {
                Assert.Equal("NotChecked:FieldUnknown", Net.Where(report, rule));
                Assert.Contains(Net.Fields(report, rule), f => f.Field == FrontField);
                Assert.DoesNotContain(report.CheckedNoneFound, n => n.Rule?.Id == rule);
            }
            Assert.Equal(2, report.SettingsNotChecked);
            // The check of IP forwarding does not depend on it.
            Assert.Equal("NoHit", Net.Where(report, "V4"));
        }
    }

    [Fact]
    public void ACountOfZeroIsNoFrontEndAndTheCheckIsWhole()
    {
        var report = With(Net.Vm(publicIp: false), new Net.Ip(Pools: 0, NatRules: 0, GatewayPools: 0)).Report();
        Assert.Equal(("NoHit", "NoHit"), (Net.Where(report, "V1"), Net.Where(report, "V2")));
        Assert.Equal(0, report.SettingsNotChecked);
    }

    [Fact]
    public void AFrontEndThatIsNotKnownIsSaidBesideWhatTheNsgRowsSay()
    {
        // The NSG was read and denies: the line about the NSG stays, and the check is under "not checked" because the front end is not known.
        var deny = With(Net.Vm(nic: Rules(Net.DenyAll(100))), new Net.Ip(PublicIp: Net.Pip(1), Pools: Net.NullCount)).Report();
        Assert.Equal("NotChecked:FieldUnknown", Net.Where(deny, "V2"));
        Assert.StartsWith("NSG settings show no allow for any Internet source", Net.Line(deny, "V2", "every TCP port"));
        Assert.Contains(Net.Fields(deny, "V2"), f => f.Field == FrontField);
        // The NSG allows: the hit stays, and the same check is also under "not checked".
        var allow = With(Net.Vm(nic: Rules(Net.Allow("*", name: "open"))), new Net.Ip(PublicIp: Net.Pip(1), Pools: Net.NullCount)).Report();
        Assert.Contains(allow.Findings, f => f.Rule?.Id == "V2" && f.Evidence[0].Kind == EvidenceKind.SettingHit && f.Evidence[0].Gap == NotCheckedWhy.FieldUnknown);
        Assert.Contains(allow.NotChecked, n => n.Rule?.Id == "V2" && n.Why == NotCheckedWhy.FieldUnknown);
    }

    [Fact]
    public void TheQueryGivesZeroOnlyWhenTheFieldIsNotThere()
    {
        var query = string.Join(' ', Kql.Load("check-sec-network-nics", ("ids", "'x'")).Text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        foreach (var (column, field) in new[]
        {
            ("loadBalancerPoolCount", "loadBalancerBackendAddressPools"), ("inboundNatRuleCount", "loadBalancerInboundNatRules"), ("gatewayPoolCount", "applicationGatewayBackendAddressPools")
        })
            // No field: 0. A list: its length. Anything else: array_length gives null, and azops reads that as not known.
            Assert.Contains($"{column} = iff(isnull(item.properties.{field}), 0, array_length(item.properties.{field}))", query);
    }
}
