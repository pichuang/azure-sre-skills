using System.Net;
using System.Text.Json;

namespace AzOps.Tests;

// Cases from the second review of the security part of check. Every value here is synthetic.
public class SecurityReviewRound2Tests
{
    private static string State(RunOutput run, string source) => SecAzure.SourceOf(run, source).GetProperty("state").GetString()!;
    private static string Status(RunOutput run) => run.Json().GetProperty("security").GetProperty("status").GetString()!;

    // ---- 1. Base64 that holds "/" ----

    private const string Letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    private static string RandomLetters(Random random, int length) => string.Concat(Enumerable.Range(0, length).Select(_ => Letters[random.Next(Letters.Length)]));

    private static void AssertMasked(string value)
    {
        Assert.True(SafeText.From($"Example {value} after").Value == "Example [masked] after", $"{value} -> {SafeText.From($"Example {value} after").Value}");
        Assert.True(SafeText.From(value).Value == "[masked]", value);
    }

    [Fact]
    public void R1_Base64WithPaddingIsMaskedWhereverItsSlashesAre()
    {
        var random = new Random(20260115);
        var cases = 0;
        // Whole Base64 with padding: 32 to 88 characters, one or two "=", no digit, a "/" at every position in turn, then two and three of them.
        foreach (var length in new[] { 32, 36, 40, 44, 48, 52, 64, 88 })
            foreach (var padding in new[] { 1, 2 })
            {
                var body = RandomLetters(random, length - padding);
                for (var at = 0; at < body.Length; at++)
                {
                    var one = body[..at] + "/" + body[(at + 1)..];
                    AssertMasked(one + new string('=', padding));
                    var two = one.ToCharArray();
                    two[(at + 7) % body.Length] = '/';
                    two[(at + 19) % body.Length] = '/';
                    AssertMasked(new string(two) + new string('=', padding));
                    cases += 2;
                }
            }
        // The shape the review used: 44 characters, "/" in it, "==" at the end, 31 bytes when decoded.
        var review = "AbCd/EfGh/IjKl/MnOp/QrSt/UvWx/YzAb/CdEf/Gh==";
        Assert.Equal((44, 31), (review.Length, Convert.FromBase64String(review).Length));
        AssertMasked(review);
        // Pieces that look like words do not save a value that has padding.
        AssertMasked("managedClusters/agentPools/virtualMachines/abcd=");
        AssertMasked("resourceGroups/providers/subscriptions/abcdefgh=");
        Assert.True(cases > 1000);
    }

    [Fact]
    public void R1_Base64OfRandomBytesIsMaskedWithAndWithoutPadding()
    {
        var random = new Random(7);
        var withSlash = 0;
        for (var bytes = 24; bytes <= 66; bytes++)
            for (var i = 0; i < 40; i++)
            {
                var data = new byte[bytes];
                random.NextBytes(data);
                var text = Convert.ToBase64String(data);
                if (text.Contains('/'))
                    withSlash++;
                AssertMasked(text);
                AssertMasked(text.TrimEnd('='));
            }
        Assert.True(withSlash > 500);
    }

    [Fact]
    public void R1_WithoutPaddingAValueWithSlashesIsKeptOnlyWhenItIsAnAzureTypeOrPath()
    {
        var random = new Random(11);
        // No padding, no digit, slashes at many positions: pieces of random letters are not words, so the value is masked.
        foreach (var length in new[] { 32, 40, 44, 48, 64, 86 })
            for (var at = 1; at < length - 1; at++)
            {
                var body = RandomLetters(random, length).ToCharArray();
                body[at] = '/';
                body[(at * 3 + 5) % length] = '/';
                AssertMasked(new string(body));
            }
        // Pieces that do look like words are still masked when nothing says it is an Azure type or path: the line is drawn on the careful side.
        AssertMasked("inbound/outbound/internal/external/traffic");
        AssertMasked("abcdEFGH/ijklMNOP/qrstUVWX/yzabCDEF/ghijKLMN");
        AssertMasked("alpha/bravo/charlie/delta/echo/foxtrot/golf");
        // A marker does not save a value whose other pieces are not words.
        AssertMasked("providers/aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeF");
        AssertMasked("resourceGroups/QwErTyUiOpAsDfGhJkLzXcVbNm/providers");
        Assert.Equal("Microsoft.[masked]", SafeText.From("Microsoft.aBcDeFgHiJ/kLmNoPqRsTuVwXyZ/aBcDeFgHiJkLmN").Value);
    }

    [Theory]
    [InlineData("Microsoft.ContainerService/managedClusters/agentPools")]
    [InlineData("Microsoft.Network/networkSecurityGroups/securityRules")]
    [InlineData("Microsoft.Network/applicationGateways/privateEndpointConnections")]
    [InlineData("Microsoft.Compute/virtualMachineScaleSets/virtualMachines/networkInterfaces")]
    [InlineData("Microsoft.Network/publicIPAddresses/providers/diagnosticSettings")]
    [InlineData("Microsoft.Network/privateDnsZones/virtualNetworkLinks")]
    [InlineData("Microsoft.Sql/servers/databases/transparentDataEncryption")]
    [InlineData("microsoft.operationalinsights/workspaces/savedsearches/results")]
    [InlineData("/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-app-01")]
    [InlineData("/resourceGroups/rg-prod-01/providers/Microsoft.Storage/storageAccounts/stexample001")]
    [InlineData("/resourceGroups/rg_example_02/providers/Microsoft.KeyVault/vaults/kv-example-01")]
    [InlineData("/providers/Microsoft.Management/managementGroups/mg-example")]
    [InlineData("Audit resources of type Microsoft.Network/networkWatchers/flowLogs in each region")]
    public async Task R1_AnAzureResourceTypeOrPathStaysReadable(string name)
    {
        Assert.Equal(name, SafeText.From(name).Value);
        var azure = new SecAzure { On = (source, _, _) => source == "assessments" ? Sec.Graph([Sec.Assessment("k1", name)]) : null };
        foreach (var json in new[] { false, true })
            Assert.Contains(name, (await azure.RunAsync(json)).Out);
    }

    [Fact]
    public void R1_AResourceIdKeepsItsPathAndLosesOnlyTheSubscriptionId()
    {
        Assert.Equal("/subscriptions/[masked]/resourceGroups/rg-example-01/providers/Microsoft.Network/networkSecurityGroups/nsg-web-01",
            SafeText.From($"/subscriptions/{Azops.Sub}/resourceGroups/rg-example-01/providers/Microsoft.Network/networkSecurityGroups/nsg-web-01").Value);
    }

    [Theory]
    [InlineData("AbCdEfGh/IjKlMnOpQrStUvWx/YzAbCdEfGhIjKlMnOp==", "IjKlMnOpQrSt")]
    [InlineData("AbCdEfGh/IjKlMnOpQrStUvWx/YzAbCdEfGhIjKlMnOpQr", "IjKlMnOpQrSt")]
    [InlineData("abcd/EFGH/ijkl/MNOP/qrst/UVWX/yzab/CDEF/ghij/KL==", "ijkl/MNOP")]
    public async Task R1_Base64WithSlashesIsMaskedInTheTextAndTheJson(string secret, string fragment)
    {
        var name = $"Example before {secret} after";
        foreach (var json in new[] { false, true })
        {
            var azure = new SecAzure
            {
                On = (source, _, _) => source switch
                {
                    "assessments" => Sec.Graph([Sec.Assessment("k1", name)]),
                    "alerts" => Sec.Graph([Sec.Alert("/alerts/1", name)]),
                    "policy" => Sec.Graph([Sec.Policy(assignmentName: name, definitionName: "example-definition " + secret)]),
                    _ => null
                }
            };
            var run = await azure.RunAsync(json);
            Assert.DoesNotContain(fragment, run.Out + run.Error);
            Assert.Contains("Example before [masked] after", run.Out);
        }
    }

    // ---- 2. The request limit: a reply moves to the new period first ----

    private sealed class GateClock
    {
        public TimeSpan Now { get; private set; } = TimeSpan.FromMinutes(1);
        public int Waits { get; private set; }
        public void Pass(TimeSpan time) => Now += time;
        public Task Delay(TimeSpan time, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            Waits++;
            Now += time;
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task R2_AReplyFromThePeriodThatHasEndedCanNotPutOffTheNextRequest()
    {
        var clock = new GateClock();
        var start = clock.Now;
        var gate = new SecurityGate(3, start + TimeSpan.FromSeconds(5), () => clock.Now, clock.Delay);
        var old = await gate.EnterAsync(CancellationToken.None);
        Assert.Equal(0, gate.Available);
        // The reset time passes and no request comes to the gate. At second 6 the old reply arrives: nothing left, full again in 45 seconds.
        clock.Pass(TimeSpan.FromSeconds(6));
        gate.Exit(old, 0, TimeSpan.FromSeconds(45));
        // It belongs to the period that has ended. The new period keeps its one request, and no reset time is taken from the old reply.
        Assert.Equal((1, 0, (TimeSpan?)null), (gate.Available, gate.InFlight, gate.ResetAt));
        var next = await gate.EnterAsync(CancellationToken.None);
        Assert.Equal((0, start + TimeSpan.FromSeconds(6)), (clock.Waits, clock.Now));
        // The reply of the request that asked sets the number and the reset time of the new period.
        gate.Exit(next, 9, TimeSpan.FromSeconds(5));
        Assert.Equal((9, (TimeSpan?)(clock.Now + TimeSpan.FromSeconds(5))), (gate.Available, gate.ResetAt));
    }

    [Fact]
    public async Task R2_AnOldReplyWithoutAHeaderIsHandledAfterTheMoveToTheNewPeriodToo()
    {
        var clock = new GateClock();
        var gate = new SecurityGate(3, clock.Now + TimeSpan.FromSeconds(5), () => clock.Now, clock.Delay);
        var old = await gate.EnterAsync(CancellationToken.None);
        var window = gate.Window;
        clock.Pass(TimeSpan.FromSeconds(6));
        gate.Exit(old, null, null);
        Assert.Equal((window + 1, 1, 0), (gate.Window, gate.Available, gate.InFlight));
    }

    [Fact]
    public async Task R2_InAnyOrderTheNumberIsNeverNegativeAnOldReplyChangesNothingAndTheNextRequestAlwaysGoes()
    {
        for (var seed = 1; seed <= 300; seed++)
        {
            var random = new Random(seed);
            var clock = new GateClock();
            int? first = random.Next(4) == 0 ? null : random.Next(0, 8);
            var gate = new SecurityGate(first, first is null || random.Next(3) == 0 ? null : clock.Now + TimeSpan.FromSeconds(random.Next(1, 8)), () => clock.Now, clock.Delay);
            var flying = new List<SecurityGate.Ticket>();
            var waiting = new List<Task<SecurityGate.Ticket>>();
            void Check(string what)
            {
                var (available, inFlight) = (gate.Available, gate.InFlight);
                Assert.True(available >= 0 && inFlight >= 0, $"seed {seed}: {what}: available {available}, in flight {inFlight}");
                // A request that waited may have got through and not been collected yet.
                Assert.True(inFlight >= flying.Count && inFlight <= flying.Count + waiting.Count, $"seed {seed}: {what}: in flight {inFlight}, known {flying.Count}, waiting {waiting.Count}");
            }
            void Collect()
            {
                foreach (var done in waiting.Where(w => w.IsCompletedSuccessfully).ToArray())
                {
                    waiting.Remove(done);
                    flying.Add(done.Result);
                }
            }
            for (var step = 0; step < 60; step++)
            {
                switch (random.Next(5))
                {
                    case 0 or 1:
                        // A request comes to the gate. In these steps it comes only when it needs no reply to get through:
                        // then it goes at once or after a wait for the reset time, which this clock ends at once, so
                        // every step runs on this thread and the order is the one the seed gives. Requests that wait
                        // for a reply are in the end part below.
                        if (gate.Available == 0 && gate.ResetAt is null && gate.InFlight > 0)
                            break;
                        var entered = gate.EnterAsync(CancellationToken.None);
                        Assert.True(entered.IsCompletedSuccessfully, $"seed {seed} step {step}: a request waited though no reply was needed");
                        flying.Add(await entered);
                        break;
                    case 2 or 3 when flying.Count > 0:
                        var flight = flying[random.Next(flying.Count)];
                        flying.Remove(flight);
                        // Half of the time the clock moves just before the reply and nothing reads the gate in between,
                        // so the reply itself is what finds that the period has ended.
                        var before = (gate.Window, gate.Available, gate.ResetAt);
                        if (random.Next(2) == 0)
                            clock.Pass(TimeSpan.FromSeconds(random.Next(0, 9)));
                        var ended = before.ResetAt is { } at && clock.Now >= at;
                        int? left = random.Next(3) == 0 ? null : random.Next(0, 16);
                        TimeSpan? after = left is null || random.Next(4) == 0 ? null : TimeSpan.FromSeconds(random.Next(1, 60));
                        gate.Exit(flight, left, after);
                        var now = (gate.Window, gate.Available, gate.ResetAt);
                        if (ended)
                            // The period ended before the reply came: the gate is in the next one, with one request to go and
                            // no reset time, whatever the old reply said.
                            Assert.True(now == (before.Window + 1, Math.Max(before.Available, 1), (TimeSpan?)null),
                                $"seed {seed} step {step}: an old reply changed the new period: {before} -> {now}, reply {left}/{after}");
                        else if (flight.Window != before.Window)
                            // A reply to a request of a period that ended earlier changes neither the number nor the reset time.
                            Assert.True(before == now, $"seed {seed} step {step}: an old reply changed the gate: {before} -> {now}");
                        else if (left is { } reported)
                            // In the same period a header never raises the number above what it reports or what it was.
                            Assert.True(now.Available <= Math.Max(before.Available, reported) && now.Window == before.Window, $"seed {seed} step {step}");
                        else
                            // No header: at most the one place comes back, and only while no quota is known.
                            Assert.True(now.Available <= before.Available + 1 && now.ResetAt == before.ResetAt, $"seed {seed} step {step}");
                        break;
                    default:
                        clock.Pass(TimeSpan.FromSeconds(random.Next(0, 7)));
                        break;
                }
                Check($"step {step}");
            }
            // Three more requests, which may have to wait for a reply.
            for (var i = 0; i < 3; i++)
                waiting.Add(gate.EnterAsync(CancellationToken.None));
            Collect();
            // The end: every reply comes back, without a header. Then every request that waits gets through, each after a wait that ends.
            for (var round = 0; round < 500 && (waiting.Count > 0 || flying.Count > 0); round++)
            {
                foreach (var flight in flying.ToArray())
                {
                    flying.Remove(flight);
                    gate.Exit(flight, null, null);
                }
                for (var i = 0; i < 20 && waiting.Count > 0 && !waiting.Any(w => w.IsCompleted); i++)
                    await Task.Delay(1);
                Collect();
                Check($"end {round}");
            }
            Assert.True(waiting.Count == 0 && flying.Count == 0, $"seed {seed}: {waiting.Count} request(s) never got through");
            // And one more request always goes, after one wait at most per period.
            var waits = clock.Waits;
            var last = await gate.EnterAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(10));
            Assert.True(clock.Waits - waits <= 1, $"seed {seed}: {clock.Waits - waits} waits");
            gate.Exit(last, null, null);
            Assert.Equal((0, true), (gate.InFlight, gate.Available >= 0));
        }
    }

    // ---- 3. A display name is used only when the reply is the definition that was asked for ----

    private static string MaskedName(int n) => $"00000000-0000-0000-0000-{n:000000000000}";
    private static string DefinitionId(int n) => $"/providers/microsoft.authorization/policydefinitions/{MaskedName(n)}";

    private static SecAzure TwoMasked(Func<Recorded, string> reply) => new()
    {
        On = (source, r, _) => source switch
        {
            "policy" => Sec.Graph(Enumerable.Range(1, 2).Select(i => Sec.Policy(assignment: $"/assignments/a{i}", definition: DefinitionId(i),
                at: $"2026-01-14T00:{60 - i:00}:00Z", assignmentName: $"example-assignment-{i}", definitionName: MaskedName(i)))),
            "definition" => RecordingHandler.Ok(reply(r)),
            _ => null
        }
    };

    private const string DefinitionType = "Microsoft.Authorization/policyDefinitions";

    public static readonly TheoryData<string, string> WrongReplies = new()
    {
        { "another definition", $$"""{"id":"/providers/Microsoft.Authorization/policyDefinitions/00000000-0000-0000-0000-000000000099","type":"{{DefinitionType}}","properties":{"displayName":"Name of another definition"} }""" },
        { "no id", $$"""{"type":"{{DefinitionType}}","properties":{"displayName":"Name of another definition"} }""" },
        { "the id is not text", $$"""{"id":7,"type":"{{DefinitionType}}","properties":{"displayName":"Name of another definition"} }""" },
        { "the id has more after the name", $$"""{"id":"{ID}/versions/1.0.0","type":"{{DefinitionType}}","properties":{"displayName":"Name of another definition"} }""" },
        { "the id is of another scope", $$"""{"id":"/subscriptions/00000000-0000-0000-0000-000000000001{ID}","type":"{{DefinitionType}}","properties":{"displayName":"Name of another definition"} }""" },
        { "another type", """{"id":"{ID}","type":"Microsoft.Authorization/policySetDefinitions","properties":{"displayName":"Name of another definition"} }""" },
        { "no type", """{"id":"{ID}","properties":{"displayName":"Name of another definition"} }""" },
        { "the type is not text", """{"id":"{ID}","type":["Microsoft.Authorization/policyDefinitions"],"properties":{"displayName":"Name of another definition"} }""" },
        { "the name is a number", $$"""{"id":"{ID}","type":"{{DefinitionType}}","properties":{"displayName":12345} }""" },
        { "the name is an object", $$"""{"id":"{ID}","type":"{{DefinitionType}}","properties":{"displayName":{"value":"Name of another definition"} } }""" },
        { "the name is empty", $$"""{"id":"{ID}","type":"{{DefinitionType}}","properties":{"displayName":"  "} }""" },
        { "the properties are not an object", $$"""{"id":"{ID}","type":"{{DefinitionType}}","properties":"Name of another definition"}""" },
        { "a list", $$"""{"value":[{"id":"{ID}","type":"{{DefinitionType}}","properties":{"displayName":"Name of another definition"} }]}""" },
    };

    [Theory]
    [MemberData(nameof(WrongReplies))]
    public async Task R3_AReplyThatIsNotTheDefinitionAskedForGivesNoName(string what, string body)
    {
        var azure = TwoMasked(r => body.Replace("{ID}", r.Path, StringComparison.Ordinal));
        var run = await azure.RunAsync(json: true);
        Assert.True(Status(run) == "Complete" && State(run, "PolicyStates") == "Complete", what);
        var findings = run.Json().GetProperty("security").GetProperty("findings").EnumerateArray().ToArray();
        Assert.Equal(2, findings.Length);
        Assert.All(findings, f => Assert.Equal(("[masked]", "Masked"), (f.GetProperty("name").GetString(), f.GetProperty("nameSource").GetString())));
        Assert.DoesNotContain("another definition", run.Out);
        var text = await azure.RunAsync();
        Assert.DoesNotContain("another definition", text.Out);
        Assert.Contains("It is item 1 of this report.", text.Out);
        Assert.Contains("It is item 2 of this report.", text.Out);
    }

    [Fact]
    public async Task R3_TheIdIsComparedWithoutCaseAndTheReplyOfOneDefinitionNeverNamesAnother()
    {
        // The service answers with its own spelling of the ID and the type.
        var same = TwoMasked(r => JsonSerializer.Serialize(new
        {
            id = r.Path.Replace("microsoft.authorization/policydefinitions", "Microsoft.Authorization/policyDefinitions", StringComparison.Ordinal).ToUpperInvariant()
                .Replace("/PROVIDERS/MICROSOFT.AUTHORIZATION/POLICYDEFINITIONS/", "/providers/Microsoft.Authorization/policyDefinitions/", StringComparison.Ordinal),
            type = "microsoft.authorization/POLICYDEFINITIONS", name = "ignored", properties = new { displayName = "Name " + r.Path[^2..] }
        }));
        var run = await same.RunAsync(json: true);
        Assert.Equal(["Name 01", "Name 02"], run.Json().GetProperty("security").GetProperty("findings").EnumerateArray().Select(f => f.GetProperty("name").GetString()));

        // The replies are swapped: each is a valid definition, and neither is the one that was asked for.
        var swapped = TwoMasked(r => JsonSerializer.Serialize(new
        {
            id = r.Path.EndsWith("1", StringComparison.Ordinal) ? DefinitionId(2) : DefinitionId(1), type = DefinitionType, properties = new { displayName = "Swapped name" }
        }));
        var second = await swapped.RunAsync(json: true);
        Assert.All(second.Json().GetProperty("security").GetProperty("findings").EnumerateArray(), f => Assert.Equal("Masked", f.GetProperty("nameSource").GetString()));
        Assert.DoesNotContain("Swapped name", second.Out);
        Assert.Equal("Complete", State(second, "PolicyStates"));
    }

    [Fact]
    public async Task R3_ARoleAssignmentWhoseScopeIsNotThisResourceOrAboveItIsInNoNumberOfWhatApplies()
    {
        var other = "00000000-0000-0000-0000-0000000000ee";
        var azure = new SecAzure
        {
            On = (source, _, _) => source != "roles" ? null : Sec.List([
                Sec.Role(1, "/"), Sec.Role(2, "/providers/Microsoft.Management/managementGroups/mg-example"),
                Sec.Role(3, $"/subscriptions/{Azops.Sub}"), Sec.Role(4, $"/SUBSCRIPTIONS/{Azops.Sub.ToUpperInvariant()}/resourcegroups/RG-EXAMPLE"), Sec.Role(5, Sec.Vm),
                // Not at or above this resource: another subscription, another resource group, another resource, a child of the resource, a longer name.
                Sec.Role(6, $"/subscriptions/{other}", role: Sec.Owner), Sec.Role(7, $"/subscriptions/{Azops.Sub}/resourceGroups/rg-other"),
                Sec.Role(8, Sec.Vm.Replace("vm-app-01", "vm-app-02", StringComparison.Ordinal)), Sec.Role(9, Sec.Vm + "/extensions/example"),
                Sec.Role(10, $"/subscriptions/{Azops.Sub}/resourceGroups/rg-example-2")])
        };
        var roles = (await azure.RunAsync(json: true)).Json().GetProperty("security").GetProperty("roleAssignments");
        int N(string name) => roles.GetProperty(name).GetInt32();
        // Corrected after the third review. This test used to ask for a total of 10 and Owner 1: it counted the five
        // rows that are about something else under "at or above this scope", and the Owner of another subscription as an
        // Owner here. The numbers are now of the rows that apply to the resource, and the other rows are counted apart.
        Assert.Equal((5, 1, 1, 1, 1, 1, 5, 0), (N("total"), N("root"), N("managementGroup"), N("subscription"), N("resourceGroup"), N("resource"), N("scopeElsewhere"), N("scopeUnrecognized")));
        Assert.Equal(0, N("owner"));
    }

    // ---- 4. The health part points to the security part without saying how its read went ----

    private const string RolesAbove = "Role assignments made on the resource group, the subscription or a management group also apply to this resource, and this part did not check changes to them";
    private const string SeeSecurity = "Whether the current role assignments were read, and their numbers if they were, is under Security.";

    [Theory]
    [InlineData("read")]
    [InlineData("denied")]
    [InlineData("not checked")]
    public async Task R4_TheHealthSentenceIsTheSameWhateverHappenedToTheRoleAssignmentRead(string how)
    {
        var azure = new SecAzure
        {
            On = (source, _, _) => source != "roles" ? null : how == "denied" ? RecordingHandler.Error(HttpStatusCode.Forbidden, "AuthorizationFailed") : Sec.List([Sec.Role(1, Sec.Vm)])
        };
        var run = await azure.RunAsync(securityBudget: how == "not checked" ? (source, _) => source.Cancel() : null);
        var expected = $"  - Changes to child resources (for example VM extensions) were not checked. {RolesAbove} either. {SeeSecurity}";
        Assert.Contains(expected, run.Lines);
        // Nothing in the health part says that the assignments were counted, or that they were not.
        Assert.DoesNotContain("are counted under Security", run.Out);
        Assert.DoesNotContain("visible now", Sec.HealthPart(run.Out));
        if (how == "denied")
            Assert.Contains("  - Not read; see Not checked. No number is given, because none is known.", run.Lines);
        Assert.Equal(0, run.Exit);
        Assert.Equal(SeeSecurity, ResourceCheck.RolesAboveSeeSecurity);
    }

    [Fact]
    public void R4_TheSkillAndTheReadmeUseTheSameSentenceAndDoNotSayTheAssignmentsWereCounted()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "global.json")))
            root = Path.GetDirectoryName(root)!;
        var plugin = Path.Combine(root, ".github", "plugins", "azure-sre");
        var skill = File.ReadAllText(Path.Combine(plugin, "skills", "az-check", "SKILL.md"));
        var readme = File.ReadAllText(Path.Combine(plugin, "tools", "azops", "README.md"));
        var changelog = File.ReadAllText(Path.Combine(plugin, "CHANGELOG.md"));
        foreach (var text in new[] { skill, readme })
        {
            Assert.Contains(SeeSecurity, text);
            Assert.DoesNotContain("visible now are counted", text);
            Assert.DoesNotContain("assignments visible now", text);
        }
        Assert.Contains("the health part doesn't read who has access now; whether the current role assignments were read is in the security part", skill);
        // The changelog says what did change in the JSON of the health part.
        Assert.Contains("the existing fields keep their names and structure", changelog);
        Assert.Contains("One sentence in `unknown`, about role assignments above the resource, has new wording", changelog);
        Assert.DoesNotContain("the existing fields are unchanged", changelog);
    }

    [Fact]
    public async Task TheFallbackDoesNotCallEveryMaskedNameAnId()
    {
        var azure = new SecAzure
        {
            On = (source, _, _) => source == "policy" ? Sec.Graph([Sec.Policy(definition: "/definitions/custom", definitionName: "someone@example.com")]) : null
        };
        var run = await azure.RunAsync();
        Assert.Contains("1. Policy state NonCompliant; the name of the definition is masked or can't be shown, and its display name was not read. It is item 1 of this report. [no severity]", run.Out);
        Assert.DoesNotContain("is an ID and is masked", run.Out);
    }
}
