using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Tracing;
using System.Net;
using System.Text.Json;
using Azure.Core.Diagnostics;

namespace AzOps.Tests;

// Cases from the first review of the security part of check. Every value here is synthetic.
public class SecurityReviewRound1Tests
{
    private static string State(RunOutput run, string source) => SecAzure.SourceOf(run, source).GetProperty("state").GetString()!;
    private static string Status(RunOutput run) => run.Json().GetProperty("security").GetProperty("status").GetString()!;

    private static HttpResponseMessage Throttled(string retryAfter)
    {
        var reply = RecordingHandler.Error(HttpStatusCode.TooManyRequests, "TooManyRequests");
        reply.Headers.TryAddWithoutValidation("Retry-After", retryAfter);
        return reply;
    }

    // ---- 1. A Resource Graph reply that does not prove it is the last page ----

    // What comes after "data" in a last page that has no continuation token. {n} is the number of rows in the page.
    public static readonly TheoryData<string, string, bool> LastPages = new()
    {
        { "the usual last page", """ "count":{n},"totalRecords":{n},"resultTruncated":"false" """, true },
        { "the truncation value is a JSON boolean", """ "count":{n},"totalRecords":{n},"resultTruncated":false """, true },
        { "truncated", """ "count":{n},"totalRecords":{n},"resultTruncated":"true" """, false },
        { "truncated, as a JSON boolean", """ "count":{n},"totalRecords":{n},"resultTruncated":true """, false },
        { "the truncation value is not a known one", """ "count":{n},"totalRecords":{n},"resultTruncated":"maybe" """, false },
        { "the truncation value is a number", """ "count":{n},"totalRecords":{n},"resultTruncated":0 """, false },
        { "the truncation value is missing", """ "count":{n},"totalRecords":{n} """, false },
        { "more records than rows", """ "count":{n},"totalRecords":2,"resultTruncated":"false" """, false },
        { "more records than rows, and a value that is not known", """ "count":{n},"totalRecords":2,"resultTruncated":"unknown" """, false },
        { "the count is not the number of rows", """ "count":5,"totalRecords":{n},"resultTruncated":"false" """, false },
        { "the count is missing", """ "totalRecords":{n},"resultTruncated":"false" """, false },
        { "the total is missing", """ "count":{n},"resultTruncated":"false" """, false },
        { "the total is text", """ "count":{n},"totalRecords":"1","resultTruncated":"false" """, false },
    };

    [Theory]
    [MemberData(nameof(LastPages))]
    public async Task B1_ALastPageThatDoesNotProveItIsTheLastIsNotACompleteRead(string what, string tail, bool complete)
    {
        static HttpResponseMessage Page(string row, string tail) => RecordingHandler.Ok($$"""{"data":[{{row}}],{{tail.Replace("{n}", "1")}} }""");
        var azure = new SecAzure
        {
            On = (source, _, _) => source switch
            {
                "assessments" => Page(Sec.Assessment("k1", "Example healthy recommendation", "Healthy"), tail),
                "policy" => Page(Sec.Policy("Compliant"), tail),
                _ => null
            }
        };
        foreach (var json in new[] { true, false })
        {
            var run = await azure.RunAsync(json);
            Assert.Equal(0, run.Exit);
            if (!json)
            {
                // No sentence that says nothing was found, for either source.
                Assert.Equal(complete, run.Out.Contains("none is unhealthy", StringComparison.Ordinal));
                Assert.Equal(complete, run.Out.Contains("are Compliant", StringComparison.Ordinal));
                Assert.Equal(complete, run.Out.Contains("Checked, none found", StringComparison.Ordinal));
                // What was read is still shown.
                Assert.Contains("Unhealthy 0, Healthy 1, NotApplicable 0", run.Out);
                Assert.Contains("NonCompliant 0, Compliant 1,", run.Out);
                continue;
            }
            var expected = complete ? "Complete" : "PagingIncomplete";
            Assert.True((expected, expected) == (State(run, "DefenderAssessments"), State(run, "PolicyStates")), what);
            Assert.Equal(complete ? "Complete" : "Partial", Status(run));
            var security = run.Json().GetProperty("security");
            Assert.Equal(1, SecAzure.SourceOf(run, "DefenderAssessments").GetProperty("rows").GetInt32());
            Assert.Equal(1, security.GetProperty("assessments").GetProperty("healthy").GetInt32());
            Assert.Equal(1, security.GetProperty("policy").GetProperty("compliant").GetInt32());
            Assert.Equal(complete ? 2 : 0, security.GetProperty("checkedNoneFound").GetArrayLength());
            if (!complete)
            {
                Assert.Contains(security.GetProperty("notChecked").EnumerateArray(), n =>
                    (n.GetProperty("what").GetString(), n.GetProperty("why").GetString()) == ("DefenderAssessments", "PagingIncomplete"));
                Assert.Contains(security.GetProperty("notChecked").EnumerateArray(), n =>
                    (n.GetProperty("what").GetString(), n.GetProperty("why").GetString()) == ("PolicyStates", "PagingIncomplete"));
            }
        }
    }

    [Fact]
    public async Task B1_TheRowsOfEveryPageAreCountedAgainstTheTotalOfTheLastPage()
    {
        static HttpResponseMessage Page(string[] rows, int total, string? token) => RecordingHandler.Ok(
            $$"""{"data":[{{string.Join(",", rows)}}],"count":{{rows.Length}},"totalRecords":{{total}},"resultTruncated":"false"{{(token is null ? "" : $",\"$skipToken\":\"{token}\"")}} }""");
        string[] first = [Sec.Assessment("k1", "Example A", "Healthy"), Sec.Assessment("k2", "Example B", "Healthy")];
        string[] second = [Sec.Assessment("k3", "Example C", "Healthy")];
        foreach (var (total, state) in new[] { (3, "Complete"), (4, "PagingIncomplete"), (2, "PagingIncomplete") })
        {
            var azure = new SecAzure { On = (source, _, n) => source != "assessments" ? null : n == 1 ? Page(first, total, "page-2") : Page(second, total, null) };
            var run = await azure.RunAsync(json: true);
            Assert.Equal(state, State(run, "DefenderAssessments"));
            Assert.Equal(3, SecAzure.SourceOf(run, "DefenderAssessments").GetProperty("rows").GetInt32());
            Assert.Equal(state == "Complete" ? 1 : 0, run.Json().GetProperty("security").GetProperty("checkedNoneFound").EnumerateArray()
                .Count(n => n.GetProperty("kind").GetString() == "DefenderNoUnhealthy"));
        }
    }

    // ---- 2. Masking ----

    // 44 characters of the Base64 alphabet with no digit, written for this test: they are not the encoding of anything secret.
    private const string Base64NoDigit = "AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGhIjKlMnOpQr";
    private const string Base64Padded = "ZyXwVuTsRqPoNmLkJiHgFeDcBaZyXwVuTsRqPoNmLk==";
    private const string Base64Symbols = "abcdEFGH+ijklMNOP/qrstUVWX+yzabCDEF/ghijKLMN";

    public static readonly TheoryData<string, string> MoreSecrets = new()
    {
        { "Bearer \"abcDEFghiJKLmno\"", "abcDEFghiJKL" },
        { "Bearer 'abcDEFghiJKLmno'", "abcDEFghiJKL" },
        { "Authorization: Bearer \"abC123dEf456Ghi789\"", "abC123dEf456" },
        { "bearer   \"two words inside\"", "words inside" },
        { "Bearer \"unfinished-quote-value", "unfinished-quote" },
        { Base64NoDigit, "EfGhIjKlMnOp" },
        { Base64Padded, "VuTsRqPoNmLk" },
        { Base64Symbols, "ijklMNOP" },
        { "value " + Base64NoDigit[..32], "EfGhIjKlMnOp" },
    };

    [Theory]
    [MemberData(nameof(MoreSecrets))]
    public async Task B2_AQuotedBearerValueAndALongBase64ValueWithoutDigitsAreMasked(string secret, string fragment)
    {
        var name = $"Example before {secret} after";
        var clean = SafeText.From(name).Value;
        Assert.DoesNotContain(fragment, clean);
        Assert.StartsWith("Example before ", clean);
        Assert.Contains("[masked]", clean);
        foreach (var json in new[] { false, true })
        {
            var azure = new SecAzure
            {
                On = (source, _, n) => source switch
                {
                    "assessments" => n == 1 ? Sec.Graph([Sec.Assessment("k1", name)], 2, "page-2") : Sec.Graph([Sec.Assessment("k2", "Later " + name)], 2),
                    "alerts" => Sec.Graph([Sec.Alert("/alerts/1", name)]),
                    "policy" => Sec.Graph([Sec.Policy(assignmentName: name, definitionName: name)]),
                    _ => null
                }
            };
            var run = await azure.RunAsync(json);
            var all = run.Out + run.Error;
            Assert.DoesNotContain(fragment, all);
            Assert.Contains("Example before", all);
            Assert.Contains("Later Example before", all);
            Assert.Contains("[masked]", all);
            Assert.Equal("", run.Error);
        }
    }

    [Theory]
    [InlineData("allow-inbound-from-the-office-network")]
    [InlineData("allow_inbound_from_the_office_network_to_the_web_tier")]
    [InlineData("Management ports should be closed on your virtual machines")]
    [InlineData("Microsoft.ContainerService/managedClusters/agentPools")]
    [InlineData("deny-public-network-access-for-storage-accounts-in-production")]
    [InlineData("Guest Configuration extension should be installed on machines")]
    [InlineData("ASC Default (subscription example)")]
    public async Task B2_AnOrdinaryLongNameIsNotMasked(string name)
    {
        Assert.Equal(name, SafeText.From(name).Value);
        var azure = new SecAzure { On = (source, _, _) => source == "assessments" ? Sec.Graph([Sec.Assessment("k1", name)]) : null };
        foreach (var json in new[] { false, true })
            Assert.Contains(name, (await azure.RunAsync(json)).Out);
    }

    [Fact]
    public void B2_TheNewSecretsAreMaskedBeforeTheTextIsCut()
    {
        foreach (var secret in new[] { "Bearer \"abcDEFghiJKLmnoPQRstu\"", "Bearer 'abcDEFghiJKLmnoPQRstu'", Base64NoDigit, Base64Padded })
            for (var lead = 70; lead <= 125; lead++)
            {
                var words = string.Concat(Enumerable.Repeat("word ", 40))[..lead];
                var clean = SafeText.From(words + " " + secret + " tail").Value;
                Assert.True(clean.Length <= 123, clean);
                Assert.DoesNotContain("abcDEF", clean);
                Assert.DoesNotContain("AbCdEf", clean);
                Assert.DoesNotContain("ZyXwVu", clean);
                Assert.StartsWith(words[..70], clean);
            }
    }

    // ---- 3. The Azure SDK's own log and trace ----

    private sealed class SdkEvents : IDisposable
    {
        private readonly AzureEventSourceListener log;
        private readonly ActivityListener trace;
        public ConcurrentQueue<string> Seen { get; } = new();

        public SdkEvents()
        {
            log = new((e, message) => Seen.Enqueue($"{e.EventSource.Name} {e.EventName}: {message} " +
                string.Join(" ", e.Payload?.Select(p => p is byte[] bytes ? System.Text.Encoding.UTF8.GetString(bytes) : p?.ToString()) ?? [])), EventLevel.LogAlways);
            trace = new()
            {
                ShouldListenTo = source => source.Name.StartsWith("Azure", StringComparison.Ordinal),
                Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
                ActivityStopped = a => Seen.Enqueue($"activity {a.Source.Name} {a.OperationName} {a.DisplayName} " +
                    string.Join(" ", a.TagObjects.Select(t => $"{t.Key}={t.Value}")))
            };
            ActivitySource.AddActivityListener(trace);
        }

        public void Dispose()
        {
            log.Dispose();
            trace.Dispose();
        }
    }

    [Fact]
    public async Task B3_TheSdkLogsAndTracesNoRequestOfTheSecurityPart()
    {
        using var events = new SdkEvents();
        var azure = new SecAzure
        {
            On = (source, r, _) => source switch
            {
                "policy" => Sec.Graph([Sec.Policy(definition: MaskedDefinitionId(1), definitionName: MaskedName(1))]),
                "roles" => Sec.List([Sec.Role(1, Sec.Vm)]),
                "definition" => Definition(r, "Example display name"),
                _ => null
            }
        };
        var run = await azure.RunAsync(json: true);
        Assert.Equal("Complete", Status(run));
        Assert.Equal(1, SecAzure.Sent(run, "roles"));
        Assert.Equal(1, SecAzure.Sent(run, "definition"));
        // Other tests run at the same time and are heard too. None of them may log a request of the security part either.
        var seen = events.Seen.ToArray();
        Assert.DoesNotContain(seen, e => e.Contains("roleAssignments", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(seen, e => e.Contains("policyDefinitions", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(seen, e => e.Contains("Microsoft.ResourceGraph", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task B3_TheSdkLogsAndTracesNoRequestOfTheHealthPartEither()
    {
        using var events = new SdkEvents();
        var run = await new SecAzure().RunAsync(json: true);
        Assert.Equal(0, run.Exit);
        Assert.True(run.Requests.Length >= 5);
        var seen = events.Seen.ToArray();
        // The subscription ID and the resource name are in the path of every health request.
        Assert.DoesNotContain(seen, e => e.Contains(Azops.Sub, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(seen, e => e.Contains("vm-app-01", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(seen, e => e.Contains("management.azure.com", StringComparison.OrdinalIgnoreCase));
    }

    // ---- 4. The request limit when a reply has no quota header ----

    private sealed class GateClock
    {
        public TimeSpan Now { get; private set; } = TimeSpan.FromMinutes(1);
        public int Waits { get; private set; }
        public Task Delay(TimeSpan time, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            Waits++;
            Now += time;
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task B4_WithTheQuotaKnownToBeZeroAnOlderReplyWithoutAHeaderGivesNothingBack()
    {
        var clock = new GateClock();
        var gate = new SecurityGate(10, clock.Now + TimeSpan.FromSeconds(5), () => clock.Now, clock.Delay);
        var older = await gate.EnterAsync(CancellationToken.None);
        var newer = await gate.EnterAsync(CancellationToken.None);
        // The newer request is answered first: nothing is left.
        gate.Exit(newer, 0, TimeSpan.FromSeconds(5));
        Assert.Equal((0, 1), (gate.Available, gate.InFlight));
        // The older reply has no quota header. The quota is known, so it gives nothing back.
        gate.Exit(older, null, null);
        Assert.Equal((0, 0), (gate.Available, gate.InFlight));
        // The next request waits for the reset time.
        var before = clock.Now;
        var next = await gate.EnterAsync(CancellationToken.None);
        Assert.Equal((TimeSpan.FromSeconds(5), 1), (clock.Now - before, clock.Waits));
        gate.Exit(next, 9, TimeSpan.FromSeconds(5));
        Assert.Equal(9, gate.Available);
    }

    [Fact]
    public async Task B4_TheSameWhenNoQuotaWasKnownAtTheStart()
    {
        var clock = new GateClock();
        var gate = new SecurityGate(null, null, () => clock.Now, clock.Delay);
        var first = await gate.EnterAsync(CancellationToken.None);
        var second = await gate.EnterAsync(CancellationToken.None);
        var third = await gate.EnterAsync(CancellationToken.None);
        Assert.Equal((0, 3), (gate.Available, gate.InFlight));
        // A reply without a header, while nothing is known: its place is free again.
        gate.Exit(first, null, null);
        Assert.Equal(1, gate.Available);
        // The newest reply is the first to report a quota, and it is 0. From here on the quota is known.
        gate.Exit(third, 0, TimeSpan.FromSeconds(5));
        Assert.Equal(0, gate.Available);
        gate.Exit(second, null, null);
        Assert.Equal((0, 0), (gate.Available, gate.InFlight));
    }

    [Fact]
    public async Task B4_TheFirstQuotaHeaderSetsTheNumberAndLeavesRoomForWhatIsInFlight()
    {
        var clock = new GateClock();
        var gate = new SecurityGate(null, null, () => clock.Now, clock.Delay);
        var first = await gate.EnterAsync(CancellationToken.None);
        var second = await gate.EnterAsync(CancellationToken.None);
        var third = await gate.EnterAsync(CancellationToken.None);
        // 12 left by the service's count; two requests are still on their way.
        gate.Exit(third, 12, TimeSpan.FromSeconds(5));
        Assert.Equal(10, gate.Available);
        // Their replies have no header and add nothing, and a larger number does not raise it.
        gate.Exit(first, null, null);
        gate.Exit(second, 14, TimeSpan.FromSeconds(5));
        Assert.Equal((10, 0, 0), (gate.Available, gate.InFlight, clock.Waits));
    }

    [Fact]
    public async Task B4_AReplyFromBeforeTheResetDoesNotChangeTheNewPeriodWithOrWithoutAHeader()
    {
        var clock = new GateClock();
        var gate = new SecurityGate(3, clock.Now + TimeSpan.FromSeconds(5), () => clock.Now, clock.Delay);
        Assert.Equal(1, gate.Available);
        var old = await gate.EnterAsync(CancellationToken.None);
        // The reset time passes; one request goes to ask what the new period has.
        var probe = await gate.EnterAsync(CancellationToken.None);
        Assert.Equal((1, 0, 2), (clock.Waits, gate.Available, gate.InFlight));
        gate.Exit(old, null, null);
        Assert.Equal(0, gate.Available);
        gate.Exit(probe, 6, TimeSpan.FromSeconds(5));
        Assert.Equal((6, 0), (gate.Available, gate.InFlight));

        // The same with the old reply after the new period's number is set.
        var late = await gate.EnterAsync(CancellationToken.None);
        await clock.Delay(TimeSpan.FromSeconds(6), CancellationToken.None);
        var fresh = await gate.EnterAsync(CancellationToken.None);
        gate.Exit(fresh, 4, TimeSpan.FromSeconds(5));
        Assert.Equal(3, gate.Available);
        gate.Exit(late, null, null);
        Assert.Equal((3, 0), (gate.Available, gate.InFlight));
    }

    [Fact]
    public async Task B4_WithNoQuotaHeaderFromStartToEndEveryReadFinishes()
    {
        var clock = new GateClock();
        var gate = new SecurityGate(null, null, () => clock.Now, clock.Delay);
        for (var i = 0; i < 30; i++)
        {
            var a = await gate.EnterAsync(CancellationToken.None);
            var b = await gate.EnterAsync(CancellationToken.None);
            gate.Exit(b, null, null);
            gate.Exit(a, null, null);
        }
        Assert.Equal((0, SecurityGate.WithoutHeader, 0), (clock.Waits, gate.Available, gate.InFlight));

        // A whole run, three pages per query, no quota header on any reply of the health part or the security part.
        var azure = new SecAzure
        {
            On = (source, _, n) => source == "roles" ? null : n < 3 ? Sec.Graph([], $"page-{n + 1}") : Sec.Graph([])
        };
        var testClock = new TestClock(Sec.Now);
        var run = await azure.RunAsync(json: true, clock: testClock);
        Assert.Equal("Complete", Status(run));
        Assert.Equal(12, run.Requests.Count(r => SecAzure.Source(r) is "plans" or "assessments" or "alerts" or "policy"));
        Assert.Equal(Sec.Now, testClock.Now);
    }

    // ---- 5. Retry-After as a date ----

    [Theory]
    [InlineData("r")]                                   // Thu, 15 Jan 2026 02:00:12 GMT
    [InlineData("dddd, dd-MMM-yy HH:mm:ss 'GMT'")]      // the older form of RFC 850
    [InlineData("ddd MMM d HH:mm:ss yyyy")]             // asctime
    public async Task B5_ARetryAfterDateInsideTheBudgetIsWaitedFor(string format)
    {
        string[] sources = ["plans", "assessments", "alerts", "policy", "roles"];
        var clock = new TestClock(Sec.Now);
        var when = Sec.Now.AddSeconds(12).ToString(format, System.Globalization.CultureInfo.InvariantCulture);
        var azure = new SecAzure { On = (_, _, n) => n == 1 ? Throttled(when) : null };
        var run = await azure.RunAsync(json: true, clock: clock);
        Assert.All(sources, s => Assert.Equal(2, SecAzure.Sent(run, s)));
        Assert.Equal("Complete", Status(run));
        // Not the one-second default (five sources would add up to 5 s): no second request is sent before the time the service gave.
        Assert.True(clock.Now - Sec.Now >= TimeSpan.FromSeconds(12), (clock.Now - Sec.Now).ToString());
        Assert.True(clock.Now - Sec.Now < TimeSpan.FromSeconds(30));
    }

    [Theory]
    [InlineData(30)]
    [InlineData(31)]
    [InlineData(86400)]
    public async Task B5_ARetryAfterDateBeyondTheBudgetMeansNoSecondRequest(int seconds)
    {
        var clock = new TestClock(Sec.Now);
        var azure = new SecAzure { NetworkAsOthers = true, On = (_, _, _) => Throttled(Sec.Now.AddSeconds(seconds).ToString("r")) };
        var run = await azure.RunAsync(json: true, clock: clock);
        Assert.All(new[] { "plans", "assessments", "alerts", "policy", "roles", "config" }, s => Assert.Equal(1, SecAzure.Sent(run, s)));
        Assert.All(run.Json().GetProperty("security").GetProperty("sources").EnumerateArray(), s =>
            Assert.Equal(("Timeout", 429), (s.GetProperty("state").GetString(), s.GetProperty("httpStatus").GetInt32())));
        Assert.Equal(Sec.Now, clock.Now);
        Assert.Equal(0, run.Exit);
    }

    [Fact]
    public async Task B5_ARetryAfterDateInThePastIsRetriedAtOnceAndAValueThatIsNoDateGetsTheUsualWait()
    {
        var past = new TestClock(Sec.Now);
        var first = await new SecAzure { On = (_, _, n) => n == 1 ? Throttled(Sec.Now.AddMinutes(-5).ToString("r")) : null }.RunAsync(json: true, clock: past);
        Assert.Equal("Complete", Status(first));
        Assert.Equal(Sec.Now, past.Now);

        var odd = new TestClock(Sec.Now);
        var second = await new SecAzure { On = (_, _, n) => n == 1 ? Throttled("soon") : null }.RunAsync(json: true, clock: odd);
        Assert.Equal("Complete", Status(second));
        Assert.InRange(odd.Now - Sec.Now, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(5));
    }

    // ---- Ruling on deviation 2: which policy an item is about ----

    private static string MaskedName(int n) => $"00000000-0000-0000-0000-{n:000000000000}";
    private static string MaskedDefinitionId(int n) => $"/providers/microsoft.authorization/policydefinitions/{MaskedName(n)}";
    // The reply names the definition that was asked for: its id is the path of the request.
    private static HttpResponseMessage Definition(Recorded request, string displayName) => RecordingHandler.Ok(JsonSerializer.Serialize(new
    {
        id = request.Path, type = "Microsoft.Authorization/policyDefinitions", name = "ignored", properties = new { displayName, description = "not-output-description", policyRule = new { @if = "not-output-rule" } }
    }));

    private static SecAzure WithMaskedPolicies(int count, Func<Recorded, int, HttpResponseMessage?>? definition = null) => new()
    {
        On = (source, r, n) => source switch
        {
            "policy" => Sec.Graph(Enumerable.Range(1, count).Select(i => Sec.Policy(assignment: $"/assignments/a{i}", definition: MaskedDefinitionId(i),
                at: $"2026-01-14T00:{60 - i:00}:00Z", assignmentName: $"example-assignment-{i}", definitionName: MaskedName(i)))),
            "definition" => definition is null ? Definition(r, "Example display name " + r.Path[^2..]) : definition(r, n),
            _ => null
        }
    };

    [Fact]
    public async Task D2_AMaskedDefinitionNameIsReplacedByTheDisplayNameThatWasRead()
    {
        var azure = WithMaskedPolicies(2);
        var run = await azure.RunAsync();
        Assert.Contains("1. Policy state NonCompliant, definition \"Example display name 01\" [no severity]", run.Out);
        Assert.Contains("2. Policy state NonCompliant, definition \"Example display name 02\" [no severity]", run.Out);
        Assert.DoesNotContain("definition \"[masked]\"", run.Out);
        Assert.DoesNotContain("not-output", run.Out);
        Assert.DoesNotContain(MaskedName(1), run.Out);
        var definitions = run.Requests.Where(r => SecAzure.Source(r) == "definition").ToArray();
        Assert.Equal(2, definitions.Length);
        Assert.All(definitions, r => Assert.Equal(("GET", "?api-version=2023-04-01"), (r.Method, r.Query)));
        Assert.Equal([MaskedDefinitionId(1), MaskedDefinitionId(2)], definitions.Select(r => r.Path.ToLowerInvariant()).Order());

        var json = await azure.RunAsync(json: true);
        var findings = json.Json().GetProperty("security").GetProperty("findings").EnumerateArray().ToArray();
        Assert.Equal(["Example display name 01", "Example display name 02"], findings.Select(f => f.GetProperty("name").GetString()));
        Assert.All(findings, f => Assert.Equal("DisplayName", f.GetProperty("nameSource").GetString()));
        Assert.Equal("Complete", State(json, "PolicyStates"));
        Assert.DoesNotContain("not-output", json.Out);
    }

    [Fact]
    public async Task D2_ANameThatIsNotMaskedNeedsNoExtraRequest()
    {
        var azure = new SecAzure
        {
            On = (source, _, _) => source == "policy" ? Sec.Graph([Sec.Policy(definitionName: "example-definition"), Sec.Policy("Compliant", "/assignments/c1",
                MaskedDefinitionId(9), definitionName: MaskedName(9))]) : null
        };
        var run = await azure.RunAsync(json: true);
        // A readable name stays as it is, and a compliant state is not an item, so its name is never asked for.
        Assert.Equal(0, SecAzure.Sent(run, "definition"));
        var finding = Assert.Single(run.Json().GetProperty("security").GetProperty("findings").EnumerateArray());
        Assert.Equal(("example-definition", "DefinitionName"), (finding.GetProperty("name").GetString(), finding.GetProperty("nameSource").GetString()));
    }

    [Fact]
    public async Task D2_WithoutADisplayNameTheItemSaysTheNameIsMaskedAndIsToldApartByItsNumber()
    {
        foreach (var reply in new Func<Recorded, int, HttpResponseMessage?>[]
        {
            (_, _) => RecordingHandler.Error(HttpStatusCode.Forbidden, "AuthorizationFailed"),
            (_, _) => RecordingHandler.Error(HttpStatusCode.TooManyRequests, "TooManyRequests"),
            (_, _) => RecordingHandler.Ok("""{"properties":{}}"""),
            (_, _) => RecordingHandler.Ok("""{"properties":{"displayName":"11111111-2222-3333-4444-555555555555"}}"""),
            (_, _) => RecordingHandler.Ok("<html>not json</html>"),
            (_, _) => throw new HttpRequestException("synthetic network failure"),
        })
        {
            var azure = WithMaskedPolicies(2, reply);
            var run = await azure.RunAsync();
            Assert.Equal(0, run.Exit);
            Assert.Contains("1. Policy state NonCompliant; the name of the definition is masked or can't be shown, and its display name was not read. It is item 1 of this report. [no severity]", run.Out);
            Assert.Contains("2. Policy state NonCompliant; the name of the definition is masked or can't be shown, and its display name was not read. It is item 2 of this report. [no severity]", run.Out);
            Assert.Contains("assignment \"example-assignment-1\"", run.Out);
            Assert.Contains("assignment \"example-assignment-2\"", run.Out);
            Assert.DoesNotContain("definition \"[masked]\"", run.Out);
            Assert.DoesNotContain("2222-3333", run.Out);
            // One request per definition and never a second try: a name is not worth the quota.
            Assert.Equal(2, SecAzure.Sent(run, "definition"));

            var json = await azure.RunAsync(json: true);
            // The read of the policy states is as complete as it was. A name that could not be read changes no source and no status.
            Assert.Equal(("Complete", "Complete"), (State(json, "PolicyStates"), Status(json)));
            Assert.Equal(6, json.Json().GetProperty("security").GetProperty("sources").GetArrayLength());
            var findings = json.Json().GetProperty("security").GetProperty("findings").EnumerateArray().ToArray();
            Assert.All(findings, f => Assert.Equal(("[masked]", "Masked"), (f.GetProperty("name").GetString(), f.GetProperty("nameSource").GetString())));
            Assert.Equal([1, 2], findings.Select(f => f.GetProperty("number").GetInt32()));
        }
    }

    [Fact]
    public async Task D2_AtMostFiveDisplayNamesAreAskedForAndOnlyFromThePolicyDefinitionList()
    {
        var azure = WithMaskedPolicies(8);
        var run = await azure.RunAsync(json: true);
        // The five newest states, one request each; the same definition is asked for once.
        Assert.Equal(SecurityCheck.NameLimit, SecAzure.Sent(run, "definition"));
        Assert.Equal(Enumerable.Range(1, 5).Select(MaskedDefinitionId), run.Requests.Where(r => SecAzure.Source(r) == "definition").Select(r => r.Path.ToLowerInvariant()).Order());
        var findings = run.Json().GetProperty("security").GetProperty("findings").EnumerateArray().ToArray();
        Assert.Equal((5, 3), (findings.Count(f => f.GetProperty("nameSource").GetString() == "DisplayName"), findings.Count(f => f.GetProperty("nameSource").GetString() == "Masked")));
        // The report says how many definitions were left without a display name because of the limit.
        Assert.Equal(3, run.Json().GetProperty("security").GetProperty("policyDisplayNamesNotAsked").GetInt32());
        var text = await azure.RunAsync();
        Assert.Contains("  - Policy display names: 3 more definitions with a masked name were not asked for, because at most 5 are asked for in one run. Their items say that the name is masked.", text.Lines);
        // At the limit or under it, nothing was left out and the line is not there.
        var five = await WithMaskedPolicies(5).RunAsync(json: true);
        Assert.Equal(0, five.Json().GetProperty("security").GetProperty("policyDisplayNamesNotAsked").GetInt32());
        Assert.DoesNotContain("Policy display names:", (await WithMaskedPolicies(5).RunAsync()).Out);
        Assert.Contains("  - Policy display names: 1 more definition with a masked name was not asked for, because at most 5 are asked for in one run. Its item says that the name is masked.",
            (await WithMaskedPolicies(6).RunAsync()).Lines);

        // Two states of one definition: one request.
        var twice = new SecAzure
        {
            On = (source, r, _) => source switch
            {
                "policy" => Sec.Graph([Sec.Policy(assignment: "/assignments/a1", definition: MaskedDefinitionId(1), definitionName: MaskedName(1)),
                    Sec.Policy(assignment: "/assignments/a2", definition: MaskedDefinitionId(1), definitionName: MaskedName(1))]),
                "definition" => Definition(r, "Example display name"),
                _ => null
            }
        };
        Assert.Equal(1, SecAzure.Sent(await twice.RunAsync(json: true), "definition"));

        // An ID that is not the ID of a policy definition is never requested.
        foreach (var id in new[] { "", "/providers/microsoft.authorization/policydefinitions/", "/providers/microsoft.authorization/policydefinitions/a/listKeys",
            "/providers/microsoft.authorization/policydefinitions/../roleAssignments", "/providers/microsoft.authorization/policydefinitions/..", "/providers/microsoft.authorization/policysetdefinitions/" + MaskedName(1),
            "https://example.com/providers/microsoft.authorization/policydefinitions/" + MaskedName(1), "/providers/microsoft.authorization/policydefinitions/a?b=c",
            "/subscriptions/not-a-guid/providers/microsoft.authorization/policydefinitions/" + MaskedName(1) })
        {
            var odd = new SecAzure { On = (source, _, _) => source == "policy" ? Sec.Graph([Sec.Policy(definition: id, definitionName: MaskedName(1))]) : null };
            var result = await odd.RunAsync(json: true);
            Assert.True(result.Requests.Count(r => SecAzure.IsSecurity(SecAzure.Source(r))) == 6, id);
            Assert.Equal("Masked", result.Json().GetProperty("security").GetProperty("findings")[0].GetProperty("nameSource").GetString());
        }
        // The definition of a subscription or a management group is read at its own ID.
        foreach (var id in new[] { $"/subscriptions/{Azops.Sub}/providers/microsoft.authorization/policydefinitions/{MaskedName(1)}",
            $"/providers/microsoft.management/managementgroups/mg-example/providers/microsoft.authorization/policydefinitions/{MaskedName(1)}" })
        {
            var custom = new SecAzure
            {
                On = (source, r, _) => source == "policy" ? Sec.Graph([Sec.Policy(definition: id, definitionName: MaskedName(1))]) : source == "definition" ? Definition(r, "Example custom") : null
            };
            var result = await custom.RunAsync(json: true);
            Assert.Equal(id, Assert.Single(result.Requests, r => SecAzure.Source(r) == "definition").Path.ToLowerInvariant());
            Assert.Equal("Example custom", result.Json().GetProperty("security").GetProperty("findings")[0].GetProperty("name").GetString());
        }
        Assert.True(AzureOperations.SecurityAllowed(Azure.Core.RequestMethod.Get, new($"https://management.azure.com{MaskedDefinitionId(1)}?api-version=2023-04-01")));
        Assert.False(AzureOperations.SecurityAllowed(Azure.Core.RequestMethod.Put, new($"https://management.azure.com{MaskedDefinitionId(1)}?api-version=2023-04-01")));
        Assert.False(AzureOperations.SecurityAllowed(Azure.Core.RequestMethod.Delete, new($"https://management.azure.com{MaskedDefinitionId(1)}?api-version=2023-04-01")));
        Assert.False(AzureOperations.SecurityAllowed(Azure.Core.RequestMethod.Get, new("https://management.azure.com/providers/Microsoft.Authorization/policyDefinitions?api-version=2023-04-01")));
    }

    [Fact]
    public async Task D2_DisplayNamesStayInsideTheBudgetAndAreSkippedWhenLittleOfItIsLeft()
    {
        // The policy read uses up most of the budget (a Retry-After of 27 s): no name is asked for.
        var clock = new TestClock(Sec.Now);
        var late = WithMaskedPolicies(2);
        var inner = late.On!;
        late.On = (source, r, n) => source == "policy" && n == 1 ? Throttled("27") : inner(source, r, n);
        var run = await late.RunAsync(json: true, clock: clock);
        Assert.Equal(0, SecAzure.Sent(run, "definition"));
        Assert.Equal(("Complete", "Complete"), (State(run, "PolicyStates"), Status(run)));
        Assert.All(run.Json().GetProperty("security").GetProperty("findings").EnumerateArray(), f => Assert.Equal("Masked", f.GetProperty("nameSource").GetString()));
        Assert.True(clock.Now - Sec.Now < TimeSpan.FromSeconds(30));

        // The budget ends while the names are read: the report is printed, the sources stay as they were.
        CancellationTokenSource? budget = null;
        var stuck = WithMaskedPolicies(2);
        stuck.OnAsync = async (source, r, n, ct) =>
        {
            if (source != "definition")
                return stuck.On!(source, r, n);
            budget!.Cancel();
            await Task.Delay(Timeout.Infinite, ct);
            return null;
        };
        var second = await stuck.RunAsync(json: true, securityBudget: (source, _) => budget = source);
        Assert.Equal(0, second.Exit);
        Assert.Equal(("Complete", "Complete"), (State(second, "PolicyStates"), Status(second)));
        Assert.All(second.Json().GetProperty("security").GetProperty("findings").EnumerateArray(), f => Assert.Equal("Masked", f.GetProperty("nameSource").GetString()));
        Assert.False(second.Json().GetProperty("timing").GetProperty("deadlineHit").GetBoolean());
    }

    [Fact]
    public async Task D2_WhenTheUserCancelsWhileNamesAreReadTheCommandEndsAsItDoesForAnyCancel()
    {
        using var user = new CancellationTokenSource();
        var azure = WithMaskedPolicies(1);
        azure.OnAsync = async (source, r, n, ct) =>
        {
            if (source != "definition")
                return azure.On!(source, r, n);
            user.Cancel();
            await Task.Delay(Timeout.Infinite, ct);
            return null;
        };
        var run = await azure.RunAsync(userCancel: user.Token);
        Assert.Equal(1, run.Exit);
        Assert.Contains("Cancelled.", run.Error);
        Assert.Equal("", run.Out);
        Assert.Equal(1, SecAzure.Sent(run, "definition"));
    }

    // ---- Ruling on deviation 11: what the health part says about role assignments ----

    private const string RolesAbove = "Role assignments made on the resource group, the subscription or a management group also apply to this resource, and this part did not check changes to them";
    private const string SeeSecurity = "Whether the current role assignments were read, and their numbers if they were, is under Security.";

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task D11_TheHealthPartSaysItDidNotCheckChangesAndPointsToTheSecurityPart(bool json)
    {
        var run = await new SecAzure { On = (source, _, _) => source == "roles" ? Sec.List([Sec.Role(1, Sec.Vm)]) : null }.RunAsync(json);
        var expected = $"Changes to child resources (for example VM extensions) were not checked. {RolesAbove} either. {SeeSecurity}";
        if (json)
            Assert.Contains(run.Json().GetProperty("unknown").EnumerateArray(), u => u.GetString() == expected);
        else
            Assert.Contains("  - " + expected, run.Lines);
        Assert.DoesNotContain("they were not checked", run.Out);
        Assert.Equal(0, run.Exit);
    }

    [Fact]
    public async Task D11_WithoutASecurityPartTheSentenceDoesNotPointToOne()
    {
        // The resource was not found: there is no line about role assignments at all, as before.
        var missing = await new SecAzure { Exists = false }.RunAsync();
        Assert.DoesNotContain(SeeSecurity, missing.Out);

        // A report that has no security part ends the sentence after what this part did not check: see
        // LiveLabBatch2Tests.B2E, which evaluates the health part alone.

        // The security part was not read (no time left): the sentence points to it all the same, and it says so there.
        var run = await new SecAzure().RunAsync(securityBudget: (source, _) => source.Cancel());
        Assert.Contains(SeeSecurity, run.Out);
    }

    // ---- A role assignment without a role definition ID ----

    [Fact]
    public async Task ARoleAssignmentWithoutARoleDefinitionIdIsCountedAsNotIdentified()
    {
        static string NoRole(int n, string? role) => JsonSerializer.Serialize(new
        {
            id = $"{Sec.Vm}/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-{n:000000000000}", type = "Microsoft.Authorization/roleAssignments",
            properties = new Dictionary<string, object?> { ["scope"] = Sec.Vm, ["principalType"] = "User", ["roleDefinitionId"] = role }
        });
        var azure = new SecAzure
        {
            On = (source, _, _) => source != "roles" ? null : Sec.List([Sec.Role(1, Sec.Vm, role: Sec.Owner), Sec.Role(2, Sec.Vm), NoRole(3, null), NoRole(4, ""),
                NoRole(5, "/providers/Microsoft.Authorization/roleDefinitions/"), NoRole(6, "not an id"),
                $$"""{"id":"{{Sec.Vm}}/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-000000000007","type":"Microsoft.Authorization/roleAssignments","properties":{"scope":"{{Sec.Vm}}","principalType":"User"} }""",
                $$"""{"id":"{{Sec.Vm}}/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-000000000008","type":"Microsoft.Authorization/roleAssignments","properties":{"scope":"{{Sec.Vm}}","principalType":"User","roleDefinitionId":42} }"""])
        };
        var run = await azure.RunAsync(json: true);
        var roles = run.Json().GetProperty("security").GetProperty("roleAssignments");
        Assert.Equal((8, 1, 6), (roles.GetProperty("total").GetInt32(), roles.GetProperty("owner").GetInt32(), roles.GetProperty("roleNotIdentified").GetInt32()));
        var text = await azure.RunAsync();
        Assert.Contains("Built-in privileged roles: Owner 1, Contributor 0, User Access Administrator 0, Role Based Access Control Administrator 0; role not identified 6 " +
            "(the row has no role definition ID that azops can read, so it is in none of the four numbers).", text.Out);

        // None missing: the number is 0 and is printed all the same, so 0 is a statement.
        var whole = await new SecAzure { On = (source, _, _) => source == "roles" ? Sec.List([Sec.Role(1, Sec.Vm)]) : null }.RunAsync();
        Assert.Contains("; role not identified 0 (", whole.Out);
    }
}
