using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure.Core;

namespace AzOps.Tests;

// The security part of check, run the way Main runs it, against synthetic replies.
// The numbers in the test names are those of the design's test list.
public class SecurityIntegrationTests
{
    private const string Marker = "ZZ-MARKER-ZZ";
    private const string Graph = "/providers/Microsoft.ResourceGraph/resources";

    private static string With(string row, string extra) => row[..^1] + "," + extra + "}";
    private static string State(RunOutput run, string source) => SecAzure.SourceOf(run, source).GetProperty("state").GetString()!;
    private static int Rows(RunOutput run, string source) => SecAzure.SourceOf(run, source).GetProperty("rows").GetInt32();
    private static string Status(RunOutput run) => run.Json().GetProperty("security").GetProperty("status").GetString()!;

    private static HttpResponseMessage Throttled(int? retryAfter = null)
    {
        var reply = RecordingHandler.Error(HttpStatusCode.TooManyRequests, "TooManyRequests");
        if (retryAfter is { } seconds)
            reply.Headers.TryAddWithoutValidation("Retry-After", seconds.ToString());
        return reply;
    }

    private static SecAzure WithRisk() => new()
    {
        On = (source, _, _) => source switch
        {
            "plans" => Sec.Graph([Sec.Plan("VirtualMachines", "Standard")]),
            "assessments" => Sec.Graph([Sec.Assessment("k1", "Example A"), Sec.Assessment("k2", "Example B", "Healthy")]),
            "alerts" => Sec.Graph([Sec.Alert("/alerts/1", "Example alert")]),
            "policy" => Sec.Graph([Sec.Policy()]),
            _ => Sec.List([Sec.Role(1, $"/subscriptions/{Azops.Sub}", role: Sec.Owner)])
        }
    };

    private static SecAzure AllRead() => new()
    {
        On = (source, _, _) => source switch
        {
            "plans" => Sec.Graph([Sec.Plan("VirtualMachines", "Standard")]),
            "assessments" => Sec.Graph([Sec.Assessment("k1", "Example A", "Healthy")]),
            "alerts" => Sec.Graph([Sec.Alert("/alerts/1", "Example alert", "Low")]),
            "policy" => Sec.Graph([Sec.Policy("Compliant")]),
            _ => Sec.List([Sec.Role(1, $"/subscriptions/{Azops.Sub}")])
        }
    };

    // ---- what is sent ----

    [Fact]
    public async Task T41_TheSecurityPartSendsOnlyResourceGraphQueriesAndOneGetOfRoleAssignments()
    {
        var run = await WithRisk().RunAsync();
        Assert.All(run.Requests, r => Assert.Equal(("https", "management.azure.com", 443), (r.Uri.Scheme, r.Uri.Host, r.Uri.Port)));
        var security = run.Requests.Where(r => SecAzure.IsSecurity(SecAzure.Source(r))).ToArray();
        // Five reads for every type, and for a machine the read of its own row. That row did not come back here, so the chain ends.
        Assert.Equal(6, security.Length);
        Assert.Equal(["alerts", "assessments", "config", "plans", "policy", "roles"], security.Select(SecAzure.Source).Order());
        Assert.All(security, r => Assert.True(
            (r.Method == "POST" && r.Path == Graph) ||
            (r.Method == "GET" && r.Path == Sec.Vm + "/providers/Microsoft.Authorization/roleAssignments" && r.Query == "?api-version=2022-04-01&$filter=atScope()"),
            $"{r.Method} {r.Path}"));
        // The queries are sent to the resource's subscription only, with paging on and nothing that shortens the result.
        Assert.All(security.Where(r => r.Method == "POST"), r =>
        {
            Assert.Equal([Azops.Sub], r.Json().GetProperty("subscriptions").EnumerateArray().Select(s => s.GetString()));
            Assert.Equal(1000, r.Json().GetProperty("options").GetProperty("$top").GetInt32());
        });

        Assert.True(AzureOperations.SecurityAllowed(RequestMethod.Post, new("https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01")));
        foreach (var (method, uri) in new[]
        {
            (RequestMethod.Post, $"https://management.azure.com{Sec.Vm}/listKeys?api-version=2024-01-01"),
            (RequestMethod.Post, $"https://management.azure.com{Sec.Vm}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01"),
            (RequestMethod.Put, $"https://management.azure.com{Sec.Vm}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01"),
            (RequestMethod.Delete, $"https://management.azure.com{Sec.Vm}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01"),
            (RequestMethod.Get, $"https://management.azure.com{Sec.Vm}?api-version=2024-01-01"),
            (RequestMethod.Get, "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01"),
            (RequestMethod.Get, $"https://graph.microsoft.com{Sec.Vm}/providers/Microsoft.Authorization/roleAssignments"),
            (RequestMethod.Get, $"http://management.azure.com{Sec.Vm}/providers/Microsoft.Authorization/roleAssignments"),
            (RequestMethod.Get, $"https://vault-example.vault.azure.net/secrets/example"),
        })
            Assert.False(AzureOperations.SecurityAllowed(method, new(uri)), $"{method} {uri}");
    }

    [Fact]
    public void T42_EverySecurityQueryReadsNamedFieldsOnlyAndIsOrderedAndWhole()
    {
        var names = typeof(Kql).Assembly.GetManifestResourceNames().Select(n => Regex.Match(n, @"(check-sec-[a-z-]+)\.kql$")).Where(m => m.Success)
            .Select(m => m.Groups[1].Value).Order().ToArray();
        Assert.Equal(["check-sec-alerts", "check-sec-assessments", "check-sec-config-keyvault", "check-sec-config-sql", "check-sec-config-storage", "check-sec-config-vm", "check-sec-config-web", "check-sec-config-webconfig",
            "check-sec-network-nics", "check-sec-network-related", "check-sec-policy", "check-sec-pricings"], names);
        foreach (var name in names)
        {
            var text = name switch
            {
                "check-sec-pricings" => Kql.Load(name).Text,
                "check-sec-alerts" => Kql.Load(name, ("id", "'x'"), ("start", "datetime(2026-01-01)"), ("end", "datetime(2026-01-02)")).Text,
                "check-sec-network-nics" or "check-sec-network-related" => Kql.Load(name, ("ids", "'x'")).Text,
                _ => Kql.Load(name, ("id", "'x'")).Text
            };
            if (name is "check-sec-config-vm" or "check-sec-network-nics" or "check-sec-network-related")
            {
                // These three give one row for each item of a list. Resource Graph expands 128 items unless a limit is named, so the
                // limit is named, and the length of the list in Azure is returned with every row: azops compares it with the rows it got.
                Assert.Equal(1, Regex.Count(text, @"\| mv-expand item = items limit 400\n"));
                Assert.Matches(@"\| project id, type = tolower\(type\), (nicCount|ipConfigurationCount|itemCount),", text);
                Assert.DoesNotContain("mv-apply", text);
                text = text.Replace("| mv-expand item = items limit 400\n", "| mv-expand item = items\n");
                // The one field of osProfile that is read says whether password sign-in is off. It is a flag, not a password.
                if (name == "check-sec-config-vm")
                {
                    Assert.Equal(1, Regex.Count(text, "(?i)osProfile"));
                    Assert.Equal(2, Regex.Count(text, "(?i)password"));
                    Assert.Contains("disablePasswordAuthentication = properties.osProfile.linuxConfiguration.disablePasswordAuthentication", text);
                    text = text.Replace("disablePasswordAuthentication", "flag");
                }
                Assert.DoesNotMatch(@"(?i)osProfile(?!\.linuxConfiguration\.flag)|extension|settings|properties\.ipAddress\b|macAddress|fqdn|ipTags|resourceGuid", text);
            }
            // "properties" is always followed by a field name; the whole bag is never projected.
            Assert.DoesNotMatch(@"\bproperties\b(?!\.[A-Za-z])", text);
            Assert.DoesNotMatch(@"(?i)customData|userData|adminPassword|protectedSettings|appSettings|connectionString|ExtendedProperties|Entities|additionalData|description|remediation", text);
            // Nothing that is a secret, an address or the name of a person: keys, the site configuration, the rules themselves, the administrator's login.
            Assert.DoesNotMatch(@"(?i)keys?|secret|password|siteConfig|administrators\.login|administratorLogin|ipRules(?!\))|virtualNetworkRules(?!\))|accessPolicies(?!\))|tenantId|principalId|vaultUri|primaryEndpoints", text);
            Assert.DoesNotMatch(@"(?i)\b(top|take|limit|summarize|sample|distinct)\b", text);
            Assert.Matches(@"\| order by id asc(,| *$)", text.Split('\n')[^1]);
            Assert.Equal(1, Regex.Count(text, @"\| project "));
            Assert.DoesNotMatch(@"\bproject-away\b|\bproject-keep\b|\| extend [^|]*pack_all|bag_", text);
        }
    }

    // ---- what is printed ----

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task T43_FieldsThatAreNotOutputNeverReachTheOutput(bool json)
    {
        var extra = $$"""
            "description":"{{Marker}}","remediationDescription":"{{Marker}}","properties":{"note":"{{Marker}}","ExtendedProperties":{"x":"{{Marker}}"},"Entities":[{"Address":"{{Marker}}"}]},"additionalData":{"x":"{{Marker}}"},"{{Marker}}":"{{Marker}}"
            """;
        var role = (int n) => Sec.Role(n, $"/subscriptions/{Azops.Sub}").Replace("\"principalType\"", $"\"condition\":\"{Marker}\",\"description\":\"{Marker}\",\"createdBy\":\"{Marker}\",\"principalType\"");
        var azure = new SecAzure
        {
            On = (source, r, n) => source switch
            {
                "plans" => Sec.Graph([With(Sec.Plan("VirtualMachines", "Standard"), extra)]),
                "assessments" => n == 1 ? Sec.Graph([With(Sec.Assessment("k1", "Example A"), extra)], 2, "page-2") : Sec.Graph([With(Sec.Assessment("k2", "Example B"), extra)], 2),
                "alerts" => n == 1 ? Sec.Graph([With(Sec.Alert("/alerts/1", "Example alert one"), extra)], 2, "page-2") : Sec.Graph([With(Sec.Alert("/alerts/2", "Example alert two"), extra)], 2),
                "policy" => n == 1 ? Sec.Graph([With(Sec.Policy(), extra)], 2, "page-2") : Sec.Graph([With(Sec.Policy(assignment: "/assignments/a2"), extra)], 2),
                _ => n == 1 ? Sec.List([role(1)], r.Uri + "&$skiptoken=next") : Sec.List([role(2)])
            }
        };
        var run = await azure.RunAsync(json);
        Assert.Equal(0, run.Exit);
        Assert.DoesNotContain(Marker, run.Out + run.Error);
        // The later pages were read and are in the report.
        Assert.Contains(json ? "Example B" : "\"Example B\" [High]", run.Out);
        Assert.Contains("Example alert two", run.Out);
        Assert.Equal(2, SecAzure.Sent(run, "roles"));
        Assert.Equal(2, SecAzure.Sent(run, "policy"));
    }

    public static TheoryData<string, string> Secrets => new()
    {
        { "198.51.100.23", "198.51.100" }, { "2001:db8:85a3::8a2e:370:7334", "2001:db8" }, { "203.0.113.0/24", "203.0.113" },
        { "11111111-2222-3333-4444-555555555555", "2222-3333" }, { "someone@example.com", "someone@" },
        { "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJleGFtcGxlIn0.c2lnbmF0dXJlLWV4YW1wbGUtMTIzNDU2", "eyJhbGci" },
        { "AccountKey=Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMTIzNDU2Nzg5MA==", "Zm9vYmFy" },
        { "https://example.blob.core.windows.net/c?sv=2024-01-01&sig=abcDEF123456789%2Fxyz%3D", "abcDEF123456789" },
        { "0123456789abcdef0123456789abcdef01234567", "0123456789abcdef0123" },
        // Test 74: values in quotes, a bearer token, and a long value.
        { "key=\"s3cr3tValue-In-Quotes-01\"", "s3cr3tValue" }, { "password='s3cr3tValue-In-Quotes-02'", "s3cr3tValue" },
        { "Authorization: Bearer abcDEF0123456789abcDEF0123456789", "abcDEF0123456789" },
        // Shorter than the length at which any long run is masked, so only the Bearer rule can catch it.
        { "Bearer abC123dEf456Ghi789", "abC123dEf456" },
        { "token=" + "Ab1" + new string('x', 200) + "Zz9", "xxxxxxxx" },
    };

    [Theory]
    [MemberData(nameof(Secrets))]
    public async Task T44_T74_ASecretInANameIsMaskedInTheTextAndTheJsonOnEveryPage(string secret, string fragment)
    {
        var name = $"Example before {secret} after";
        foreach (var json in new[] { false, true })
        {
            var azure = new SecAzure
            {
                On = (source, _, n) => source switch
                {
                    "assessments" => n == 1 ? Sec.Graph([Sec.Assessment("k1", name)], 2, "page-2") : Sec.Graph([Sec.Assessment("k2", "Later " + name)], 2),
                    "alerts" => n == 1 ? Sec.Graph([Sec.Alert("/alerts/1", name)], 2, "page-2") : Sec.Graph([Sec.Alert("/alerts/2", "Later " + name)], 2),
                    "policy" => n == 1 ? Sec.Graph([Sec.Policy(assignmentName: name, definitionName: name)], 2, "page-2")
                        : Sec.Graph([Sec.Policy(assignment: "/assignments/a2", assignmentName: "Later " + name, definitionName: "Later " + name)], 2),
                    _ => null
                }
            };
            var run = await azure.RunAsync(json);
            var all = run.Out + run.Error;
            Assert.DoesNotContain(fragment, all);
            Assert.DoesNotContain(secret, all);
            Assert.Contains("Example before", all);
            Assert.Contains("Later Example before", all);
            Assert.Contains("[masked]", all);
            Assert.Equal("", run.Error);
        }
        var clean = SafeText.From(name).Value;
        Assert.DoesNotContain(fragment, clean);
        Assert.StartsWith("Example before ", clean);
        Assert.Contains("[masked]", clean);
        Assert.True(clean.Length <= 123);
    }

    [Fact]
    public void T45_T74_ASecretAcrossTheCutIsMaskedBeforeTheTextIsCut()
    {
        foreach (var secret in new[] { "Bearer abcDEF0123456789abcDEF0123456789", "sig=abcDEF0123456789abcDEF0123456789", "key=\"abcDEF0123456789 abcDEF0123456789\"",
            "0123456789abcdef0123456789abcdef01234567", "someone.with.a.long.name@example.com", "11111111-2222-3333-4444-555555555555" })
            for (var lead = 85; lead <= 125; lead++)
            {
                var words = string.Concat(Enumerable.Repeat("word ", 40))[..lead];
                var clean = SafeText.From(words + " " + secret + " tail").Value;
                Assert.True(clean.Length <= 123, clean);
                Assert.DoesNotContain("abcDEF", clean);
                Assert.DoesNotContain("0123456789ab", clean);
                Assert.DoesNotContain("example.com", clean);
                Assert.DoesNotContain("2222-3333", clean);
                Assert.StartsWith(words[..80], clean);
            }
    }

    [Fact]
    public void T46_ControlCharactersAreRemovedAndAnOrdinaryNameIsKept()
    {
        Assert.Equal("allow-rdp-from-office", SafeText.From("allow-rdp-from-office").Value);
        Assert.Equal("Management ports should be closed on your virtual machines", SafeText.From("Management ports should be closed on your virtual machines").Value);
        Assert.Equal("line one line two", SafeText.From("line one\r\n\tline two").Value);
        Assert.Equal("red text", SafeText.From("\u001b[31mred\u001b[0m text").Value);
        Assert.Equal("abc def", SafeText.From("abc\u202E\u2066 \u200Bdef\u2069\u0000\u0007").Value);
        var longName = SafeText.From(string.Concat(Enumerable.Repeat("word ", 100))).Value;
        Assert.Equal(123, longName.Length);
        Assert.EndsWith("...", longName);
        Assert.Equal("", SafeText.From("\u001b[2J\u0000").Value);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task T46_ANameWithControlCharactersIsCleanInTheReport(bool json)
    {
        var azure = new SecAzure
        {
            On = (source, _, _) => source == "assessments"
                ? Sec.Graph([Sec.Assessment("k1", "first\nSecurity: Complete\u001b[2K\u202Esecond " + new string('n', 500)), Sec.Assessment("k2", "allow-rdp-from-office")]) : null
        };
        var run = await azure.RunAsync(json);
        Assert.DoesNotContain('\u001b', run.Out);
        Assert.DoesNotContain('\u202E', run.Out);
        Assert.DoesNotContain("\\u001b", run.Out, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\\u202e", run.Out, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(new string('n', 121), run.Out);
        Assert.Contains("first Security: Complete", run.Out);
        Assert.Contains("allow-rdp-from-office", run.Out);
        if (!json)
            Assert.Single(run.Lines, l => l.StartsWith("  Security: ", StringComparison.Ordinal) && !l.Contains("confirmed risk items", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task T47_AnErrorReplyGivesAStatusAndACodeFromTheKnownSetOnly(bool json)
    {
        var azure = new SecAzure
        {
            On = (source, _, _) => source switch
            {
                "roles" => RecordingHandler.Reply(HttpStatusCode.Forbidden, $$"""{"error":{"code":"AuthorizationFailed","message":"{{Marker}} for principal 11111111-2222-3333-4444-555555555555"} }"""),
                "assessments" => RecordingHandler.Reply(HttpStatusCode.Forbidden, $$"""{"error":{"code":"{{Marker}} Bearer abcDEF0123456789abcDEF0123456789","message":"{{Marker}}"} }"""),
                "policy" => RecordingHandler.Reply(HttpStatusCode.BadRequest, $"<html>{Marker}</html>"),
                "alerts" => RecordingHandler.Reply(HttpStatusCode.OK, $"not json {Marker}"),
                _ => null
            }
        };
        var run = await azure.RunAsync(json);
        Assert.Equal(0, run.Exit);
        var all = run.Out + run.Error;
        Assert.DoesNotContain(Marker, all);
        Assert.DoesNotContain("abcDEF", all);
        Assert.DoesNotContain("2222-3333", all);
        if (json)
        {
            Assert.Equal(("Denied", 403, "AuthorizationFailed"), (State(run, "RoleAssignments"), SecAzure.SourceOf(run, "RoleAssignments").GetProperty("httpStatus").GetInt32(), SecAzure.SourceOf(run, "RoleAssignments").GetProperty("code").GetString()));
            Assert.Equal(("Denied", "Unrecognized"), (State(run, "DefenderAssessments"), SecAzure.SourceOf(run, "DefenderAssessments").GetProperty("code").GetString()));
            Assert.Equal("Failed", State(run, "PolicyStates"));
            Assert.Equal("Failed", State(run, "DefenderAlerts"));
        }
        else
        {
            Assert.Contains("  - Role assignments at or above this scope: Denied (HTTP 403, AuthorizationFailed). The service refused the read.", run.Lines);
            Assert.Contains("  - Defender assessments: Denied (HTTP 403, Unrecognized). The service refused the read.", run.Lines);
        }
    }

    [Fact]
    public async Task T49_NoPrincipalIsPrintedAndTheHealthReportKeepsTheResourceIdAndName()
    {
        foreach (var json in new[] { false, true })
        {
            var run = await WithRisk().RunAsync(json);
            Assert.DoesNotContain("00000000beef", run.Out);
            Assert.DoesNotContain("principalId", run.Out);
            Assert.DoesNotContain("roleAssignments/", run.Out);
            Assert.DoesNotContain(Sec.Owner, run.Out);
            Assert.Contains("vm-app-01", run.Out);
            if (json)
                Assert.Equal(Sec.Vm, run.Json().GetProperty("query").GetProperty("resourceId").GetString());
            else
                Assert.Contains("No availability or operations problem found with vm-app-01", run.Out);
        }
    }

    // ---- paging ----

    [Fact]
    public async Task T04_AnAssessmentListThatStopsEarlyKeepsItsRowsAndSaysItIsNotComplete()
    {
        static HttpResponseMessage First() => Sec.Graph([Sec.Assessment("k1", "Example A"), Sec.Assessment("k2", "Example B", "Healthy")], "page-2");
        foreach (var (second, sent) in new (Func<HttpResponseMessage>?, int)[]
        {
            (() => RecordingHandler.Error(HttpStatusCode.InternalServerError, "InternalServerError"), 3),   // the later page fails, twice
            (() => Sec.Graph([Sec.Assessment("k3", "Example C", "Healthy")], "page-2"), 2),                // the token comes back again
            (null, 1),                                                                                      // cut short, and no token
        })
        {
            var azure = new SecAzure
            {
                On = (source, _, n) => source != "assessments" ? null
                    : second is null ? Sec.Graph([Sec.Assessment("k1", "Example A"), Sec.Assessment("k2", "Example B", "Healthy")], truncated: true)
                    : n == 1 ? First() : second()
            };
            var run = await azure.RunAsync(json: true);
            Assert.Equal("PagingIncomplete", State(run, "DefenderAssessments"));
            Assert.Equal(sent, SecAzure.Sent(run, "assessments"));
            Assert.Equal("Partial", Status(run));
            var security = run.Json().GetProperty("security");
            Assert.Equal("Example A", security.GetProperty("findings")[0].GetProperty("name").GetString());
            Assert.DoesNotContain(security.GetProperty("checkedNoneFound").EnumerateArray(), _ => true);
            Assert.Equal(0, run.Exit);
        }
    }

    [Fact]
    public async Task T05_T70_AlertsAreReadToTheLastPageAndAReplyInAnotherFormIsAFailure()
    {
        var paged = new SecAzure
        {
            On = (source, r, n) => source != "alerts" ? null : n == 1 ? Sec.Graph([Sec.Alert("/alerts/1", "Example one")], 3, "page-2")
                : r.Json().GetProperty("options").GetProperty("$skipToken").GetString() == "page-2" ? Sec.Graph([Sec.Alert("/alerts/2", "Example two"), Sec.Alert("/alerts/1", "Example one")], 3) : null
        };
        var run = await paged.RunAsync(json: true);
        Assert.Equal(("Complete", 3), (State(run, "DefenderAlerts"), Rows(run, "DefenderAlerts")));
        Assert.Equal(2, SecAzure.SourceOf(run, "DefenderAlerts").GetProperty("pages").GetInt32());
        // The alert that came back on both pages is one alert.
        Assert.Equal(2, run.Json().GetProperty("security").GetProperty("alerts").GetArrayLength());

        foreach (var body in new[] { """{"totalRecords":1}""", """{"data":{"rows":[]}}""", """{"data":["text"]}""", """{"data":[[1,2]]}""", """{"data":[],"$skipToken":5}""", "[]" })
        {
            var bad = new SecAzure { On = (source, _, _) => source == "alerts" ? RecordingHandler.Ok(body) : null };
            var result = await bad.RunAsync(json: true);
            // A row that is not an object is counted and not used; the reply then can't prove that it is whole.
            Assert.Equal(body.Contains("\"data\":[\"text\"]") || body.Contains("[[1,2]]") ? "PagingIncomplete" : "Failed", State(result, "DefenderAlerts"));
            Assert.Equal("Partial", Status(result));
            Assert.Equal(0, result.Exit);
        }
    }

    [Fact]
    public async Task T07_RoleAssignmentsAreCompleteOnlyAfterTheLastPage()
    {
        var sub = $"/subscriptions/{Azops.Sub}";
        var paged = new SecAzure
        {
            On = (source, r, n) => source != "roles" ? null : n == 1 ? Sec.List([Sec.Role(1, sub)], r.Uri + "&$skiptoken=p2")
                : n == 2 ? Sec.List([Sec.Role(2, sub)], r.Uri.ToString().Replace("p2", "p3")) : Sec.List([Sec.Role(3, sub)])
        };
        var run = await paged.RunAsync(json: true);
        Assert.Equal(("Complete", 3, 3), (State(run, "RoleAssignments"), Rows(run, "RoleAssignments"), SecAzure.Sent(run, "roles")));
        Assert.Equal(3, run.Json().GetProperty("security").GetProperty("roleAssignments").GetProperty("total").GetInt32());

        var denied = new SecAzure { On = (source, _, _) => source == "roles" ? RecordingHandler.Error(HttpStatusCode.Forbidden, "AuthorizationFailed") : null };
        var text = await denied.RunAsync();
        Assert.DoesNotMatch(@"\b0 role assignment", text.Out);
        Assert.Contains("  - Not read; see Not checked. No number is given, because none is known.", text.Lines);
        var json = await denied.RunAsync(json: true);
        Assert.False(json.Json().GetProperty("security").TryGetProperty("roleAssignments", out var roles) && roles.ValueKind != JsonValueKind.Null);

        // A later page that fails leaves a count that is not given as the total.
        var broken = new SecAzure
        {
            On = (source, r, n) => source != "roles" ? null : n == 1 ? Sec.List([Sec.Role(1, sub)], r.Uri + "&$skiptoken=p2") : RecordingHandler.Error(HttpStatusCode.Forbidden, "AuthorizationFailed")
        };
        var part = await broken.RunAsync(json: true);
        Assert.Equal("PagingIncomplete", State(part, "RoleAssignments"));
    }

    private static readonly Uri Origin = new($"https://management.azure.com{Sec.Vm}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=atScope()");

    [Theory]
    [InlineData("https://management.azure.com{path}?api-version=2022-04-01&$filter=atScope()&$skiptoken=abc", true)]
    [InlineData("https://management.azure.com{path}?$skiptoken=abc&$filter=atScope()&api-version=2022-04-01", true)]
    [InlineData("https://MANAGEMENT.azure.com:443{path}?api-version=2022-04-01&%24filter=atScope%28%29&%24skipToken=abc", true)]
    // Test 48: another host, or another API on the same host.
    [InlineData("https://example.org{path}?api-version=2022-04-01&$filter=atScope()&$skiptoken=abc", false)]
    [InlineData("https://management.azure.com.example.org{path}?api-version=2022-04-01&$filter=atScope()&$skiptoken=abc", false)]
    [InlineData("https://management.azure.com/subscriptions/00000000-0000-0000-0000-000000000001/providers/Microsoft.Storage/storageAccounts/example/listKeys?api-version=2022-04-01&$filter=atScope()", false)]
    [InlineData("https://management.azure.com/subscriptions/00000000-0000-0000-0000-000000000002/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=atScope()&$skiptoken=abc", false)]
    // Test 73: the scheme, the port, the path after it is made normal, and the query parameters.
    [InlineData("http://management.azure.com{path}?api-version=2022-04-01&$filter=atScope()&$skiptoken=abc", false)]
    [InlineData("https://management.azure.com:8443{path}?api-version=2022-04-01&$filter=atScope()&$skiptoken=abc", false)]
    [InlineData("https://user@management.azure.com{path}?api-version=2022-04-01&$filter=atScope()&$skiptoken=abc", false)]
    [InlineData("https://management.azure.com{path}/../roleDefinitions?api-version=2022-04-01&$filter=atScope()&$skiptoken=abc", false)]
    [InlineData("https://management.azure.com{path}/..%2F..%2Fproviders/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=atScope()", false)]
    [InlineData("https://management.azure.com{path}%2F..%2FroleDefinitions?api-version=2022-04-01&$filter=atScope()&$skiptoken=abc", false)]
    [InlineData("https://management.azure.com/x/..{path}/listKeys?api-version=2022-04-01&$filter=atScope()", false)]
    [InlineData("https://management.azure.com{path}?api-version=2015-07-01&$filter=atScope()&$skiptoken=abc", false)]
    [InlineData("https://management.azure.com{path}?api-version=2022-04-01&$skiptoken=abc", false)]
    [InlineData("https://management.azure.com{path}?api-version=2022-04-01&$filter=principalId eq 'x'&$skiptoken=abc", false)]
    [InlineData("https://management.azure.com{path}?api-version=2022-04-01&$filter=atScope()&$filter=x&$skiptoken=abc", false)]
    [InlineData("https://management.azure.com{path}?api-version=2022-04-01&$filter=atScope()&$expand=principal&$skiptoken=abc", false)]
    [InlineData("https://management.azure.com{path}?api-version=2022-04-01&$filter=atScope()&$skiptoken=abc#fragment", false)]
    [InlineData("https://management.azure.com\\@example.org{path}?api-version=2022-04-01&$filter=atScope()", false)]
    [InlineData("//example.org{path}?api-version=2022-04-01&$filter=atScope()", false)]
    [InlineData("{path}?api-version=2022-04-01&$filter=atScope()&$skiptoken=abc", false)]
    [InlineData("", false)]
    public async Task T48_T73_ANextLinkIsFollowedOnlyToTheSameListOfTheSameHost(string link, bool followed)
    {
        link = link.Replace("{path}", Origin.AbsolutePath);
        // A link with the same path that leaves a normalized path elsewhere is caught by the path comparison.
        Assert.Equal(followed, AzureOperations.SecurityNextLink(Origin, link) is not null);

        var sub = $"/subscriptions/{Azops.Sub}";
        var azure = new SecAzure { On = (source, _, n) => source != "roles" ? null : n == 1 ? Sec.List([Sec.Role(1, sub)], link) : Sec.List([Sec.Role(2, sub)]) };
        var run = await azure.RunAsync(json: true);
        if (link.Length == 0)
        {
            // No link: the list ended.
            Assert.Equal(("Complete", 1), (State(run, "RoleAssignments"), run.Requests.Count(r => r.Method == "GET" && r.Path.Contains("roleAssign", StringComparison.OrdinalIgnoreCase))));
            return;
        }
        Assert.Equal(followed ? "Complete" : "PagingIncomplete", State(run, "RoleAssignments"));
        Assert.Equal(followed ? 2 : 1, Rows(run, "RoleAssignments"));
        // Nothing was sent anywhere else: every request of the run is one the handler knows, on the one host.
        Assert.All(run.Requests, r => Assert.Equal("management.azure.com", r.Uri.Host));
        Assert.DoesNotContain(run.Requests, r => SecAzure.Source(r) == "other");
        Assert.Equal(followed ? 2 : 1, SecAzure.Sent(run, "roles"));
        Assert.Equal(followed ? "Complete" : "Partial", followed ? State(run, "RoleAssignments") : Status(run));
    }

    // ---- kept apart from the health report ----

    private static void SecurityStartedAfterHealthEnded(SecAzure azure)
    {
        var events = azure.Events.ToArray();
        var firstSecurity = Array.FindIndex(events, e => SecAzure.IsSecurity(e.Source));
        var lastHealth = Array.FindLastIndex(events, e => !SecAzure.IsSecurity(e.Source));
        Assert.True(firstSecurity > 0, "No security request was sent.");
        Assert.True(lastHealth < firstSecurity, string.Join(", ", events));
        Assert.Equal("replied", events[lastHealth].What);
        Assert.Equal(6, events.Count(e => SecAzure.IsSecurity(e.Source) && e.What == "sent"));
    }

    [Fact]
    public async Task T50_TheFirstSecurityRequestIsSentAfterTheLastHealthReply()
    {
        var plain = WithRisk();
        await plain.RunAsync();
        SecurityStartedAfterHealthEnded(plain);

        // The health reads have a later page.
        var paged = WithRisk();
        paged.Health = (source, r, n) => source == "activity" && n == 1 ? RecordingHandler.Ok($$"""{"value":[],"nextLink":{{JsonSerializer.Serialize(r.Uri + "&$skiptoken=more")}}}""") : null;
        var pagedRun = await paged.RunAsync();
        Assert.Equal(2, SecAzure.Sent(pagedRun, "activity"));
        SecurityStartedAfterHealthEnded(paged);

        // A health read is throttled and succeeds when it is tried again.
        foreach (var throttledSource in new[] { "changes", "diagnostics", "subscription" })
        {
            var throttled = WithRisk();
            throttled.Health = (source, _, n) => source == throttledSource && n == 1 ? Throttled(1) : null;
            var run = await throttled.RunAsync(retries: 2);
            Assert.Equal(2, SecAzure.Sent(run, throttledSource));
            Assert.StartsWith("azops check | Complete", run.Out);
            SecurityStartedAfterHealthEnded(throttled);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task T51_T52_T71_TheHealthReportIsTheSameWhateverTheSecurityPartDoes(bool throttledHealth)
    {
        CancellationTokenSource? budget = null;
        var cases = new (string Name, Func<SecAzure> Make, Action<CancellationTokenSource, TimeSpan>? Budget, string Status)[]
        {
            ("no rows", () => new SecAzure(), null, "Complete"),
            ("all read", AllRead, null, "Complete"),
            ("risk", WithRisk, null, "Complete"),
            ("time out", () => new SecAzure { OnAsync = async (_, _, _, ct) => { budget!.Cancel(); await Task.Delay(Timeout.Infinite, ct); return null; } }, (source, _) => budget = source, "Partial"),
            ("exception", () => new SecAzure { On = (_, _, _) => throw new InvalidOperationException(Marker) }, null, "NotChecked"),
            ("null reference", () => new SecAzure { On = (_, _, _) => throw new NullReferenceException(Marker) }, null, "Partial"),
            // Test 71: a cancellation that is not the user's, and a 401.
            ("cancelled by something else", () => new SecAzure { On = (_, _, _) => throw new OperationCanceledException(Marker) }, null, "Partial"),
            ("task cancelled", () => new SecAzure { On = (_, _, _) => throw new TaskCanceledException(Marker) }, null, "Partial"),
            ("401", () => new SecAzure { On = (_, _, _) => RecordingHandler.Error(HttpStatusCode.Unauthorized, "InvalidAuthenticationToken") }, null, "Partial"),
            ("403", () => new SecAzure { On = (_, _, _) => RecordingHandler.Error(HttpStatusCode.Forbidden, "AuthorizationFailed") }, null, "Partial"),
            ("429", () => new SecAzure { On = (_, _, _) => Throttled() }, null, "Partial"),
            ("bad body", () => new SecAzure { On = (_, _, _) => RecordingHandler.Ok("{") }, null, "Partial"),
        };
        string? text = null, json = null;
        foreach (var (name, make, start, status) in throttledHealth ? cases[..5] : cases)
        {
            foreach (var asJson in new[] { false, true })
            {
                var azure = make();
                if (throttledHealth)
                    azure.Health = (source, _, n) => source == "changes" && n == 1 ? Throttled(1) : null;
                var run = await azure.RunAsync(asJson, retries: throttledHealth ? 2 : 0, securityBudget: start);
                Assert.True(run.Exit == 0, $"{name}: exit {run.Exit}");
                Assert.Equal("", run.Error);
                Assert.DoesNotContain(Marker, run.Out);
                Assert.DoesNotContain("no result", run.Out, StringComparison.OrdinalIgnoreCase);
                if (asJson)
                {
                    Assert.Equal(status, Status(run));
                    Assert.Equal(("Complete", "Healthy"), (run.Json().GetProperty("status").GetString(), run.Json().GetProperty("verdict").GetString()));
                    Assert.False(run.Json().GetProperty("timing").GetProperty("deadlineHit").GetBoolean());
                    json ??= Sec.HealthJson(run.Out);
                    Assert.True(json == Sec.HealthJson(run.Out), $"{name}: the health part of the JSON changed.");
                }
                else
                {
                    Assert.Contains($"  Security: {status} (", run.Out);
                    // One sentence of the health part names the security part: where the role assignments that are visible
                    // now are counted. It is the only one, it is there once, and it is the same in every case.
                    var health = Sec.HealthPart(run.Out);
                    Assert.Single(health.Split('\n'), l => l.EndsWith(" " + ResourceCheck.RolesAboveSeeSecurity, StringComparison.Ordinal));
                    Assert.DoesNotContain("Security", health.Replace("Security Reader", "").Replace(ResourceCheck.RolesAboveSeeSecurity, ""));
                    Assert.Contains("azops check | Complete", health);
                    Assert.Contains("  - Diagnostic settings: Queried.", health);
                    text ??= health;
                    Assert.True(text == health, $"{name}: the health part of the text changed.\n{health}");
                }
            }
        }
    }

    [Fact]
    public async Task T55_AShortenedOrScopeLimitedSecurityReplyDoesNotMarkTheHealthReads()
    {
        var plain = await new SecAzure().RunAsync();
        var azure = new SecAzure
        {
            On = (source, _, _) => source switch
            {
                "assessments" => Sec.Graph([Sec.Assessment("k1", "Example A", "Healthy")], null, true, ("x-ms-tenant-subscription-limit-hit", "true")),
                "policy" => Sec.Graph([Sec.Policy("Compliant")], null, false, ("x-ms-tenant-subscription-limit-hit", "true")),
                "plans" => Sec.Graph([Sec.Plan("VirtualMachines", "Free")], null, false, ("x-ms-tenant-subscription-limit-hit", "true")),
                _ => null
            }
        };
        var text = await azure.RunAsync();
        Assert.Equal(Sec.HealthPart(plain.Out), Sec.HealthPart(text.Out));
        Assert.StartsWith("azops check | Complete", text.Out);
        Assert.Equal(0, text.Exit);
        var json = await azure.RunAsync(json: true);
        Assert.Equal(Sec.HealthJson((await new SecAzure().RunAsync(json: true)).Out), Sec.HealthJson(json.Out));
        Assert.Equal(("PagingIncomplete", "ScopePartial", "ScopePartial"), (State(json, "DefenderAssessments"), State(json, "PolicyStates"), State(json, "DefenderPlans")));
        Assert.Equal("Partial", Status(json));
        // Neither is a result of "none found".
        Assert.Equal(0, json.Json().GetProperty("security").GetProperty("checkedNoneFound").GetArrayLength());
    }

    [Fact]
    public async Task T58_AResourceThatWasNotFoundGetsNoSecurityRequest()
    {
        foreach (var json in new[] { false, true })
        {
            var azure = new SecAzure { Exists = false };
            var run = await azure.RunAsync(json);
            Assert.Equal(2, run.Exit);
            Assert.DoesNotContain(run.Requests, r => SecAzure.IsSecurity(SecAzure.Source(r)));
            if (json)
                Assert.Equal(("NotChecked", "ResourceNotConfirmed"), (Status(run), run.Json().GetProperty("security").GetProperty("reason").GetString()));
            else
                Assert.Contains("  Security: NotChecked (the resource was not confirmed to exist)", run.Lines);
        }
    }

    // ---- the request limit, the retry and the time ----

    private sealed class Meter
    {
        private int now, most;
        public int Most => most;
        public async Task HoldAsync(CancellationToken ct)
        {
            var n = Interlocked.Increment(ref now);
            int seen;
            while (n > (seen = Volatile.Read(ref most)) && Interlocked.CompareExchange(ref most, n, seen) != seen) { }
            try { await Task.Delay(60, ct); }
            finally { Interlocked.Decrement(ref now); }
        }
    }

    [Theory]
    [InlineData(4, 2)]      // 4 left after the health reads, 2 kept back
    [InlineData(null, 3)]   // no quota header at all
    public async Task T53_SecurityQueriesInFlightStayWithinWhatIsAvailable(int? remaining, int most)
    {
        var meter = new Meter();
        var azure = new SecAzure
        {
            // Two pages each, so eight queries in all are counted one by one.
            OnAsync = async (source, _, n, ct) =>
            {
                if (source == "roles")
                    return null;
                await meter.HoldAsync(ct);
                var reply = n == 1 ? Sec.Graph([], "page-2") : Sec.Graph([]);
                // Resource Graph reports the quota on every reply. Here it is what the limit lets through at once.
                if (remaining is not null)
                {
                    reply.Headers.TryAddWithoutValidation("x-ms-user-quota-remaining", most.ToString());
                    reply.Headers.TryAddWithoutValidation("x-ms-user-quota-resets-after", "00:00:01");
                }
                return reply;
            },
            Stamp = (_, reply) =>
            {
                if (remaining is { } left)
                {
                    reply.Headers.TryAddWithoutValidation("x-ms-user-quota-remaining", left.ToString());
                    reply.Headers.TryAddWithoutValidation("x-ms-user-quota-resets-after", "00:00:01");
                }
            }
        };
        // The real clock: with a test clock, the wait for the reset time would end at once and let the next request go.
        var run = await Azops.RunAsync(["check", Sec.Vm, "--json"], azure.Handler());
        Assert.Equal(8, run.Requests.Count(r => SecAzure.Source(r) is "plans" or "assessments" or "alerts" or "policy"));
        // Never more than the limit. On a slow machine fewer can overlap; the exact numbers are in the tests of the gate itself.
        Assert.InRange(meter.Most, 1, most);
        Assert.Equal("Complete", Status(run));
    }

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
    public async Task T53_FiveRequestsThatWaitTogetherNeverAllGo()
    {
        var clock = new GateClock();
        var gate = new SecurityGate(4, clock.Now + TimeSpan.FromHours(1), () => clock.Now, (_, ct) => Task.Delay(Timeout.Infinite, ct));
        Assert.Equal(2, gate.Available);
        using var stop = new CancellationTokenSource();
        var entries = Enumerable.Range(0, 5).Select(_ => gate.EnterAsync(stop.Token)).ToArray();
        Assert.Equal(2, entries.Count(e => e.IsCompletedSuccessfully));
        Assert.Equal((0, 2), (gate.Available, gate.InFlight));
        // A reply that reports 0 left lets nobody else in.
        gate.Exit(await entries[0], 0, null);
        await Task.Delay(50);
        Assert.Equal(2, entries.Count(e => e.IsCompletedSuccessfully));
        Assert.Equal(1, gate.InFlight);
        // A reply without a header: the quota is known here, so it gives nothing back and nobody else gets in.
        gate.Exit(await entries[1], null, null);
        await Task.Delay(50);
        Assert.Equal(2, entries.Count(e => e.IsCompletedSuccessfully));
        Assert.Equal((0, 0), (gate.Available, gate.InFlight));
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Task.WhenAll(entries));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task T72_WithAlmostNothingLeftTheLimitStartsAtZeroAndOpensAfterTheResetTime(int remaining)
    {
        var clock = new GateClock();
        var start = clock.Now;
        var gate = new SecurityGate(remaining, start + TimeSpan.FromSeconds(4), () => clock.Now, clock.Delay);
        Assert.Equal(0, gate.Available);
        var ticket = await gate.EnterAsync(CancellationToken.None);
        // It waited for the reset time, once, and then one request went.
        Assert.Equal((TimeSpan.FromSeconds(4), 1), (clock.Now - start, clock.Waits));
        Assert.Equal((0, 1), (gate.Available, gate.InFlight));
        // That request's reply says what the new period has.
        gate.Exit(ticket, 14, TimeSpan.FromSeconds(5));
        Assert.Equal(14, gate.Available);
    }

    [Fact]
    public async Task T72_WithoutAnyQuotaHeaderEveryRequestIsSentWithoutWaiting()
    {
        var clock = new GateClock();
        var gate = new SecurityGate(null, null, () => clock.Now, clock.Delay);
        Assert.Equal(SecurityGate.WithoutHeader, gate.Available);
        for (var i = 0; i < 20; i++)
        {
            var ticket = await gate.EnterAsync(CancellationToken.None);
            gate.Exit(ticket, null, null);
        }
        Assert.Equal((0, 3, 0), (clock.Waits, gate.Available, gate.InFlight));

        // The same from start to end of a run: no header on any reply, and the run finishes inside its budget.
        var testClock = new TestClock(Sec.Now);
        var run = await WithRisk().RunAsync(json: true, clock: testClock);
        Assert.Equal("Complete", Status(run));
        Assert.Equal(Sec.Now, testClock.Now);
    }

    [Fact]
    public async Task T72_AReplyThatIsLateOrOutOfOrderNeverGivesQuotaBack()
    {
        var clock = new GateClock();
        var gate = new SecurityGate(10, clock.Now + TimeSpan.FromSeconds(5), () => clock.Now, clock.Delay);
        Assert.Equal(8, gate.Available);
        var first = await gate.EnterAsync(CancellationToken.None);
        var second = await gate.EnterAsync(CancellationToken.None);
        var third = await gate.EnterAsync(CancellationToken.None);
        Assert.Equal(5, gate.Available);
        // The request sent last is answered first and reports 3 left; one of those is for the request still on its way... two are.
        gate.Exit(third, 3, TimeSpan.FromSeconds(5));
        Assert.Equal(1, gate.Available);
        // The reply to the first request arrives late with a larger number. It is older than what was counted.
        gate.Exit(first, 9, TimeSpan.FromSeconds(5));
        Assert.Equal(1, gate.Available);
        // A newer reply with a larger number, before the reset time: the number does not go up.
        gate.Exit(second, 50, TimeSpan.FromSeconds(5));
        Assert.Equal(1, gate.Available);
        var fourth = await gate.EnterAsync(CancellationToken.None);
        Assert.Equal((0, 0, 1), (gate.Available, clock.Waits, gate.InFlight));

        // The fifth request waits for the reset time, then goes as the one request that asks what the new period has.
        var before = clock.Now;
        var fifth = await gate.EnterAsync(CancellationToken.None);
        Assert.Equal((TimeSpan.FromSeconds(5), 1), (clock.Now - before, clock.Waits));
        Assert.Equal(0, gate.Available);
        // The reply to the fourth request was sent before the reset: it can't set the number of the new period.
        gate.Exit(fourth, 40, TimeSpan.FromSeconds(5));
        Assert.Equal(0, gate.Available);
        gate.Exit(fifth, 7, TimeSpan.FromSeconds(5));
        Assert.Equal((7, 0), (gate.Available, gate.InFlight));
        // And after it the number only goes down again.
        var sixth = await gate.EnterAsync(CancellationToken.None);
        gate.Exit(sixth, 30, TimeSpan.FromSeconds(5));
        Assert.Equal(6, gate.Available);
    }

    [Fact]
    public void T72_AQuotaHeaderThatIsNotAPlainNumberIsNotUsed()
    {
        static Azure.Response Reply(string? left, string? after)
        {
            var response = new HeaderResponse();
            if (left is not null) response.Add("x-ms-user-quota-remaining", left);
            if (after is not null) response.Add("x-ms-user-quota-resets-after", after);
            return response;
        }
        Assert.Equal((12, TimeSpan.FromSeconds(5)), SecurityGate.Quota(Reply("12", "00:00:05")));
        Assert.Equal((0, null), SecurityGate.Quota(Reply("0", "soon")));
        Assert.Equal((3, null), SecurityGate.Quota(Reply("3", "-00:00:05")));
        Assert.Equal((3, null), SecurityGate.Quota(Reply("3", "2.00:00:00")));
        Assert.Equal((null, null), SecurityGate.Quota(Reply("-1", "00:00:05")));
        Assert.Equal((null, null), SecurityGate.Quota(Reply("many", "00:00:05")));
        Assert.Equal((null, null), SecurityGate.Quota(Reply(null, "00:00:05")));
    }

    [Fact]
    public async Task T54_WhenTheSecurityBudgetEndsTheReportIsPrintedWithEachSourceAsTimeout()
    {
        foreach (var json in new[] { false, true })
        {
            CancellationTokenSource? budget = null;
            TimeSpan given = default;
            var azure = new SecAzure { NetworkAsOthers = true, OnAsync = async (_, _, _, ct) => { budget!.Cancel(); await Task.Delay(Timeout.Infinite, ct); return null; } };
            var run = await azure.RunAsync(json, securityBudget: (source, time) => (budget, given) = (source, time));
            Assert.Equal(TimeSpan.FromSeconds(30), given);
            Assert.Equal(0, run.Exit);
            Assert.Equal("", run.Error);
            if (json)
            {
                Assert.All(run.Json().GetProperty("security").GetProperty("sources").EnumerateArray(), s => Assert.Equal("Timeout", s.GetProperty("state").GetString()));
                Assert.Equal("Partial", Status(run));
                Assert.Equal("Complete", run.Json().GetProperty("status").GetString());
                Assert.False(run.Json().GetProperty("timing").GetProperty("deadlineHit").GetBoolean());
            }
            else
            {
                Assert.StartsWith("azops check | Complete", run.Out);
                Assert.True(run.Lines.Contains("  Security: Partial (6 sources timed out; 4 setting checks not checked)"), string.Join("\n", run.Lines.Where(l => l.Contains("Security"))));
                Assert.DoesNotContain("--timeout", run.Out);
            }
        }
    }

    [Fact]
    public async Task T54_WithLessThanFiveSecondsLeftNoSecurityRequestIsSent()
    {
        foreach (var (spent, sent) in new[] { (145.5, false), (144.0, true) })
        {
            var clock = new TestClock(Sec.Now);
            TimeSpan? given = null;
            var azure = new SecAzure();
            azure.Stamp = (source, _) => { if (source == "resource") clock.Advance(TimeSpan.FromSeconds(spent)); };
            var run = await azure.RunAsync(json: true, clock: clock, securityBudget: (source, time) => given = time);
            Assert.Equal(TimeSpan.FromSeconds(150), clock.Timeout);
            Assert.Equal(0, run.Exit);
            Assert.Equal("Complete", run.Json().GetProperty("status").GetString());
            Assert.False(run.Json().GetProperty("timing").GetProperty("deadlineHit").GetBoolean());
            Assert.Equal(sent, run.Requests.Any(r => SecAzure.IsSecurity(SecAzure.Source(r))));
            if (sent)
            {
                // What is left of the time limit is the budget when it is less than 30 seconds.
                Assert.Equal(TimeSpan.FromSeconds(6), given);
                Assert.Equal("Complete", Status(run));
            }
            else
            {
                Assert.Null(given);
                Assert.Equal(("NotChecked", "Timeout"), (Status(run), run.Json().GetProperty("security").GetProperty("reason").GetString()));
            }
        }
    }

    [Fact]
    public async Task T56_ASecurityRequestIsSentTwiceAtMost()
    {
        string[] sources = ["plans", "assessments", "alerts", "policy", "roles", "config"];
        // Throttled every time: two sends each, then the source is a failure.
        var always = new SecAzure { NetworkAsOthers = true, On = (_, _, _) => Throttled() };
        var clock = new TestClock(Sec.Now);
        var run = await always.RunAsync(json: true, clock: clock, retries: 5);
        Assert.All(sources, s => Assert.Equal(2, SecAzure.Sent(run, s)));
        Assert.All(run.Json().GetProperty("security").GetProperty("sources").EnumerateArray(), s =>
            Assert.Equal(("Failed", 429), (s.GetProperty("state").GetString(), s.GetProperty("httpStatus").GetInt32())));
        Assert.Equal(0, run.Exit);

        // Throttled once: the second send is the answer.
        var once = new SecAzure { NetworkAsOthers = true, On = (source, _, n) => n == 1 ? Throttled(2) : source == "assessments" ? Sec.Graph([Sec.Assessment("k1", "Example A", "Healthy")]) : null };
        var second = await once.RunAsync(json: true, retries: 0);
        Assert.All(sources, s => Assert.Equal(2, SecAzure.Sent(second, s)));
        Assert.Equal(("Complete", "Complete"), (Status(second), State(second, "DefenderAssessments")));

        // A 500 and a network failure are tried once more too; a 400 is not.
        var mixed = new SecAzure
        {
            On = (source, _, _) => source switch
            {
                "plans" => RecordingHandler.Error(HttpStatusCode.InternalServerError, "InternalServerError"),
                "alerts" => throw new HttpRequestException("synthetic network failure"),
                "policy" => RecordingHandler.Error(HttpStatusCode.BadRequest, "BadRequest"),
                _ => null
            }
        };
        var third = await mixed.RunAsync(json: true);
        Assert.Equal((2, 2, 1), (SecAzure.Sent(third, "plans"), SecAzure.Sent(third, "alerts"), SecAzure.Sent(third, "policy")));
        Assert.Equal(("Failed", "Failed", "Failed"), (State(third, "DefenderPlans"), State(third, "DefenderAlerts"), State(third, "PolicyStates")));

        // Retry-After is longer than what is left of the budget: no second send, and the source timed out.
        foreach (var wait in new[] { 30, 31, 3600 })
        {
            var slow = new SecAzure { NetworkAsOthers = true, On = (_, _, _) => Throttled(wait) };
            var slowClock = new TestClock(Sec.Now);
            var fourth = await slow.RunAsync(json: true, clock: slowClock);
            Assert.All(sources, s => Assert.Equal(1, SecAzure.Sent(fourth, s)));
            Assert.All(fourth.Json().GetProperty("security").GetProperty("sources").EnumerateArray(), s => Assert.Equal("Timeout", s.GetProperty("state").GetString()));
            Assert.Equal(Sec.Now, slowClock.Now);
            Assert.False(fourth.Json().GetProperty("timing").GetProperty("deadlineHit").GetBoolean());
            Assert.Equal(0, fourth.Exit);
        }
        // A shorter one is followed. The test clock adds the waits of the six sources up, so each is 4 seconds: 24 of the 30.
        var shortWait = new SecAzure { NetworkAsOthers = true, On = (_, _, n) => n == 1 ? Throttled(4) : null };
        var shortClock = new TestClock(Sec.Now);
        var fifth = await shortWait.RunAsync(json: true, clock: shortClock);
        Assert.All(sources, s => Assert.Equal(2, SecAzure.Sent(fifth, s)));
        Assert.True(shortClock.Now - Sec.Now >= TimeSpan.FromSeconds(4));
        Assert.Equal("Complete", Status(fifth));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task T57_WhenTheUserCancelsTheSecurityRequestsStopAndTheCommandEndsAsItDidBefore(bool json)
    {
        using var user = new CancellationTokenSource();
        var cancelled = 0;
        var azure = new SecAzure
        {
            OnAsync = async (_, _, _, ct) =>
            {
                user.Cancel();
                try { await Task.Delay(Timeout.Infinite, ct); }
                catch (OperationCanceledException) { Interlocked.Increment(ref cancelled); throw; }
                return null;
            }
        };
        var run = await azure.RunAsync(json, userCancel: user.Token);
        Assert.Equal(1, run.Exit);
        Assert.Contains("Cancelled.", json ? run.Out : run.Error);
        Assert.Equal("", json ? run.Error : run.Out);
        Assert.DoesNotContain("Conclusion", run.Out + run.Error);
        Assert.DoesNotContain("\"security\"", run.Out + run.Error);
        Assert.True(cancelled >= 1);
        // Each request that was sent was sent once: nothing is tried again after the user cancels.
        Assert.All(run.Requests.Where(r => SecAzure.IsSecurity(SecAzure.Source(r))).GroupBy(SecAzure.Source), g => Assert.Single(g));
    }

    [Fact]
    public async Task T60_TheCapabilityIdIsTheSameEverywhere()
    {
        var run = await Azops.RunAsync(["preview-capability"], new RecordingHandler(_ => RecordingHandler.Error(HttpStatusCode.NotFound, "NotFound")));
        Assert.Equal("azure-sre-preview-7", run.Out.Trim());
        Assert.Empty(run.Requests);
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "global.json")))
            root = Path.GetDirectoryName(root) ?? throw new InvalidOperationException("The repository root was not found.");
        var plugin = Path.Combine(root, ".github", "plugins", "azure-sre");
        string[] files =
        [
            Path.Combine(root, "README.md"), Path.Combine(root, ".github", "workflows", "ci.yml"), Path.Combine(root, ".github", "workflows", "release.yml"),
            Path.Combine(plugin, "tools", "azops", "README.md"), Path.Combine(plugin, "skills", "az-check", "SKILL.md"), Path.Combine(plugin, "skills", "az-conn", "SKILL.md"),
            Path.Combine(plugin, "skills", "az-run", "SKILL.md"), Path.Combine(plugin, "skills", "az-help", "SKILL.md")
        ];
        foreach (var file in files)
        {
            var ids = Regex.Matches(File.ReadAllText(file), @"azure-sre-preview-[0-9]+").Select(m => m.Value).Distinct().ToArray();
            Assert.True(ids is ["azure-sre-preview-7"], $"{file}: {string.Join(", ", ids)}");
        }
    }

    private sealed class HeaderResponse : Azure.Response
    {
        private readonly Dictionary<string, string> headers = new(StringComparer.OrdinalIgnoreCase);
        public void Add(string name, string value) => headers[name] = value;
        public override int Status => 200;
        public override string ReasonPhrase => "OK";
        public override Stream? ContentStream { get; set; }
        public override string ClientRequestId { get; set; } = "";
        public override void Dispose() { }
        protected override bool ContainsHeader(string name) => headers.ContainsKey(name);
        protected override IEnumerable<HttpHeader> EnumerateHeaders() => headers.Select(h => new HttpHeader(h.Key, h.Value));
        protected override bool TryGetHeader(string name, out string value) => headers.TryGetValue(name, out value!);
        protected override bool TryGetHeaderValues(string name, out IEnumerable<string> values)
        {
            values = headers.TryGetValue(name, out var value) ? [value] : [];
            return headers.ContainsKey(name);
        }
    }
}
