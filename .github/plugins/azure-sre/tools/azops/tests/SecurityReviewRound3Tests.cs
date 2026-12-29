using System.Text.Json;

namespace AzOps.Tests;

// Cases from the third review of the security part of check: the scope of a role assignment, and one bad row of one
// source. Every value here is synthetic.
public class SecurityReviewRound3Tests
{
    private const string Risk = "Example risk that must stay";
    private static readonly string Sub = $"/subscriptions/{Azops.Sub}";
    private static readonly string Rg = $"{Sub}/resourceGroups/rg-example";
    private const string OtherSub = "/subscriptions/00000000-0000-0000-0000-0000000000ee";

    private static RoleSummary Roles(string target, params string[] rows) =>
        SecurityCheck.Evaluate(Sec.Ev(roles: Sec.Rows(rows)) with { Id = target }).RoleAssignments!;

    private static (int Total, int Root, int Mg, int Sub, int Rg, int Resource, int Elsewhere, int Unrecognized) Levels(RoleSummary r) =>
        (r.Total, r.Root, r.ManagementGroup, r.Subscription, r.ResourceGroup, r.Resource, r.ScopeElsewhere, r.ScopeUnrecognized);

    // ---- 1. A scope that can't be read is one row that is not recognized, and nothing else is lost ----

    public static TheoryData<string> BrokenScopes => new()
    {
        "", " ", "//", "///", "////", "/ /", "subscriptions", "/subscriptions", "/subscriptions/", "/subscriptions//", "//subscriptions",
        $"subscriptions/{Azops.Sub}", $"/subscriptions/{Azops.Sub}/", $"/subscriptions/{Azops.Sub}//resourceGroups/rg-example",
        $"/subscriptions/{Azops.Sub}/resourceGroups", $"/subscriptions/{Azops.Sub}/resourceGroups/", $"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers",
        $"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers/Microsoft.Compute", $"/subscriptions/{Azops.Sub}/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines",
        $"/subscriptions/{Azops.Sub}/somethingElse/rg-example", "/providers", "/providers/Microsoft.Management/managementGroups", "/providers/Microsoft.Management/managementGroups/",
        "/providers/Microsoft.Management/managementGroups/mg-example/extra", "/providers/Microsoft.Other/things", "not a scope", "\\", "/\u0000/", "?", "https://example.invalid/"
    };

    [Theory]
    [MemberData(nameof(BrokenScopes))]
    public async Task ABrokenScopeIsOneRowThatIsNotRecognizedAndTheRisksThatWereReadStay(string scope)
    {
        var azure = new SecAzure
        {
            On = (source, _, _) => source switch
            {
                "assessments" => Sec.Graph([Sec.Assessment("k1", Risk)]),
                "roles" => Sec.List([Sec.Role(1, scope, role: Sec.Owner), Sec.Role(2, Sec.Vm)]),
                _ => null
            }
        };
        foreach (var json in new[] { true, false })
        {
            var run = await azure.RunAsync(json);
            Assert.Equal(0, run.Exit);
            Assert.Contains(Risk, run.Out);
            if (!json)
            {
                Assert.Contains("resource 1.", run.Out);
                continue;
            }
            var security = run.Json().GetProperty("security");
            Assert.Equal("Complete", security.GetProperty("status").GetString());
            Assert.Equal(Risk, Assert.Single(security.GetProperty("findings").EnumerateArray().ToArray()).GetProperty("name").GetString());
            var roles = security.GetProperty("roleAssignments");
            // The broken row is in no number of what applies to the resource: not the total, not a level, not Owner.
            Assert.Equal((1, 1, 0, 1, 0), (roles.GetProperty("total").GetInt32(), roles.GetProperty("resource").GetInt32(), roles.GetProperty("scopeElsewhere").GetInt32(),
                roles.GetProperty("scopeUnrecognized").GetInt32(), roles.GetProperty("owner").GetInt32()));
        }
    }

    [Fact]
    public void AScopeFieldOfAnotherTypeOrNoneAtAllIsNotRecognized()
    {
        var rows = new[]
        {
            """{"id":"/r/1","properties":{"scope":5}}""", """{"id":"/r/2","properties":{"scope":null}}""", """{"id":"/r/3","properties":{"scope":["/"]}}""",
            """{"id":"/r/4","properties":{"scope":{"id":"/"}}}""", """{"id":"/r/5","properties":{}}""", """{"id":"/r/6","properties":"/"}""", """{"id":"/r/7"}""", "{}", "5", "null", "\"/\"", "[]"
        };
        var r = Roles(Sec.Vm, rows);
        Assert.Equal((0, 0, 0, 0, 0, 0, 0, rows.Length), Levels(r));
    }

    // ---- 1b. One bad row of one source does not take the security report away ----

    public static TheoryData<string, string> BadRows()
    {
        var data = new TheoryData<string, string>();
        foreach (var source in new[] { "plans", "assessments", "alerts", "policy", "roles" })
            foreach (var row in new[]
            {
                "5", "null", "true", "\"text\"", "[]", "[1,2]", "{}", """{"id":null}""", """{"id":7,"properties":"x"}""", """{"id":{},"properties":[]}""", """{"properties":null}""",
                """{"id":[],"key":{},"plan":[],"tier":{},"displayName":{"a":1},"statusCode":3,"statusCause":[],"severity":[1],"riskLevel":{},"firstEvaluated":7,"statusChanged":{},"policyDefinitionId":4,"status":[],"startTime":{},"assignmentId":4,"definitionId":{},"referenceId":[],"complianceState":7,"evaluatedAt":[],"assignmentName":{},"definitionName":9,"properties":{"scope":{},"principalType":[],"roleDefinitionId":9}}""",
                """{"id":"/x","complianceState":"NonCompliant","definitionId":17,"definitionName":null,"evaluatedAt":"not a time","statusCode":"Unhealthy","severity":"High","key":null,"displayName":null,"properties":{"scope":"///","roleDefinitionId":"///","principalType":""}}"""
            })
                data.Add(source, row);
        return data;
    }

    [Theory]
    [MemberData(nameof(BadRows))]
    public async Task OneBadRowOfOneSourceLeavesTheDefenderRiskAndTheOtherSources(string bad, string row)
    {
        var azure = new SecAzure
        {
            On = (source, _, _) =>
            {
                string[] rows = source switch
                {
                    "plans" => [Sec.Plan("VirtualMachines", "Standard")],
                    "assessments" => [Sec.Assessment("k1", Risk)],
                    "alerts" => [Sec.Alert("/alerts/1", "Example alert that must stay")],
                    "policy" => [Sec.Policy(assignmentName: "example-assignment-that-must-stay")],
                    "roles" => [Sec.Role(1, Sec.Vm, role: Sec.Owner)],
                    _ => []
                };
                if (source == bad)
                    rows = [row, .. rows];
                return source is "definition" ? null : source == "roles" ? Sec.List(rows) : Sec.Graph(rows);
            }
        };
        // A row that is not an object is not a row of the list: it is counted, and the good row next to it is used.
        // A row of the three sources that are asked about one resource is used only when it names that resource, so a
        // row that does not is counted too. Either way the source is then not Complete, and what was read stays.
        // Defender plans and role assignments have no resource to name: an object with fields of the wrong kind stays a row.
        // A role assignment whose scope is a text is used only when its ID and type are those of an assignment at that scope.
        var unused = !row.StartsWith('{') || bad is "assessments" or "alerts" or "policy" || (bad == "roles" && row.Contains("\"scope\":\"///\""));
        // The numbers of a role list that was read to the end are given, of the rows that were used; the others are counted apart.
        bool Kept(string source) => true;
        foreach (var json in new[] { true, false })
        {
            var run = await azure.RunAsync(json);
            Assert.Equal(0, run.Exit);
            // What the other sources said is all still there: the Defender risk first of all.
            Assert.Equal(Kept("assessments"), run.Out.Contains(Risk, StringComparison.Ordinal));
            Assert.Equal(Kept("alerts"), run.Out.Contains("Example alert that must stay", StringComparison.Ordinal));
            Assert.Equal(Kept("policy"), run.Out.Contains("example-assignment-that-must-stay", StringComparison.Ordinal));
            if (!json)
            {
                Assert.Equal(Kept("roles"), run.Out.Contains("- 1 role assignment: root 0, management group 0, subscription 0, resource group 0, resource 1.", StringComparison.Ordinal));
                continue;
            }
            var security = run.Json().GetProperty("security");
            Assert.Equal(unused ? "Partial" : "Complete", security.GetProperty("status").GetString());
            if (Kept("assessments"))
                Assert.Contains(security.GetProperty("findings").EnumerateArray(), f => f.GetProperty("name").GetString() == Risk && f.GetProperty("class").GetString() == "ConfirmedRisk");
            if (Kept("roles"))
                Assert.Equal((1, 1), (security.GetProperty("roleAssignments").GetProperty("resource").GetInt32(), security.GetProperty("roleAssignments").GetProperty("owner").GetInt32()));
            foreach (var (source, kind) in new[] { ("plans", "DefenderPlans"), ("assessments", "DefenderAssessments"), ("alerts", "DefenderAlerts"), ("policy", "PolicyStates"), ("roles", "RoleAssignments") })
            {
                Assert.Equal(source == bad && unused ? "RowsNotUsed" : "Complete", SecAzure.SourceOf(run, kind).GetProperty("state").GetString());
                Assert.Equal(source == bad && unused ? 1 : 0, SecAzure.SourceOf(run, kind).GetProperty("notUsed").GetInt32());
            }
        }
    }

    // ---- 2. A parent resource is above its child, and a name is compared whole ----

    [Fact]
    public void ForAChildResourceEveryParentResourceIsAtTheResourceLevel()
    {
        var extension = Sec.Vm + "/extensions/ext-example";
        var r = Roles(extension, Sec.Role(1, "/"), Sec.Role(2, "/providers/Microsoft.Management/managementGroups/mg-example"), Sec.Role(3, Sub), Sec.Role(4, Rg),
            Sec.Role(5, Sec.Vm, role: Sec.Owner), Sec.Role(6, extension, role: Sec.Contributor), Sec.Role(7, extension.ToUpperInvariant()),
            // Not above it: a sibling of the child, a child of the child, another VM.
            Sec.Role(8, Sec.Vm + "/extensions/ext-other", role: Sec.Owner), Sec.Role(9, extension + "/things/one", role: Sec.Owner), Sec.Role(10, Sec.Vm + "0/extensions/ext-example", role: Sec.Owner));
        Assert.Equal((7, 1, 1, 1, 1, 3, 3, 0), Levels(r));
        Assert.Equal((1, 1), (r.Owner, r.Contributor));

        // Three levels deep, and a resource of another provider on the resource (as a diagnostic setting is).
        var database = $"{Rg}/providers/Microsoft.Sql/servers/sql-example/databases/db-example/schemas/dbo";
        Assert.Equal((4, 0, 0, 0, 1, 3, 2, 3), Levels(Roles(database, Sec.Role(1, Rg), Sec.Role(2, $"{Rg}/providers/Microsoft.Sql/servers/sql-example"),
            Sec.Role(3, $"{Rg}/providers/Microsoft.Sql/servers/sql-example/databases/db-example"), Sec.Role(4, database),
            Sec.Role(5, $"{Rg}/providers/Microsoft.Sql/servers/sql-example/databases/db-other"), Sec.Role(6, $"{Rg}/providers/Microsoft.Sql/servers/sql-other"),
            // A path that stops in the middle of a resource is not a scope.
            Sec.Role(7, $"{Rg}/providers/Microsoft.Sql/servers"), Sec.Role(8, $"{Rg}/providers/Microsoft.Sql/servers/sql-example/databases"), Sec.Role(9, $"{Rg}/providers/Microsoft.Sql"))));
        var onResource = Sec.Vm + "/providers/Microsoft.Insights/diagnosticSettings/example";
        Assert.Equal((3, 0, 0, 0, 1, 2, 1, 2), Levels(Roles(onResource, Sec.Role(1, Rg), Sec.Role(2, Sec.Vm), Sec.Role(3, onResource),
            Sec.Role(4, Sec.Vm + "/providers/Microsoft.Insights/diagnosticSettings/other"),
            Sec.Role(5, Sec.Vm + "/providers/Microsoft.Insights"), Sec.Role(6, Sec.Vm + "/providers/Microsoft.Insights/diagnosticSettings"))));
        // A resource of the subscription, with no resource group.
        var atSubscription = $"{Sub}/providers/Microsoft.Example/things/one";
        Assert.Equal((2, 0, 0, 1, 0, 1, 2, 0), Levels(Roles(atSubscription, Sec.Role(1, Sub), Sec.Role(2, atSubscription), Sec.Role(3, Rg), Sec.Role(4, $"{Sub}/providers/Microsoft.Example/things/two"))));
    }

    [Theory]
    [InlineData("vm-app-010")]
    [InlineData("vm-app-0")]
    [InlineData("vm-app-01-b")]
    [InlineData("xvm-app-01")]
    public void ANameThatOnlyStartsOrEndsLikeTheTargetIsAnotherResource(string name)
    {
        var other = Sec.Vm.Replace("vm-app-01", name, StringComparison.Ordinal);
        Assert.Equal((0, 0, 0, 0, 0, 0, 1, 0), Levels(Roles(Sec.Vm, Sec.Role(1, other, role: Sec.Owner))));
        // The same for the names above the resource.
        Assert.Equal((0, 0, 0, 0, 0, 0, 3, 0), Levels(Roles(Sec.Vm, Sec.Role(1, Rg + "0"), Sec.Role(2, Rg[..^1]), Sec.Role(3, Sub[..^1] + "f"))));
        // And the other way round: the target is the one with the longer name.
        Assert.Equal((0, 0, 0, 0, 0, 0, 1, 0), Levels(Roles(other, Sec.Role(1, Sec.Vm, role: Sec.Owner))));
    }

    // ---- 3. A row that is surely about something else is in no number of what applies to the resource ----

    [Fact]
    public async Task AnOwnerOfAnotherResourceIsNotAnOwnerHere()
    {
        var azure = new SecAzure
        {
            On = (source, _, _) => source != "roles" ? null : Sec.List([Sec.Role(1, Sec.Vm.Replace("vm-app-01", "vm-app-02", StringComparison.Ordinal), "Group", Sec.Owner)])
        };
        var roles = (await azure.RunAsync(json: true)).Json().GetProperty("security").GetProperty("roleAssignments");
        int N(string name) => roles.GetProperty(name).GetInt32();
        Assert.Equal((0, 0, 0, 1, 0), (N("total"), N("owner"), N("groups"), N("scopeElsewhere"), N("scopeUnrecognized")));
        var text = (await azure.RunAsync()).Out;
        Assert.Contains("  - 0 role assignments: root 0, management group 0, subscription 0, resource group 0, resource 0. " +
            "Principal types: User 0, Group 0, ServicePrincipal 0, other 0, not recognized 0. " +
            "Built-in privileged roles: Owner 0, Contributor 0, User Access Administrator 0, Role Based Access Control Administrator 0; role not identified 0", text);
        Assert.Contains("Rows of the reply that are in none of these numbers: 1 with a scope that is not this resource or above it, 0 with a scope azops can't recognize.", text);
    }

    [Fact]
    public void TheNumbersAreOfTheRowsThatApplyAndTheOtherRowsAreCountedApart()
    {
        var r = Roles(Sec.Vm,
            Sec.Role(1, "/", "User", Sec.Owner), Sec.Role(2, Sub, "Group", Sec.Contributor), Sec.Role(3, Sec.Vm, "ServicePrincipal", Sec.UserAccessAdministrator),
            // Elsewhere: every kind of principal and role here must stay out of the numbers.
            Sec.Role(4, OtherSub, "User", Sec.Owner), Sec.Role(5, $"{Sub}/resourceGroups/rg-other", "Group", Sec.Contributor),
            Sec.Role(6, Sec.Vm + "/extensions/example", "ServicePrincipal", Sec.UserAccessAdministrator), Sec.Role(7, $"{OtherSub}/resourceGroups/rg-example", "Device", "not-a-role"),
            // Not recognized: the same.
            Sec.Role(8, "///", "User", Sec.Owner), Sec.Role(9, "not a scope", "Whatever", "not-a-role"));
        Assert.Equal((3, 1, 0, 1, 0, 1, 4, 2), Levels(r));
        Assert.Equal((1, 1, 1, 0, 0), (r.Users, r.Groups, r.ServicePrincipals, r.OtherPrincipals, r.PrincipalUnrecognized));
        Assert.Equal((1, 1, 1, 0, 0), (r.Owner, r.Contributor, r.UserAccessAdministrator, r.RoleBasedAccessControlAdministrator, r.RoleNotIdentified));
        // Every row of the reply is in exactly one of the three.
        Assert.Equal(9, r.Total + r.ScopeElsewhere + r.ScopeUnrecognized);
        Assert.Equal(r.Total, r.Root + r.ManagementGroup + r.Subscription + r.ResourceGroup + r.Resource);
    }

    [Fact]
    public void TheSkillTheReadmeAndTheChangelogSayWhatTheNumbersAreOf()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "global.json")))
            root = Path.GetDirectoryName(root)!;
        var plugin = Path.Combine(root, ".github", "plugins", "azure-sre");
        foreach (var file in new[] { Path.Combine("skills", "az-check", "SKILL.md"), Path.Combine("tools", "azops", "README.md") })
        {
            var text = File.ReadAllText(Path.Combine(plugin, file));
            Assert.Contains("in none of these numbers", text);
            Assert.DoesNotContain("scope not recognized", text);
        }
        Assert.Contains("`scopeElsewhere`", File.ReadAllText(Path.Combine(plugin, "tools", "azops", "README.md")));
    }
}
