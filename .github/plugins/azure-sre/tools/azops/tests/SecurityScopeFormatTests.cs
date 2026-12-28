using System.Text.Json;

namespace AzOps.Tests;

// The scope of a role assignment is read by one parser that knows every form of a scope and the characters each
// segment may hold. Text that is not such a scope is "not recognized": it neither applies to the resource nor is
// surely elsewhere. Every value here is synthetic.
public class SecurityScopeFormatTests
{
    private const string Guid = Azops.Sub;
    private const string OtherGuid = "00000000-0000-0000-0000-0000000000ee";

    private enum Part { Keyword, Guid, Group, ManagementGroup, Namespace, Type, Name }

    private static (string Text, Part Kind)[] Shape(params (string, Part)[] parts) => parts;

    // Every form of a scope, as segments with what each segment is. All of them are whole and well formed.
    private static readonly (string Text, Part Kind)[][] Shapes =
    [
        Shape(("providers", Part.Keyword), ("Microsoft.Management", Part.Namespace), ("managementGroups", Part.Type), ("mg-example", Part.ManagementGroup)),
        Shape(("providers", Part.Keyword), ("Microsoft.Example", Part.Namespace), ("things", Part.Type), ("one", Part.Name)),
        Shape(("subscriptions", Part.Keyword), (Guid, Part.Guid)),
        Shape(("subscriptions", Part.Keyword), (OtherGuid, Part.Guid)),
        Shape(("subscriptions", Part.Keyword), (Guid, Part.Guid), ("resourceGroups", Part.Keyword), ("rg-example", Part.Group)),
        Shape(("subscriptions", Part.Keyword), (Guid, Part.Guid), ("resourceGroups", Part.Keyword), ("rg-other", Part.Group)),
        Shape(("subscriptions", Part.Keyword), (Guid, Part.Guid), ("providers", Part.Keyword), ("Microsoft.Example", Part.Namespace), ("things", Part.Type), ("one", Part.Name)),
        Shape(("subscriptions", Part.Keyword), (Guid, Part.Guid), ("resourceGroups", Part.Keyword), ("rg-example", Part.Group),
            ("providers", Part.Keyword), ("Microsoft.Compute", Part.Namespace), ("virtualMachines", Part.Type), ("vm-app-01", Part.Name)),
        Shape(("subscriptions", Part.Keyword), (Guid, Part.Guid), ("resourceGroups", Part.Keyword), ("rg-example", Part.Group),
            ("providers", Part.Keyword), ("Microsoft.Compute", Part.Namespace), ("virtualMachines", Part.Type), ("vm-app-01", Part.Name), ("extensions", Part.Type), ("ext-example", Part.Name)),
        Shape(("subscriptions", Part.Keyword), (Guid, Part.Guid), ("resourceGroups", Part.Keyword), ("rg-example", Part.Group),
            ("providers", Part.Keyword), ("Microsoft.Compute", Part.Namespace), ("virtualMachines", Part.Type), ("vm-app-01", Part.Name),
            ("providers", Part.Keyword), ("Microsoft.Insights", Part.Namespace), ("diagnosticSettings", Part.Type), ("example", Part.Name)),
    ];

    private static string Join(IEnumerable<string> segments) => "/" + string.Join('/', segments);

    // Characters no segment of a scope may hold.
    private static readonly string[] NeverAllowed =
        ["?", "#", "%", "\\", "<", ">", "*", "&", ":", "+", "\"", "'", "|", "=", ";", ",", "[", "]", "{", "}", "^", "`", "\t", "\n", "\0", "\u007F", "\u0085", "\u200B", "\u202E", "\uFEFF", "%2F", "%00", "..%2F"];

    // Characters some segments may hold and this kind may not.
    private static string[] NotAllowedIn(Part kind) => kind switch
    {
        Part.Keyword or Part.Type => [" ", "-", "_", ".", "(", ")", "$", "@", "~", "!", "é"],
        Part.Guid => [" ", "_", ".", "(", ")", "$", "@", "~", "!", "g", "é"],
        Part.Namespace => [" ", "-", "_", "(", ")", "$", "@", "~", "!", "é"],
        Part.ManagementGroup or Part.Group => [" ", "$", "@", "~", "!"],
        _ => []
    };

    [Fact]
    public void EveryShapeIsRecognizedAsItIs()
    {
        var expected = new[]
        {
            ScopeLevel.ManagementGroup, ScopeLevel.Elsewhere, ScopeLevel.Subscription, ScopeLevel.Elsewhere, ScopeLevel.ResourceGroup, ScopeLevel.Elsewhere,
            ScopeLevel.Elsewhere, ScopeLevel.Resource, ScopeLevel.Elsewhere, ScopeLevel.Elsewhere
        };
        Assert.Equal(expected, Shapes.Select(s => SecurityCheck.Level(Join(s.Select(p => p.Text)), Sec.Vm)));
    }

    [Fact]
    public void ACharacterThatASegmentMayNotHoldMakesTheScopeNotRecognizedWhereverItIs()
    {
        var cases = 0;
        foreach (var shape in Shapes)
            for (var at = 0; at < shape.Length; at++)
                foreach (var bad in NeverAllowed.Concat(NotAllowedIn(shape[at].Kind)))
                {
                    var text = shape[at].Text;
                    // At the start, in the middle, at the end, and as the whole segment.
                    foreach (var changed in new[] { bad + text, text[..(text.Length / 2)] + bad + text[(text.Length / 2)..], text + bad, bad })
                    {
                        var scope = Join(shape.Select((p, i) => i == at ? changed : p.Text));
                        var level = SecurityCheck.Level(scope, Sec.Vm);
                        Assert.True(level == ScopeLevel.Unrecognized, $"{JsonSerializer.Serialize(scope)} (segment {at}, {shape[at].Kind}) -> {level}");
                        cases++;
                    }
                }
        Assert.True(cases > 5000, cases.ToString());
    }

    [Theory]
    // The two cases of the review.
    [InlineData("/providers/Microsoft.Management/managementGroups/management-id?unexpected")]
    [InlineData("/subscriptions/not-a-guid")]
    // A subscription ID that is not a GUID, in every place a subscription ID is.
    [InlineData("/subscriptions/1")]
    [InlineData("/subscriptions/00000000-0000-0000-0000-00000000000")]
    [InlineData("/subscriptions/00000000-0000-0000-0000-0000000000000")]
    [InlineData("/subscriptions/00000000000000000000000000000001")]
    [InlineData("/subscriptions/{00000000-0000-0000-0000-000000000001}")]
    [InlineData("/subscriptions/not-a-guid/resourceGroups/rg-example")]
    [InlineData("/subscriptions/not-a-guid/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-app-01")]
    // Names that break a rule of their own.
    [InlineData("/providers/Microsoft.Management/managementGroups/mg-example.")]
    [InlineData("/providers/Microsoft.Management/managementGroups/-mg")]
    [InlineData("/subscriptions/" + Guid + "/resourceGroups/rg-example.")]
    [InlineData("/subscriptions/" + Guid + "/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-app-01.")]
    [InlineData("/subscriptions/" + Guid + "/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/ vm-app-01")]
    [InlineData("/subscriptions/" + Guid + "/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-app-01 ")]
    [InlineData("/subscriptions/" + Guid + "/resourceGroups/rg-example/providers/.Compute/virtualMachines/vm-app-01")]
    [InlineData("/subscriptions/" + Guid + "/resourceGroups/rg-example/providers/Microsoft..Compute/virtualMachines/vm-app-01")]
    [InlineData("/subscriptions/" + Guid + "/resourceGroups/rg-example/providers/Microsoft.Compute./virtualMachines/vm-app-01")]
    [InlineData("/subscriptions/" + Guid + "/resourceGroups/rg-example/providers/Microsoft.Compute/1virtualMachines/vm-app-01")]
    // A keyword that is not the keyword.
    [InlineData("/subscription/" + Guid)]
    [InlineData("/subscriptions/" + Guid + "/resourceGroup/rg-example")]
    [InlineData("/subscriptions/" + Guid + "/resourceGroups/rg-example/provider/Microsoft.Compute/virtualMachines/vm-app-01")]
    [InlineData("/tenants/" + Guid)]
    public async Task AScopeWithAnIdentifierThatIsNotOneIsNotRecognizedAndIsInNoOtherNumber(string scope)
    {
        Assert.Equal(ScopeLevel.Unrecognized, SecurityCheck.Level(scope, Sec.Vm));
        var azure = new SecAzure { On = (source, _, _) => source != "roles" ? null : Sec.List([Sec.Role(1, scope, "Group", Sec.Owner)]) };
        var roles = (await azure.RunAsync(json: true)).Json().GetProperty("security").GetProperty("roleAssignments");
        int N(string name) => roles.GetProperty(name).GetInt32();
        Assert.Equal((0, 0, 0, 0, 0, 1), (N("total"), N("managementGroup"), N("owner"), N("groups"), N("scopeElsewhere"), N("scopeUnrecognized")));
    }

    [Fact]
    public void TooLongASegmentIsNotRecognized()
    {
        Assert.Equal(ScopeLevel.ManagementGroup, SecurityCheck.Level("/providers/Microsoft.Management/managementGroups/" + new string('m', 90), Sec.Vm));
        Assert.Equal(ScopeLevel.Unrecognized, SecurityCheck.Level("/providers/Microsoft.Management/managementGroups/" + new string('m', 91), Sec.Vm));
        Assert.Equal(ScopeLevel.Elsewhere, SecurityCheck.Level($"/subscriptions/{Guid}/resourceGroups/" + new string('r', 90), Sec.Vm));
        Assert.Equal(ScopeLevel.Unrecognized, SecurityCheck.Level($"/subscriptions/{Guid}/resourceGroups/" + new string('r', 91), Sec.Vm));
        Assert.Equal(ScopeLevel.Elsewhere, SecurityCheck.Level($"/subscriptions/{Guid}/providers/Microsoft.Example/things/" + new string('n', 260), Sec.Vm));
        Assert.Equal(ScopeLevel.Unrecognized, SecurityCheck.Level($"/subscriptions/{Guid}/providers/Microsoft.Example/things/" + new string('n', 261), Sec.Vm));
        Assert.Equal(ScopeLevel.Unrecognized, SecurityCheck.Level($"/subscriptions/{Guid}/providers/Microsoft.Example/things/one" + string.Concat(Enumerable.Repeat("/things/one", 40)), Sec.Vm));
    }

    // ---- Forms that are right and not common are read as what they are ----

    [Theory]
    [InlineData("/", "Root")]
    [InlineData("/providers/Microsoft.Management/managementGroups/mg-example", "ManagementGroup")]
    [InlineData("/PROVIDERS/MICROSOFT.MANAGEMENT/MANAGEMENTGROUPS/MG-EXAMPLE", "ManagementGroup")]
    [InlineData("/providers/Microsoft.Management/managementGroups/Mg_Example.(one)-2", "ManagementGroup")]
    [InlineData("/providers/Microsoft.Management/managementGroups/" + OtherGuid, "ManagementGroup")]
    // Something on a management group, and a resource of the tenant, are whole scopes that are not above a resource.
    [InlineData("/providers/Microsoft.Management/managementGroups/mg-example/providers/Microsoft.Example/things/one", "Elsewhere")]
    [InlineData("/providers/Microsoft.Example/things/one", "Elsewhere")]
    [InlineData("/providers/Microsoft.Example/things/one/parts/two", "Elsewhere")]
    [InlineData("/providers/microsoft.example/Things/One(1)_a.b", "Elsewhere")]
    [InlineData("/subscriptions/" + Guid, "Subscription")]
    [InlineData("/SUBSCRIPTIONS/" + Guid + "/RESOURCEGROUPS/RG-EXAMPLE", "ResourceGroup")]
    [InlineData("/subscriptions/" + Guid + "/resourceGroups/Rg_Example.(two)-3", "Elsewhere")]
    [InlineData("/subscriptions/" + Guid + "/resourceGroups/資源群組-01", "Elsewhere")]
    [InlineData("/subscriptions/" + Guid + "/resourcegroups/rg-example/providers/microsoft.compute/VIRTUALMACHINES/VM-APP-01", "Resource")]
    [InlineData("/subscriptions/" + Guid + "/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/Vm_App.(01)", "Elsewhere")]
    [InlineData("/subscriptions/" + Guid + "/resourceGroups/rg-example/providers/Microsoft.Storage/storageAccounts/stexample001/blobServices/default/containers/$web", "Elsewhere")]
    [InlineData("/subscriptions/" + Guid + "/resourceGroups/rg-example/providers/Microsoft.Example/things/a name with spaces", "Elsewhere")]
    [InlineData("/subscriptions/" + Guid + "/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-app-01/providers/Microsoft.Authorization/locks/lock-example", "Elsewhere")]
    [InlineData("/subscriptions/" + Guid + "/providers/Microsoft.Authorization/policyAssignments/example", "Elsewhere")]
    [InlineData("/subscriptions/" + OtherGuid, "Elsewhere")]
    [InlineData("/subscriptions/0000000A-0000-0000-0000-0000000000EE", "Elsewhere")]
    public void AFormThatIsRightAndNotCommonIsReadAsWhatItIs(string scope, string expected) => Assert.Equal(expected, SecurityCheck.Level(scope, Sec.Vm).ToString());

    [Fact]
    public void ATargetWithSuchNamesIsStillMatchedToItsOwnScopes()
    {
        var rg = $"/subscriptions/{Guid}/resourceGroups/Rg_Example.(two)-3";
        var target = $"{rg}/providers/Microsoft.Example/things/Thing_One.(1)/parts/$part two/providers/Microsoft.Insights/diagnosticSettings/example";
        Assert.Equal([ScopeLevel.Subscription, ScopeLevel.ResourceGroup, ScopeLevel.Resource, ScopeLevel.Resource, ScopeLevel.Resource, ScopeLevel.Elsewhere, ScopeLevel.Unrecognized],
            new[]
            {
                $"/subscriptions/{Guid.ToUpperInvariant()}", rg.ToLowerInvariant(), $"{rg}/providers/Microsoft.Example/things/thing_one.(1)",
                $"{rg}/providers/Microsoft.Example/things/Thing_One.(1)/parts/$part two", target, $"{rg}/providers/Microsoft.Example/things/Thing_One.(1)/parts/$part three",
                $"{rg}/providers/Microsoft.Example/things/Thing_One.(1)/parts"
            }.Select(s => SecurityCheck.Level(s, target)));
    }
}
