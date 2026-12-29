using System.Text.Json;

namespace AzOps.Tests;

// Round 3 of the review of the setting checks: the JSON says by itself whether the role numbers are whole, and the
// line of an alert with several records says "still active" only when one of them is. All data is synthetic.
public class SecuritySettingsReviewRound3Tests
{
    private static string Assignment(string scope, string role) =>
        "{\"id\":\"" + scope + "/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-000000000001\",\"type\":\"Microsoft.Authorization/roleAssignments\"," +
        "\"properties\":{\"scope\":\"" + scope + "\",\"principalType\":\"User\",\"principalId\":\"00000000-0000-0000-0000-00000000beef\"," +
        "\"roleDefinitionId\":\"/subscriptions/" + Azops.Sub + "/providers/Microsoft.Authorization/roleDefinitions/" + role + "\"}}";

    private static JsonElement Json(SecurityReport report)
    {
        using var doc = JsonDocument.Parse(SecurityOutput.Json(report));
        return doc.RootElement.Clone();
    }

    [Fact]
    public void TheJsonSaysTheRoleNumbersAreNotWholeWhenOneAssignmentIdCameBackWithTwoRoles()
    {
        var roles = Json(SecurityCheck.Evaluate(Sec.Ev(roles: Sec.Rows(Assignment(Sec.Vm, Sec.Owner), Assignment(Sec.Vm, Sec.Contributor))))).GetProperty("roleAssignments");
        Assert.Equal((0, 2), (roles.GetProperty("owner").GetInt32(), roles.GetProperty("conflicting").GetInt32()));
        Assert.Equal(JsonValueKind.False, roles.GetProperty("countsComplete").ValueKind);
    }

    [Fact]
    public void TheJsonSaysTheRoleNumbersAreNotWholeWhenTheOwnerRowHasAnotherType()
    {
        var owner = Assignment(Sec.Vm, Sec.Owner).Replace("\"type\":\"Microsoft.Authorization/roleAssignments\"", "\"type\":\"Microsoft.Authorization/roleDefinitions\"");
        var roles = Json(SecurityCheck.Evaluate(Sec.Ev(roles: Sec.Rows(owner, Sec.Role(2, Sec.Vm, role: Sec.Contributor))))).GetProperty("roleAssignments");
        Assert.Equal((0, 1, 1), (roles.GetProperty("owner").GetInt32(), roles.GetProperty("contributor").GetInt32(), roles.GetProperty("idMismatch").GetInt32()));
        Assert.Equal(JsonValueKind.False, roles.GetProperty("countsComplete").ValueKind);
    }

    [Fact]
    public void TheJsonSaysTheRoleNumbersAreWholeOnlyForAListReadToTheEndWithEveryRowUsed()
    {
        var whole = Json(SecurityCheck.Evaluate(Sec.Ev(roles: Sec.Rows(Assignment(Sec.Vm, Sec.Owner), Sec.Role(2, Sec.Vm))))).GetProperty("roleAssignments");
        Assert.Equal(JsonValueKind.True, whole.GetProperty("countsComplete").ValueKind);
        // A row that is not an object: the numbers stay, and they are not whole.
        var bad = Json(SecurityCheck.Evaluate(Sec.Ev(roles: Sec.Rows(Assignment(Sec.Vm, Sec.Owner)) with { Problem = ReadProblem.RowsRejected, BadRows = 1 })));
        Assert.Equal((1, 1), (bad.GetProperty("roleAssignments").GetProperty("owner").GetInt32(), bad.GetProperty("roleAssignments").GetProperty("notObjects").GetInt32()));
        Assert.Equal(JsonValueKind.False, bad.GetProperty("roleAssignments").GetProperty("countsComplete").ValueKind);
    }

    [Theory]
    [InlineData("PagingIncomplete")]
    [InlineData("ScopePartial")]
    [InlineData("Denied")]
    [InlineData("Timeout")]
    [InlineData("Failed")]
    public void TheJsonGivesNoRoleNumberAndTheReasonForAListThatWasNotReadToTheEnd(string problem)
    {
        var json = Json(SecurityCheck.Evaluate(Sec.Ev(roles: Sec.Rows(Enum.Parse<ReadProblem>(problem), Sec.Role(1, Sec.Vm, role: Sec.Owner)))));
        Assert.False(json.TryGetProperty("roleAssignments", out _));
        var source = json.GetProperty("sources").EnumerateArray().Single(s => s.GetProperty("source").GetString() == "RoleAssignments");
        Assert.NotEqual("Complete", source.GetProperty("state").GetString());
        Assert.NotEqual("RowsNotUsed", source.GetProperty("state").GetString());
        Assert.Contains(json.GetProperty("notChecked").EnumerateArray(), n => n.GetProperty("what").GetString() == "RoleAssignments");
    }

    [Fact]
    public void AnAlertWhoseRecordsHaveAllEndedIsNotSaidToBeStillActive()
    {
        var high = Sec.Alert("/alerts/1", "Example alert", "High", "Resolved");
        var low = Sec.Alert("/ALERTS/1", "Example alert", "Low", "Dismissed");
        foreach (var rows in new[] { new[] { high, low }, [low, high], [low, high, low] })
        {
            var report = SecurityCheck.Evaluate(Sec.Ev(alerts: Sec.Rows(rows)));
            var alert = Assert.Single(report.Alerts);
            Assert.Equal((Severity.High, AlertState.Resolved, 2), (alert.Severity, alert.State, alert.ConflictingRecords));
            var text = Sec.Text(report);
            Assert.DoesNotContain("still active", text);
            Assert.Contains("The reply held 2 different records with this alert's ID. It is counted once. None of the records is still open, and the record shown is the most severe of them.", text);
        }
    }

    [Fact]
    public void AnAlertWithTwoRecordsThatAreStillActiveIsShownByTheMostSevereOne()
    {
        var high = Sec.Alert("/alerts/1", "Example alert", "High", "InProgress");
        var low = Sec.Alert("/alerts/1", "Example alert", "Low", "Active");
        foreach (var rows in new[] { new[] { high, low }, [low, high], [low, high, low, high] })
        {
            var report = SecurityCheck.Evaluate(Sec.Ev(alerts: Sec.Rows(rows)));
            var alert = Assert.Single(report.Alerts);
            Assert.Equal((Severity.High, AlertState.InProgress, 2), (alert.Severity, alert.State, alert.ConflictingRecords));
            Assert.Contains("The reply held 2 different records with this alert's ID. It is counted once, and the record shown is the one that is still active and most severe.", Sec.Text(report));
        }
    }
}
