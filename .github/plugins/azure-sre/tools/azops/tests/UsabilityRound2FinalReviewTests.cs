using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzOps.Tests;

// Third review. The grouping of Activity Log records has three rules and no others:
// 1. A record whose claims hold an oid is counted under that oid, as it is.
// 2. A record without one is counted under its caller text, as it is, and never with a record of rule 1.
// 3. An alias (a service principal the directory confirmed, or an app-only record's own oid and appid) changes
//    what is shown, never what is counted together.
public partial class TriageTests
{
    [Fact]
    public void FinalReviewGuidCallerWithoutClaimIsNotSilentlyMerged()
    {
        var activity = $"[{Ev("2026-12-05T07:46:00Z", "Succeeded", AppClientId, "op-1", AppClientId, oid: AppObjectId, appOnly: true)}," +
            $"{Ev("2026-12-05T07:50:00Z", "Succeeded", AppClientId, "op-2")}]";
        var callers = CallersOf(activity);
        Assert.DoesNotContain("): 2", callers);
        Assert.Contains($"{AppClientId} (no object ID on this record; it may be the same caller as an application (object ID {AppObjectId}, application ID {AppClientId}; name not read)): 1", callers);
    }

    [Fact]
    public void FinalReviewDoesNotCopyOidFromAcceptedEventToFinalEventAndKeepsJsonShape()
    {
        var activity = $"[{Ev("2026-12-05T07:46:00Z", "Accepted", UserA, "op-1", oid: UserAOid)}," +
            $"{Ev("2026-12-05T07:50:00Z", "Succeeded", UserA, "op-1")}]";
        var report = ResourceCheck.Evaluate(Check(activity: activity), false);
        var row = Assert.Single(((CheckDetails)report.Details!).Operations);
        Assert.Equal("Succeeded", row.Status);
        Assert.Null(row.ObjectId);
        Assert.Contains(report.Conclusion, c => c.StartsWith("Latest write or delete") && c.Contains("no object ID on this record") && !c.Contains(UserAOid));
        using var doc = JsonDocument.Parse(TriageOutput.Json(report));
        var serialized = doc.RootElement.GetProperty("details").GetProperty("operations")[0];
        Assert.Equal(UserA, serialized.GetProperty("caller").GetString());
        Assert.False(serialized.TryGetProperty("objectId", out _));
    }

    [Fact]
    public void FinalReviewDistinctClaimOidIsNotAnApplicationAlias()
    {
        var activity = $"[{Ev("2026-12-05T07:46:00Z", "Succeeded", "example-user", "op-1", oid: AppClientId)}," +
            $"{Ev("2026-12-05T07:50:00Z", "Succeeded", AppClientId, "op-2", AppClientId, oid: AppObjectId, appOnly: true)}]";
        var callers = CallersOf(activity);
        Assert.Contains($"example-user (object ID {AppClientId}): 1", callers);
        Assert.Contains($"object ID {AppObjectId}, application ID {AppClientId}; name not read): 1", callers);
    }

    // Each row: two records (caller, claims oid, app-only with appid) and how many callers they are counted as.
    public static TheoryData<string, string, string?, string?, string, string?, string?, int> GroupingCases => new()
    {
        { "one text, two oids", "shared-caller", UserAOid, null, "shared-caller", UserBOid, null, 2 },
        { "one text, one oid twice", "shared-caller", UserAOid, null, "shared-caller", UserAOid, null, 1 },
        { "two texts, one oid", "caller-one", UserAOid, null, "caller-two", UserAOid, null, 1 },
        { "one text, with and without oid", "shared-caller", UserAOid, null, "shared-caller", null, null, 2 },
        { "one text, no oid", "shared-caller", null, null, "shared-caller", null, null, 1 },
        { "two texts, no oid", "caller-one", null, null, "caller-two", null, null, 2 },
        { "one GUID caller, no oid", UserAOid, null, null, UserAOid, null, null, 1 },
        { "two GUID callers, no oid", UserAOid, null, null, UserBOid, null, null, 2 },
        { "GUID caller, with its own value as oid and without", UserAOid, UserAOid, null, UserAOid, null, null, 2 },
        { "GUID caller equal to another record's oid", UserAOid, null, null, "caller-two", UserAOid, null, 2 },
        { "GUID caller equal to an app-only record's appid", AppClientId, null, null, AppClientId, AppObjectId, AppClientId, 2 },
        { "GUID caller equal to an app-only record's oid", AppObjectId, null, null, AppClientId, AppObjectId, AppClientId, 2 },
        { "oid equal to an app-only record's appid", "example-user", AppClientId, null, AppClientId, AppObjectId, AppClientId, 2 },
        { "two app-only records, one appid, two oids", AppClientId, AppObjectId, AppClientId, AppClientId, AppObjectId2, AppClientId, 2 },
        { "two app-only records, one appid, one oid", AppClientId, AppObjectId, AppClientId, AppClientId, AppObjectId, AppClientId, 1 },
        { "no caller, no oid", "", null, null, "", null, null, 1 },
        { "no caller, one oid twice", "", UserAOid, null, "", UserAOid, null, 1 },
        { "no caller, with and without oid", "", UserAOid, null, "", null, null, 2 },
        { "no caller and a text caller, no oid", "", null, null, "shared-caller", null, null, 2 }
    };

    [Theory]
    [MemberData(nameof(GroupingCases))]
    public void FinalReviewRecordsAreCountedByTheirOwnOidOrElseTheirOwnCallerText(string name, string caller1, string? oid1, string? app1,
        string caller2, string? oid2, string? app2, int groups)
    {
        var activity = $"[{Ev("2026-12-05T07:46:00Z", "Succeeded", caller1, "op-1", app1, oid: oid1, appOnly: app1 is not null)}," +
            $"{Ev("2026-12-05T07:50:00Z", "Succeeded", caller2, "op-2", app2, oid: oid2, appOnly: app2 is not null)}]";
        foreach (var directory in new[] { null, Read($"[{Sp(AppObjectId, AppClientId, "app-b")},{User(UserAOid, "User A")}]") })
        {
            var callers = CallersOf(activity, directory);
            Assert.True(groups == Regex.Matches(callers, @": \d+, latest ").Count, $"{name}: {callers}");
            Assert.Equal(groups == 1, callers.Contains(": 2, latest ", StringComparison.Ordinal));
        }
    }
}
