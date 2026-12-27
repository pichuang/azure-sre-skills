namespace AzOps.Tests;

// One rule for where the resource is named in an answer: the conclusion comes first and names what was asked about,
// and the lines after it give the full resource ID, resource group and subscription of each resolved resource.
public partial class RepoChecksTests
{
    [Fact]
    public void TheConclusionComesFirstAndTheResourceLineFollowsIt()
    {
        if (Root is null) return;
        foreach (var name in new[] { "az-conn", "az-check", "az-run" })
        {
            var text = Skill(name);
            // The rule that put the resource ID ahead of the conclusion is gone, so the two no longer disagree.
            Assert.DoesNotContain("before the conclusion", text);
            // The whole rule, with who names what: one resource, the targets of /az-run, the two ends of /az-conn.
            Assert.Contains("1. **結論 (Conclusion).** The first sentence is the conclusion. It answers the question in plain words, taken from the first line under `Conclusion`, and names what was asked about: the resource and its type, the targets of `/az-run`, or the source and the destination of `/az-conn`. The lines right after it give the full resource ID, resource group, and subscription of each resource azops resolved; when it resolved none, leave them out. Then the main points of the other lines.", text);
            // The same order where a resolved name is handled; more than one match gets no conclusion.
            Assert.Contains("- A resolved name: name the resource and its type in the first sentence, and give its full resource ID, resource group, and subscription on the line right after it, before 依據. A name that matched more than one resource gets no conclusion: show the candidates and ask the user to choose, as above.", text);
        }
        // The preview of /az-run still shows the targets before anything else, with what identifies each one.
        Assert.Contains("In the answer, put these under 結論. The targets stay first, because this preview is what the user reads before anything is run: the first sentence of 結論 names the targets and says that nothing was sent, and the lines right after it give each target's full resource ID, type, resource group, subscription, and reported power state. Then the script", Skill("az-run"));
        // The help text promises the same order, only for a confirmed resource, and names the two other cases.
        Assert.Contains("When azops confirmed the resource, 結論 opens with the answer and names the resource and its type, and the next line gives its full resource ID, resource group, and subscription. Between two addresses, 結論 names the source and the destination. A name that matches more than one resource gets a list to choose from and no answer yet.", Skill("az-help"));
    }
}
