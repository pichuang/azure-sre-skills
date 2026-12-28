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

// An error with no report still gets an answer in the user's language under the five headings.
public partial class RepoChecksTests
{
    [Fact]
    public void AFailedSignInIsAnsweredInFiveParts()
    {
        if (Root is null) return;
        foreach (var name in new[] { "az-conn", "az-check", "az-run" })
        {
            var text = Skill(name);
            Assert.Contains("- `FAILED:` on the first line and no report (exit code 1 or 2): azops got no token and read nothing. Still write the answer in the user's language under the five headings. 結論 says that nothing was checked and why, from azops's first two lines. Say 未登入 only for `FAILED: not signed in`. For `FAILED: could not read the sign-in state`, say 讀不到登入狀態 and that it doesn't show the user is signed out; you may run the same command once more, and don't tell the user to sign in again. For any other `FAILED:` line, give the cause azops names. 依據 is the lines azops printed, 還不知道的事 is everything that was asked, 下一步 is azops's last line, and 總耗時 is 沒有回報. Never sign in for the user. A report that names a failed token request for one of its sources isn't this case: answer from the report.", text);
            // The exit code table sends an error without a report to that rule, for 1 and for 2, and keeps the format
            // explanation for wrong input.
            Assert.Contains("| 1 | The run is incomplete: a source failed, was cut short, was skipped, or the time limit passed; or azops got no token and couldn't tell why, as when it couldn't read the sign-in state. | If a report was printed, answer from it first, then say which sources are missing. If only an error was printed and its first line starts with `FAILED:`, follow the `FAILED:` rule below. If the time limit passed before azops found the resources to query, only an error is printed: quote it and stop. |", text);
            Assert.Contains("a name that needs a choice or wasn't found, a sign-in the Azure CLI says is missing or expired or a credential that can't be used, the resource to check wasn't found or can't be read, or `run` found none of the VMs that were named. | If a report was printed, answer from it. If only an error was printed and its first line starts with `FAILED:`, follow the `FAILED:` rule below. Otherwise the input was wrong: quote the error and explain the format. |", text);
            Assert.DoesNotContain("a sign-in problem", text);
        }
        Assert.Contains("When azops couldn't get its first token and printed no report, the answer keeps the five parts and says that nothing was checked, with the cause azops names: 未登入 only when the Azure CLI has no account or the sign-in expired, and 讀不到登入狀態 when azops couldn't read the sign-in state.", Skill("az-help"));
        var readme = File.ReadAllText(Path.Combine(Plugin, "tools", "azops", "README.md"));
        Assert.Contains("| `FAILED: could not read the sign-in state` |", readme);
        Assert.Contains("| `FAILED: not signed in` | The Azure CLI says it has no account, or that the sign-in expired. Run `az login`. | 2 |", readme);
        Assert.DoesNotContain("a sign-in problem", readme);
        Assert.DoesNotContain("reports every Azure CLI error", readme);
        Assert.Contains("Also when no token was to be had and the cause is unknown, as with `FAILED: could not read the sign-in state`; then only the error is printed. |", readme);
    }
}
