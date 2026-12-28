using System.Text.RegularExpressions;

namespace AzOps.Tests;

// Second usability round: what the skills, the routing table and the README must say.
public partial class RepoChecksTests
{
    private static string Readme => File.ReadAllText(Path.Combine(Root!, "README.md"));
    private static string Routing => File.ReadAllText(Path.Combine(Plugin, "instructions", "azure-sre.instructions.md"));

    [Fact]
    public void U2WhoChangedItHasOneAnswerAndOneWording()
    {
        if (Root is null) return;
        var check = Skill("az-check");
        // A1: two sentences, never merged, and an unfinished write is not skipped.
        Assert.Contains("`Latest change record` and `Latest write or delete with an Activity Log record` are two different things", check);
        Assert.Contains("最新的變更紀錄", check);
        Assert.Contains("最近一次有操作紀錄的寫入", check);
        Assert.Contains("Don't leave out a write because its status is `Accepted`", check);
        // A2: a change record is filed under an account; it does not say who did it.
        Assert.Contains("紀錄掛在", check);
        Assert.Contains("不能據此認定是本人修改", check);
        Assert.Contains("Never write that someone changed the resource from a change record alone", check);
        // Every route to "who changed it" starts with the same command and uses the same wording.
        var row = Assert.Single(Routing.Split('\n'), r => r.Contains("who changed it", StringComparison.Ordinal));
        Assert.Contains("`az-check`", row);
        Assert.DoesNotContain("azure-resource-investigate", row);
        var investigate = Skill("azure-resource-investigate");
        Assert.Contains("For \"who changed it\", run `/az-check` first and report its two sentences in its own words", investigate);
        Assert.Contains("紀錄掛在", investigate);
        Assert.Contains("who changed it", FrontMatter(check)["description"]);
    }

    [Fact]
    public void U2SkillsAnswerInTheUsersLanguageAndInPlainWords()
    {
        if (Root is null) return;
        foreach (var name in new[] { "az-conn", "az-check", "az-run" })
        {
            var text = Skill(name);
            Assert.Contains("Write the whole answer in the user's language, the next steps included.", text);
            Assert.DoesNotContain("The sentences under `Next steps`, unchanged.", text);
            // Status words are given in plain words, with the original word once.
            foreach (var word in new[] { "沒有檢查", "無法判斷", "在可讀的 Azure 範圍內找不到", "不適用", "結果不完整" })
                Assert.Contains(word, text);
            Assert.Contains("Say each fact once.", text);
            Assert.Contains("Counts belong under 依據", text);
            Assert.Contains("結論、依據、還不知道的事、下一步、總耗時", text);
            Assert.Contains("**總耗時 (Total time).**", text);
            Assert.DoesNotContain("Azure query time", text);
            // One candidate: the command to copy carries its resource ID, so it reads that resource and no other.
            Assert.Contains("give the user the slash command with that resource ID filled in", text);
            Assert.Contains("It isn't the time the user waited.", text);
            Assert.DoesNotContain("下一步、耗時", text);
            // B8, B6.
            Assert.Contains("Name the subscription", text);
            Assert.Contains("Similar names", text);
            Assert.Contains("只是相近", text);
            Assert.DoesNotContain("with that full name filled in", text);
        }
        Assert.Contains("下一步、總耗時", Skill("az-help"));
    }

    [Fact]
    public void U2TheFirstStepUsesThePluginsAzopsByItsFullPath()
    {
        if (Root is null) return;
        foreach (var name in new[] { "az-conn", "az-check", "az-run" })
        {
            var text = Skill(name);
            Assert.Contains("Don't run a command to find it.", text);
            Assert.Contains("`<plugin folder>/tools/azops/out/azops`", text);
            Assert.Contains("Don't run `cd`, `ls`, `command -v`, or `which` first", text);
            // The link case is the only one that still resolves the folder with a command.
            Assert.Contains("Only then resolve the link", text);
            // One command, so one permission rule covers it.
            Assert.Contains("run it as a command on its own: don't add `; echo`, `&&`, a pipe, or a redirect to it", text);
        }
    }

    [Fact]
    public void U2SkillsPassOnWhatAzopsNowSays()
    {
        if (Root is null) return;
        var check = Skill("az-check");
        Assert.Contains("還不能判斷是否健康", check);
        Assert.Contains("Don't open with \"no problem found\"", check);
        Assert.Contains("`NotApplicable`", check);
        Assert.Contains("Azure Arc agent", check);
        Assert.Contains("isn't proof that the machine is healthy", check);
        Assert.Contains("has not registered", check);
        Assert.Contains("Don't suggest registering it, a missing role, or a retry", check);
        Assert.Contains("may be the same application", check);
        // Review of round 2: closeness in time is not attribution, and registration is the cause only when azops says so.
        Assert.Contains("時間接近，不能據此認定是這次操作或本人修改", check);
        Assert.Contains("相差幾分鐘", check);
        Assert.Contains("say it as a second fact", check);
        Assert.Contains("未確認是否完成", check);
        var conn = Skill("az-conn");
        Assert.Contains("If both are missing, ask for both in one question.", conn);
        Assert.Contains("Suggest a longer time range only when azops prints that step.", conn);
        var run = Skill("az-run");
        Assert.Contains("`TargetTypeUnsupported`", run);
        Assert.Contains("only supports Azure VMs", run);
        Assert.Contains("report the script's risk category even when no target was accepted", run);
    }

    [Fact]
    public void U2TheReadmeStartsWithTheCommandsAndCoversClaudeCode()
    {
        if (Root is null) return;
        var readme = Readme;
        // The command table comes before the installer.
        Assert.True(readme.IndexOf("| `/az-conn <src> <dst> [port] [time range]` |", StringComparison.Ordinal) is > 0 and var table &&
            table < readme.IndexOf("## Quick start", StringComparison.Ordinal));
        // One count of skills everywhere.
        Assert.Equal(10, SkillNames.Length);
        Assert.Contains("ten skills", readme);
        Assert.DoesNotContain("all six skills", readme);
        Assert.DoesNotContain("the six names", readme);
        Assert.DoesNotContain("five read-only skills", readme);
        // Claude Code: how to start it and the smallest permission rule, with what /az-run needs said as it is.
        var from = readme.IndexOf("### Use the preview commands in Claude Code", StringComparison.Ordinal);
        Assert.True(from > 0);
        var claude = readme[from..readme.IndexOf("\n## ", from, StringComparison.Ordinal)];
        Assert.Contains("claude --plugin-dir", claude);
        // Three subcommands, not the whole executable: runcmd and net-path send commands to VMs and stay behind a question.
        foreach (var rule in new[] { "preview-capability", "conn *", "check *" })
            Assert.Contains($"\"Bash('<plugin-path>/tools/azops/out/azops' {rule})\"", claude);
        Assert.DoesNotContain("azops' *)", claude);
        Assert.Contains("`runcmd`", claude);
        Assert.Contains("`net-path`", claude);
        Assert.Contains("hasn't been tried in an interactive session", claude);
        foreach (var command in new[] { "mktemp", "chmod", "rm", "rmdir" })
            Assert.Contains($"`{command}`", claude);
        Assert.Contains("`claude -p`", claude);
        Assert.DoesNotContain("The skills run nothing else.", readme);
        // What a new user could not find.
        Assert.Contains("A VM or NIC name or resource ID also works", readme);
        Assert.Contains("`--children`", readme);
        Assert.Contains("covers one day at most", readme);
        Assert.Contains("say \"Azure\" in the question", readme);
        Assert.Contains("這台 Azure VM", readme);
        Assert.Contains("| `az-conn`, `az-check`, `az-run` |", readme);
        Assert.Contains("total time", readme);
        Assert.DoesNotContain("Azure query time", readme);
        Assert.Contains("needs a Microsoft Graph permission to read directory objects", readme);
        Assert.Contains("Three sets of subscriptions", readme);
    }

    [Fact]
    public void U2TheCapabilityIdIsTheSameEverywhere()
    {
        if (Root is null) return;
        Assert.Equal("azure-sre-preview-6", TriageArgs.Capability);
        string[] files = [Path.Combine(Plugin, "skills", "az-conn", "SKILL.md"), Path.Combine(Plugin, "skills", "az-check", "SKILL.md"),
            Path.Combine(Plugin, "skills", "az-run", "SKILL.md"), Path.Combine(Plugin, "skills", "az-help", "SKILL.md"),
            Path.Combine(Plugin, "tools", "azops", "README.md"), Path.Combine(Root, ".github", "workflows", "ci.yml"),
            Path.Combine(Root, ".github", "workflows", "release.yml")];
        foreach (var file in files)
        {
            var ids = Regex.Matches(File.ReadAllText(file), "azure-sre-preview-[0-9]+").Select(m => m.Value).Distinct().ToArray();
            Assert.Equal([TriageArgs.Capability], ids);
        }
    }
}
