using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzOps.Tests;

/// <summary>
/// Checks on the plugin's files: skill front matter, the .github/skills index, the KQL
/// files, and that the preview skills never tell an agent to run something on a VM.
/// They run only inside a clone, where the repository root can be found.
/// </summary>
public class RepoChecksTests
{
    private static readonly string? Root = FindRoot();
    private static readonly string[] SlashSkills = ["az-check", "az-conn", "az-help", "az-run"];
    private static readonly string[] ExecutionWords =
        ["runcmd", "run-command", "runCommand", "Invoke-AzVMRunCommand", "net-path", "az vm ", "--confirm", "--yes"];

    private static string? FindRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, ".github", "plugin", "marketplace.json")))
                return dir.FullName;
        return null;
    }

    private static string Plugin => Path.Combine(Root!, ".github", "plugins", "azure-sre");
    private static string[] SkillNames => Directory.GetDirectories(Path.Combine(Plugin, "skills")).Select(Path.GetFileName).Order().ToArray()!;
    private static string Skill(string name) => File.ReadAllText(Path.Combine(Plugin, "skills", name, "SKILL.md"));

    private static Dictionary<string, string> FrontMatter(string text)
    {
        var match = Regex.Match(text, @"\A---\n(.*?)\n---\n", RegexOptions.Singleline);
        Assert.True(match.Success, "SKILL.md must start with front matter.");
        return match.Groups[1].Value.Split('\n').Select(l => l.Split(':', 2)).Where(p => p.Length == 2 && !p[0].StartsWith(' '))
            .ToDictionary(p => p[0].Trim(), p => p[1].Trim().Trim('"'));
    }

    [Fact]
    public void EverySkillHasFrontMatterThatMatchesItsFolder()
    {
        if (Root is null) return;
        Assert.Equal(10, SkillNames.Length);
        foreach (var name in SkillNames)
        {
            var meta = FrontMatter(Skill(name));
            Assert.Equal(name, meta["name"]);
            Assert.InRange(meta["description"].Length, 40, 1024);
        }
    }

    [Fact]
    public void SlashSkillsStatePurposeAndArgumentsFirstAndKeepNamesShort()
    {
        if (Root is null) return;
        Assert.Equal(SlashSkills, SkillNames.Where(n => n.StartsWith("az-", StringComparison.Ordinal)));
        foreach (var name in SlashSkills)
        {
            var text = Skill(name);
            var meta = FrontMatter(text);
            Assert.Matches(@"^[^.]+\. Arguments: [<\[]", meta["description"]);
            Assert.Contains(meta["argument-hint"], meta["description"]);
            Assert.Contains($"/{name}", meta["description"]);
            Assert.Contains("$ARGUMENTS", text);
            Assert.Contains("結論、依據、還不知道的事、下一步、耗時", text);
        }
    }

    [Fact]
    public void SkillIndexHasOneRelativeSymlinkPerSkill()
    {
        if (Root is null) return;
        var index = Path.Combine(Root, ".github", "skills");
        var links = Directory.GetFileSystemEntries(index).Select(Path.GetFileName).Order().ToArray();
        Assert.Equal(SkillNames, links);
        foreach (var name in SkillNames)
            Assert.Equal($"../plugins/azure-sre/skills/{name}", new DirectoryInfo(Path.Combine(index, name)).LinkTarget?.Replace('\\', '/'));
        // Git must record a symlink (mode 120000), not a copy, for the entries it tracks.
        foreach (var line in Git("ls-files", "-s", "--", ".github/skills") ?? [])
            Assert.StartsWith("120000 ", line);
    }

    [Fact]
    public void EveryKqlFileIsUsedAndEveryUsedQueryExists()
    {
        if (Root is null) return;
        var folder = Path.Combine(Plugin, "tools", "azops");
        var files = Directory.GetFiles(Path.Combine(folder, "Kql"), "*.kql").Select(Path.GetFileNameWithoutExtension).Order().ToArray();
        var source = string.Concat(Directory.GetFiles(folder, "*.cs").Select(File.ReadAllText));
        var used = Regex.Matches(source, "\"((?:conn|check|run|resolve|resource)-[a-z-]+)\"").Select(m => m.Groups[1].Value).Distinct().Order().ToArray();
        Assert.Equal(files, used);
        Assert.Equal(files, Kql.Names.Order());
        foreach (var file in files)
            Assert.StartsWith("//", File.ReadAllText(Path.Combine(folder, "Kql", file + ".kql")));
    }

    [Fact]
    public void PreviewSkillsNeverTellAnAgentToRunAnythingOnAVm()
    {
        if (Root is null) return;
        foreach (var name in SlashSkills)
            foreach (var word in ExecutionWords)
                Assert.DoesNotContain(word, Skill(name), StringComparison.OrdinalIgnoreCase);
        var run = Skill("az-run");
        Assert.Contains("never runs anything on a VM", run);
        var commands = Regex.Matches(run, "```bash\n(.*?)```", RegexOptions.Singleline)
            .SelectMany(m => m.Groups[1].Value.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).ToArray();
        Assert.NotEmpty(commands);
        // Every command in the skill is one of these shapes. None of them sends anything to a VM.
        string[] shapes = ["azops run ", "cd -P ", "'<full path to azops>' preview-capability", "d=\"$(mktemp -d)\" && chmod 700 ", "chmod 600 ", "rm -f '<that folder>/script.txt' && rmdir "];
        Assert.All(commands, c => Assert.True(shapes.Any(shape => c.StartsWith(shape, StringComparison.Ordinal)), c));
        // The script goes to a private folder outside the repository and is removed on every way out.
        Assert.Contains("mktemp -d", run);
        Assert.Contains("chmod 600 '<that folder>/script.txt'", run);
        Assert.Contains("also when you stop early for any reason", run);
        Assert.Contains("don't try another way to delete it", run);
        Assert.Contains("is still at that path", run);
    }

    [Fact]
    public void PreviewSkillsHaveNoFallbackAndCheckTheInputBeforeRunning()
    {
        if (Root is null) return;
        foreach (var name in new[] { "az-conn", "az-check", "az-run" })
        {
            var text = Skill(name);
            // Without azops the skill stops. It never answers with queries of its own.
            foreach (var gone in new[] { "Fallback", "az graph query", "az monitor", "az network", "PRELIMINARY" })
                Assert.DoesNotContain(gone, text);
            Assert.Contains("Then stop.", text);
            Assert.Contains("Windows isn't supported in this preview", text);
            // The plugin's own copy comes first; a copy on PATH must show that it has the command.
            Assert.True(text.IndexOf("The copy in this plugin", StringComparison.Ordinal) < text.IndexOf("`azops` on `PATH`", StringComparison.Ordinal));
            // Both copies must print the capability ID of this build. --help alone can't tell an older preview apart.
            Assert.Contains($"'<full path to azops>' {TriageArgs.CapabilityCommand}", text);
            Assert.Contains($"the output is exactly `{TriageArgs.Capability}`", text);
            Assert.Contains("The capability check is the same for both.", text);
            Assert.Contains("Don't use it.", text);
            Assert.Contains("write each one as `'\\''`", text);
            Assert.Contains("`Complete` on the first line means every planned read finished.", text);
            // Values are checked against a character list before anything runs, then quoted.
            Assert.Contains("## Check the input before you run anything", text);
            Assert.Contains("Letters, digits, and `/ . _ - ( )` only", text);
            Assert.Contains("don't run azops", text);
            Assert.Contains("single quotes", text);
            // The exit code and the report are read separately.
            Assert.Contains("answer from it first, then say which sources are missing", text);
            Assert.Contains("`--timeout 10m`", text);
            Assert.Contains("Don't write a shell command that contains the user's values", text);
        }
        var run = Skill("az-run");
        Assert.Contains("Don't show the script text in the answer", run);
        Assert.Contains("Don't use `--script` from this skill", run);
        Assert.DoesNotContain("the script text,", FrontMatter(run)["description"]);
    }

    [Fact]
    public void PreviewSkillsShareOneSetOfAnswerRulesAndCallAzopsOnce()
    {
        if (Root is null) return;
        string Shared(string name) => Regex.Match(Skill(name), "<!-- shared:az-rules -->.*<!-- /shared:az-rules -->", RegexOptions.Singleline).Value;
        Assert.True(Shared("az-conn").Length > 1000);
        Assert.Equal(Shared("az-conn"), Shared("az-check"));
        Assert.Equal(Shared("az-conn"), Shared("az-run"));
        foreach (var (name, command) in new[] { ("az-conn", "azops conn "), ("az-check", "azops check "), ("az-run", "azops run ") })
        {
            Assert.Contains(command, Skill(name));
            Assert.Contains("Run azops once", Skill(name));
            Assert.Contains("cd -P ../../tools/azops/out && pwd -P", Skill(name));
        }
    }

    [Fact]
    public void RuntimeLogicIsInAzopsAndNotInShellScriptsUnderSkills()
    {
        if (Root is null) return;
        // Checked against the files Git tracks, so a stray local file doesn't fail the build but a committed one does.
        var tracked = Git("ls-files", "--", ".github/plugins/azure-sre/skills");
        if (tracked is null) return;
        Assert.DoesNotContain(tracked, f => f.EndsWith(".sh", StringComparison.Ordinal) || f.EndsWith(".jq", StringComparison.Ordinal) ||
            f.EndsWith(".ps1", StringComparison.Ordinal) || (f.EndsWith(".kql", StringComparison.Ordinal) && f.Contains("/az-", StringComparison.Ordinal)));
        foreach (var name in SlashSkills)
            Assert.DoesNotMatch(@"\.(sh|jq|ps1)\b", Skill(name).Replace("build.sh", ""));
    }

    [Fact]
    public void RoutingAndReadmeListEverySkillAndVersionsAgree()
    {
        if (Root is null) return;
        var routing = File.ReadAllText(Path.Combine(Plugin, "instructions", "azure-sre.instructions.md"));
        var readme = File.ReadAllText(Path.Combine(Root, "README.md"));
        foreach (var name in SkillNames)
        {
            Assert.Contains($"`{name}`", routing);
            Assert.Contains($"skills/{name}/SKILL.md", readme);
        }
        Assert.DoesNotContain("net-path", routing);
        Assert.DoesNotContain("--include-children", routing);
        using var plugin = JsonDocument.Parse(File.ReadAllText(Path.Combine(Plugin, "plugin.json")));
        using var market = JsonDocument.Parse(File.ReadAllText(Path.Combine(Root, ".github", "plugin", "marketplace.json")));
        var version = plugin.RootElement.GetProperty("version").GetString();
        Assert.Contains(market.RootElement.GetProperty("plugins").EnumerateArray(),
            p => p.GetProperty("name").GetString() == "azure-sre" && p.GetProperty("version").GetString() == version);
    }

    private static string[]? Git(params string[] args)
    {
        try
        {
            var info = new ProcessStartInfo("git") { WorkingDirectory = Root!, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var arg in args)
                info.ArgumentList.Add(arg);
            using var process = Process.Start(info)!;
            var output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            return process.ExitCode == 0 ? output.Split('\n', StringSplitOptions.RemoveEmptyEntries) : null;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return null;
        }
    }
}
