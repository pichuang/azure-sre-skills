namespace Release.Tests;

public class RepoTests
{
    private static RunResult Git(params string[] args) => Proc.Run(Tools.Find("git") ?? "git", args);

    // .github/skills is an index of relative symlinks (mode 120000). A Windows checkout without
    // symlink support turns them into text files, so check the Git index rather than the disk.
    [Fact]
    public void SkillsIndexHasOneSymlinkPerPluginSkill()
    {
        var entries = Git("ls-files", "-s", ".github/skills").Lines.Where(l => l.Length > 0)
            .Select(l => l.Split([' ', '\t'], 4)).ToDictionary(p => p[3], p => p[0]);
        var skills = Directory.GetDirectories(Repo.Path(".github", "plugins", "azure-sre", "skills")).Select(Path.GetFileName).Order().ToArray();
        Assert.NotEmpty(skills);
        Assert.Equal(skills.Select(s => ".github/skills/" + s), entries.Keys.Order());
        foreach (var (path, mode) in entries)
        {
            Assert.Equal("120000", mode);
            Assert.Equal("../plugins/azure-sre/skills/" + Path.GetFileName(path), Git("cat-file", "-p", ":" + path).Output.Trim());
            Assert.True(File.Exists(Repo.Path(".github", "plugins", "azure-sre", "skills", Path.GetFileName(path), "SKILL.md")));
        }
    }

    // A rerun of the release workflow may refresh the assets of a draft, never of a published release.
    [Fact]
    public void ReleaseWorkflowOnlyUploadsToDrafts()
    {
        var workflow = File.ReadAllText(Repo.Path(".github", "workflows", "release.yml"));
        var check = workflow.IndexOf("--json isDraft", StringComparison.Ordinal);
        var upload = workflow.IndexOf("gh release upload", StringComparison.Ordinal);
        Assert.True(check > 0 && check < upload, "release.yml must read isDraft before it uploads");
        Assert.Contains("is already published", workflow);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(workflow, "gh release create .*--draft"));
        Assert.DoesNotContain("workflow_dispatch", workflow);
    }

    // The quick start says that there's nothing to download yet before it shows the commands, and
    // its commands fail when the installer can't be downloaded.
    [Fact]
    public void ReadmeQuickStartFailsLoudly()
    {
        var readme = File.ReadAllText(Repo.Path("README.md"));
        var quick = readme[readme.IndexOf("## Quick start", StringComparison.Ordinal)..readme.IndexOf("## Architecture", StringComparison.Ordinal)];
        var notice = quick.IndexOf("no `azops` binaries", StringComparison.Ordinal);
        Assert.True(notice > 0 && notice < quick.IndexOf("```", StringComparison.Ordinal), "say that there are no binaries yet before the first command");
        Assert.DoesNotContain("| sh", readme);
        // The installer is downloaded over HTTPS to a new temporary file, never to a name in the current folder.
        var command = ShInstaller.QuickStart("https://example.invalid");
        Assert.Contains("mktemp", command);
        Assert.Matches("""--proto ['"]=http['"] --proto-redir ['"]=http['"] -fsSLo "\$f" """, command);
        foreach (var text in new[] { readme, File.ReadAllText(Repo.Path("scripts", "install.sh")), File.ReadAllText(Repo.Path("scripts", "install.ps1")) })
            Assert.DoesNotMatch(@"-(o|fsSLo) install\.sh|sh install\.sh", text);
    }

    // Windows PowerShell 5.1 defines these commands in script modules. Started from a tool that PowerShell 7 started, it
    // inherits PSModulePath, finds PowerShell 7's modules first, and can't load them. The scripts use .NET instead.
    // The Windows PowerShell 5.1 installer tests run in that environment; this check runs on every platform.
    [Fact]
    public void PowerShellScriptsUseNoCommandThatWindowsPowerShellLoadsFromAScriptModule()
    {
        string[] commands = ["Get-FileHash", "Expand-Archive", "Compress-Archive", "New-Guid", "New-TemporaryFile", "Format-Hex", "Import-PowerShellDataFile", "ConvertFrom-SddlString"];
        foreach (var script in new[] { Repo.Path("scripts", "install.ps1"), Repo.Path(".github", "plugins", "azure-sre", "tools", "azops", "build.ps1") })
        {
            var code = string.Join('\n', File.ReadAllLines(script).Where(l => !l.TrimStart().StartsWith('#')));
            foreach (var command in commands)
                Assert.False(code.Contains(command, StringComparison.OrdinalIgnoreCase), $"{Path.GetFileName(script)} calls {command}");
        }
    }

    // The release workflow and the docs name the same RIDs as the packager and AzOps.csproj.
    [Fact]
    public void SupportedRidsAgreeEverywhere()
    {
        var csproj = File.ReadAllText(Repo.Path(".github", "plugins", "azure-sre", "tools", "azops", "AzOps.csproj"));
        Assert.Contains("<AzOpsSupportedRids>" + string.Join(';', AzOpsPackager.Rids) + "</AzOpsSupportedRids>", csproj);
        var workflow = File.ReadAllText(Repo.Path(".github", "workflows", "release.yml"));
        foreach (var rid in AzOpsPackager.Rids)
            Assert.Contains("rid: " + rid + ",", workflow);
        var build = File.ReadAllText(Repo.Path(".github", "plugins", "azure-sre", "tools", "azops", "build.ps1"));
        Assert.Contains("'" + string.Join("', '", AzOpsPackager.Rids) + "'", build);
    }
}
