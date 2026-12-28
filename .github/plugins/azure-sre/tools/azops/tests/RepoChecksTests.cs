using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzOps.Tests;

/// <summary>
/// Checks on the plugin's files: skill front matter, the .github/skills index, the KQL
/// files, and that the preview skills never tell an agent to run something on a VM.
/// They run only inside a clone, where the repository root can be found.
/// </summary>
public partial class RepoChecksTests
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
            Assert.Contains("結論、依據、還不知道的事、下一步、總耗時", text);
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
        {
            var entry = Path.Combine(index, name);
            // A Windows checkout without symlink support holds a file with the target as its text. Git's mode is checked below.
            var target = OperatingSystem.IsWindows() && File.Exists(entry) && new FileInfo(entry).LinkTarget is null
                ? File.ReadAllText(entry).Trim() : new DirectoryInfo(entry).LinkTarget?.Replace('\\', '/');
            Assert.Equal($"../plugins/azure-sre/skills/{name}", target);
        }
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

    private static string[] PowerShellBlocks(string skill) => Regex.Matches(skill, "```powershell\n(.*?)```", RegexOptions.Singleline)
        .Select(m => string.Join('\n', m.Groups[1].Value.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))).ToArray();

    private const string FindOnWindows =
            """
            $s = Get-Item -LiteralPath '<folder that holds this SKILL.md>' -Force; if ($s.LinkType) { $t = @($s.Target)[0]; if (-not [System.IO.Path]::IsPathRooted($t)) { $t = Join-Path $s.Parent.FullName $t }; $s = Get-Item -LiteralPath $t -Force }; $exe = [System.IO.Path]::GetFullPath((Join-Path $s.FullName '../../tools/azops/out/azops.exe')); if (Test-Path -LiteralPath $exe -PathType Leaf) { $exe } else { 'no copy in the plugin' }
            """;
    private const string PathOnWindows =
            """
            (Get-Command azops.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
            """;
    private const string CapabilityOnWindows =
            """
            & '<full path to azops.exe>' preview-capability; "exit code $LASTEXITCODE"
            """;
    private const string TempOnWindows =
            """
            $ErrorActionPreference = 'Stop'
            $d = [System.IO.Path]::GetFullPath((Join-Path ([System.IO.Path]::GetTempPath()) ([System.IO.Path]::GetRandomFileName())))
            for ($p = Split-Path -Parent $d; $p; $p = Split-Path -Parent $p) { if ((Get-Item -LiteralPath $p -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw "stop: $p is a link" } }
            $roots = @((Get-Location).ProviderPath); try { $top = & git rev-parse --show-toplevel 2>$null; if ($LASTEXITCODE -eq 0 -and $top) { $roots += $top } } catch { }
            foreach ($r in $roots) { $root = [System.IO.Path]::GetFullPath($r).TrimEnd('\', '/') + '\'; if (($d + '\').StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) { throw 'stop: the folder would be inside the repository or the working folder' } }
            $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
            $acl = New-Object System.Security.AccessControl.DirectorySecurity
            $acl.SetAccessRuleProtection($true, $false)
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($me, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
            New-Item -ItemType Directory -Path $d | Out-Null
            try { Set-Acl -LiteralPath $d -AclObject $acl; $now = Get-Acl -LiteralPath $d; $others = @($now.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference -ne $me }); if (-not $now.AreAccessRulesProtected -or $others.Count -gt 0) { throw 'stop: the folder is not private' } } catch { [System.IO.Directory]::Delete($d, $false); throw }
            $d
            """;
    private const string RunOnWindows =
            """
            & '<full path to azops.exe>' run '<VM or scope>' --file '<that folder>\script.txt'
            """;
    private const string CleanOnWindows =
            """
            $d = '<that folder>'; $f = Join-Path $d 'script.txt'; try { if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force -ErrorAction Stop }; [System.IO.Directory]::Delete($d, $false); 'removed' } catch { "not removed: $($_.Exception.Message)" }
            """;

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
        // The one other command is the README's install command, whole. The skill gives it to the user and doesn't run it.
        var (installSh, installPs) = ReadmeInstallCommands();
        Assert.All(commands, c => Assert.True(c == installSh || shapes.Any(shape => c.StartsWith(shape, StringComparison.Ordinal)), c));
        // The PowerShell steps on Windows are compared whole, block by block: a block with anything added to it fails.
        string[] shared = [FindOnWindows, PathOnWindows, CapabilityOnWindows, installPs];
        Assert.Equal([TempOnWindows, RunOnWindows, CleanOnWindows, .. shared], PowerShellBlocks(run));
        Assert.Equal(shared, PowerShellBlocks(Skill("az-conn")));
        Assert.Equal(shared, PowerShellBlocks(Skill("az-check")));
        // The Windows folder is checked before any script text is written: no link on the way to it, outside the repository
        // by whole folder names, and readable by the current user only. The removal never recurses.
        Assert.Contains("[System.IO.FileAttributes]::ReparsePoint", TempOnWindows);
        Assert.Contains("SetAccessRuleProtection($true, $false)", TempOnWindows);
        Assert.Contains("[System.IO.Directory]::Delete($d, $false)", CleanOnWindows);
        Assert.DoesNotContain("-Recurse", run);
        Assert.Contains("If the block stops with an error, or prints anything other than one folder path, don't write the script anywhere.", run);
        Assert.Contains("If the session is ended from outside, the file can remain", run);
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
            // Windows has its own steps, and the skill says that they are untested.
            Assert.DoesNotContain("Windows isn't supported", text);
            Assert.Contains("the executable is `azops.exe`", text);
            Assert.Contains("The PowerShell steps haven't been run on a Windows machine yet.", text);
            Assert.Contains("say that the Windows steps of this preview are untested, and stop. Don't try another way.", text);
            // The copy on PATH is azops.exe by name, so a .cmd or .bat of that name is never a candidate.
            Assert.Contains(PathOnWindows, text);
            Assert.DoesNotContain("Get-Command azops ", text);
            // The skill folder can be a link, so the plugin's copy is found from the link's target.
            Assert.DoesNotContain("Resolve-Path", text);
            Assert.Contains("`.\\tools\\azops\\build.ps1`", text);
            Assert.Contains("write a single quote in a path as `''`", text);
            Assert.Contains("Never build the command with `Invoke-Expression`, `cmd /c`, `Start-Process`", text);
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
            Assert.DoesNotMatch(@"\.(sh|jq|ps1)\b", Skill(name).Replace("build.sh", "").Replace("build.ps1", "").Replace("install.sh", "").Replace("install.ps1", ""));
    }

    private const string BuildFromSource =
        "2. Or build from source: `bash tools/azops/build.sh` in the plugin folder builds azops with the .NET 10 SDK and PowerShell 7 (the first build downloads packages and takes a few minutes). " +
        "On Windows, `.\\tools\\azops\\build.ps1` run from PowerShell in the plugin folder does the same.";

    private static (string Sh, string PowerShell) ReadmeInstallCommands()
    {
        var readme = File.ReadAllText(Path.Combine(Root!, "README.md")).Split('\n').Select(l => l.Trim()).ToArray();
        return (Assert.Single(readme, l => l.StartsWith("sh -c ", StringComparison.Ordinal) && l.Contains("/scripts/install.sh", StringComparison.Ordinal)),
            Assert.Single(readme, l => l.StartsWith("irm ", StringComparison.Ordinal) && l.Contains("/scripts/install.ps1", StringComparison.Ordinal)));
    }

    [Fact]
    public void SkillsGiveTheReadmeInstallCommandsBeforeTheBuild()
    {
        if (Root is null) return;
        // The two quick start commands, as the README has them.
        var (sh, ps) = ReadmeInstallCommands();
        foreach (var name in SlashSkills)
        {
            var text = Skill(name);
            var lines = text.Split('\n').Select(l => l.Trim()).ToArray();
            // Each command is a whole line of the skill, so a changed README command fails here until the skills follow.
            Assert.Single(lines, l => l == sh);
            Assert.Single(lines, l => l == ps);
            Assert.Single(lines, l => l.Contains("install.sh", StringComparison.Ordinal));
            Assert.Single(lines, l => l.Contains("install.ps1", StringComparison.Ordinal));
            // The release comes first and the build second, and the skill only gives the commands.
            var install = text.IndexOf(sh, StringComparison.Ordinal);
            Assert.True(install < text.IndexOf(ps, StringComparison.Ordinal));
            Assert.True(text.IndexOf(ps, StringComparison.Ordinal) < text.IndexOf("tools/azops/build.sh", StringComparison.Ordinal));
            Assert.Equal(text.IndexOf("build.sh", StringComparison.Ordinal), text.LastIndexOf("build.sh", StringComparison.Ordinal));
            Assert.Contains("Give the commands only: don't run them yourself.", text);
            Assert.Contains("A copy in the plugin folder is tried first, and when it is missing or fails the check the copy on `PATH` is tried next", text);
            Assert.Contains("1. Install the release. It needs no .NET SDK", text);
            // The build line is the same whole line in every skill, for bash and for Windows, and names files that exist.
            Assert.Single(lines, l => l == BuildFromSource);
            Assert.Single(lines, l => l.Contains("build.ps1", StringComparison.Ordinal));
            Assert.True(File.Exists(Path.Combine(Plugin, "tools", "azops", "build.sh")));
            Assert.True(File.Exists(Path.Combine(Plugin, "tools", "azops", "build.ps1")));
            // The release isn't promised to match the plugin: before a release is published, the build is the way.
            Assert.DoesNotContain("matches the plugin", text);
            Assert.Contains("If no release with `azops` is published yet, or the installed copy still fails the capability check, use the build from source below.", text);
        }
        // The three commands that run azops stop after giving the commands.
        foreach (var name in SlashSkills.Where(n => n != "az-help"))
        {
            var text = Skill(name);
            var stop = text.IndexOf("Then stop. Don't answer the question with Azure CLI, Resource Graph, or KQL queries of your own, and don't answer from memory.", StringComparison.Ordinal);
            Assert.True(stop > text.IndexOf("tools/azops/build.sh", StringComparison.Ordinal));
            Assert.Contains("If no candidate passes, tell the user which copies you tried and what each printed.", text);
            // A missing copy or a wrong capability ID leads to the next candidate, on Windows too.
            Assert.Contains("When the plugin has no copy, or its copy prints another capability ID or exits with another code, try the copy on `PATH` next.", text);
            Assert.Contains("A copy that isn't there, or a copy that fails the capability check, isn't a failed step: go on to the next candidate.", text);
        }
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
        // net-path runs a probe inside a VM. The routing may name it only to say that it waits for separate approval.
        foreach (var row in routing.Split('\n').Where(r => r.Contains("net-path", StringComparison.Ordinal)))
        {
            Assert.DoesNotContain("start with `azops net-path", row, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("don't start with it. Run it only after the user approves that step separately.", row);
        }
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
