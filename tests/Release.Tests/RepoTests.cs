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
    }

    // The release workflow also runs as a rehearsal, for a pull request and by hand. Only its publish job may write
    // to the repository or touch a release, and that job runs only for a v* tag.
    [Fact]
    public void OnlyThePublishJobOfTheReleaseWorkflowCanWrite()
    {
        var workflow = File.ReadAllText(Repo.Path(".github", "workflows", "release.yml"));
        Assert.Contains("\npermissions: {}\n", workflow);
        Assert.DoesNotContain("pull_request_target", workflow);
        // A v* tag releases; a pull request that changes the release files, and a run started by hand, rehearse.
        var triggers = workflow[workflow.IndexOf("\non:\n", StringComparison.Ordinal)..workflow.IndexOf("\npermissions:", StringComparison.Ordinal)];
        Assert.Equal(["push", "workflow_dispatch", "pull_request"], System.Text.RegularExpressions.Regex.Matches(triggers, @"\n  ([a-z_]+):").Select(m => m.Groups[1].Value));
        Assert.Contains("\n  push:\n    tags: ['v*']\n  workflow_dispatch:\n  pull_request:\n    paths:\n", triggers);
        foreach (var path in new[] { ".github/workflows/release.yml", "scripts/**", "global.json", ".github/plugin/marketplace.json", ".github/plugins/azure-sre/plugin.json",
            ".github/plugins/azure-sre/tools/azops/AzOps.csproj", ".github/plugins/azure-sre/tools/azops/build.ps1", ".github/plugins/azure-sre/tools/azops/build.sh" })
            Assert.Contains($"\n      - {path}\n", triggers);
        // The event is in the group: a rehearsal for the same ref must not replace a release that is waiting.
        Assert.Contains("\nconcurrency:\n  group: release-${{ github.event_name }}-${{ github.ref }}\n", workflow);
        Assert.Contains("\n  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\n", workflow);
        var jobs = System.Text.RegularExpressions.Regex.Split(workflow[workflow.IndexOf("\njobs:\n", StringComparison.Ordinal)..], @"\n(?=  [a-z-]+:\n)")
            .Skip(1).ToDictionary(j => j[..j.IndexOf(':')].Trim(), j => j);
        Assert.Equal(["assets", "build", "install", "publish", "test"], jobs.Keys.Order());
        foreach (var (name, job) in jobs)
        {
            var permissions = System.Text.RegularExpressions.Regex.Match(job, @"\n    permissions:\n((?:      .+\n)+)").Groups[1].Value;
            Assert.True(permissions == (name == "publish" ? "      contents: write\n" : "      contents: read\n"), $"{name}: {permissions}");
            Assert.True(name == "publish" || (!job.Contains("gh release") && !job.Contains("GH_TOKEN") && !job.Contains("github.token") && !job.Contains("secrets.")), name + " must not reach a release");
        }
        Assert.Contains("\n    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n", jobs["publish"]);
        // The publish job attaches the files the install job installed, and waits for it.
        Assert.Contains("\n    needs: [test, assets, install]\n", jobs["publish"]);
        Assert.DoesNotContain("actions/checkout", jobs["publish"]);
        // Before the assets are kept, the packager checks them and unzip, gzip, and tar test them, in that order.
        var assets = jobs["assets"];
        int At(string text) => assets.IndexOf(text, StringComparison.Ordinal) is var at and >= 0 ? at : throw new Xunit.Sdk.XunitException("the assets job lacks: " + text);
        Assert.True(At("package-azops.cs -- --check dist --version $env:ASSET_VERSION") < At("unzip -tq $asset.FullName"));
        Assert.True(At("unzip -tq $asset.FullName") < At("gzip -t $asset.FullName") && At("gzip -t $asset.FullName") < At("tar -tzf $asset.FullName | Out-Null"));
        Assert.True(At("tar -tzf $asset.FullName | Out-Null") < At("bash scripts/package-offline.sh"));
        Assert.True(At("if ($count -ne 27)") < At("actions/upload-artifact@"));
        Assert.Contains("Get-ChildItem dist -File -Filter '*.zip'", assets);
        Assert.Contains("Get-ChildItem dist -File -Filter '*.tar.gz'", assets);
        var build = jobs["build"];
        Assert.Contains("package-azops.cs -- --offline --rid", build);
        foreach (var prefix in new[] { "azops-", "azure-sre-offline-" })
            Assert.Contains("${{ runner.temp }}/dist/" + prefix + "${{ matrix.rid }}.*", build);
        // The install job counts the installs that ran from the result file; a skipped test doesn't count as one.
        Assert.Contains("--logger 'trx;LogFileName=install.trx'", jobs["install"]);
        Assert.Contains("[int]$counters.passed -ne [int]$env:INSTALLS -or [int]$counters.failed -ne 0", jobs["install"]);
        Assert.Matches(@"actions/setup-node@[0-9a-f]{40}\b", jobs["install"]);
        Assert.Contains("COPILOT_CLI_VERSION: '1.0.129'", jobs["install"]);
        Assert.Contains("FullyQualifiedName~OfflinePackageInstallsWithTheNetworkBlocked", jobs["install"]);
        Assert.Contains("sudo unshare -n", jobs["install"]);
        Assert.Contains("New-NetFirewallRule -Name $name -DisplayName $name -Direction Outbound -Action Block", jobs["install"]);
        Assert.Contains("if: always() && runner.os == 'Windows'", jobs["install"]);
        Assert.Contains("Join-Path $env:OFFLINE_RESULTS 'offline.trx'", jobs["install"]);
        Assert.Matches(@"os: macos-latest, shells: 'sh', installs: 1 \}\n\s+- \{ os: ubuntu-latest, shells: 'sh', installs: 1 \}\n\s+- \{ os: windows-latest, shells: 'pwsh,powershell', installs: 2 \}", jobs["install"]);
        foreach (var name in new[] { "install", "publish" })
            Assert.Matches(@"actions/download-artifact@[0-9a-f]{40}[^\n]*\n        with:\n          name: release-assets\n", jobs[name]);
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
        foreach (var text in new[] { quick, File.ReadAllText(Repo.Path("scripts", "install.sh")), File.ReadAllText(Repo.Path("scripts", "install.ps1")) })
            Assert.DoesNotMatch(@"-(o|fsSLo) install\.sh|sh install\.sh", text);
    }

    [Fact]
    public void ReadmeExplainsOfflineAssetsAndMarketplaceRecovery()
    {
        var readme = File.ReadAllText(Repo.Path("README.md"));
        var offline = readme[readme.IndexOf("## Install in an offline", StringComparison.Ordinal)..readme.IndexOf("## Verify the installation", StringComparison.Ordinal)];
        foreach (var rid in AzOpsPackager.Rids)
            Assert.Contains(AzOpsPackager.AssetName(rid, offline: true), offline);
        Assert.Contains("`sh install.sh`", offline);
        Assert.Contains(@"`powershell -ExecutionPolicy Bypass -File .\install.ps1`", offline);
        Assert.Contains("exits with code 1", offline);
        // --force removes whatever marketplace has the name, so the README gives the check to make first.
        Assert.Contains("`pichuang (Local: <install folder>)`", offline);
        Assert.Contains("don't use `--force`", offline);
        Assert.DoesNotContain("rename the installer", offline);
        Assert.DoesNotContain("another user", offline);
        Assert.Matches(@"1\. `copilot plugin uninstall azure-sre@pichuang`\r?\n2\. `copilot plugin marketplace remove pichuang`\r?\n3\. Rerun", offline);
    }

    // Windows PowerShell 5.1 defines these commands in script modules. Started from a tool that PowerShell 7 started, it
    // inherits PSModulePath, finds PowerShell 7's modules first, and can't load them. The scripts use .NET instead.
    // Get-Acl fails to load there as well, though its module isn't a script module.
    // The Windows PowerShell 5.1 installer tests run in that environment; this check runs on every platform.
    [Fact]
    public void PowerShellScriptsUseNoCommandThatWindowsPowerShellLoadsFromAScriptModule()
    {
        string[] commands = ["Get-FileHash", "Expand-Archive", "Compress-Archive", "New-Guid", "New-TemporaryFile", "Format-Hex", "Import-PowerShellDataFile", "ConvertFrom-SddlString", "Get-Acl"];
        foreach (var script in new[] { Repo.Path("scripts", "install.ps1"), Repo.Path(".github", "plugins", "azure-sre", "tools", "azops", "build.ps1") })
        {
            var code = string.Join('\n', File.ReadAllLines(script).Where(l => !l.TrimStart().StartsWith('#')));
            foreach (var command in commands)
                Assert.False(code.Contains(command, StringComparison.OrdinalIgnoreCase), $"{Path.GetFileName(script)} calls {command}");
        }
    }

    // The release workflow and the docs name the same RIDs as the packager and AzOps.csproj.
    // MSBuild reads every environment variable as a property. VERSION with a tag such as v0.3.0 becomes the project's
    // Version, which isn't a version NuGet accepts, so restore fails without saying why.
    [Fact]
    public void NoWorkflowSetsAnEnvironmentVariableThatMSBuildReadsAsAProperty()
    {
        string[] properties = ["Version", "Configuration", "Platform", "RuntimeIdentifier", "TargetFramework", "OutputPath"];
        foreach (var file in Directory.GetFiles(Repo.Path(".github", "workflows"), "*.yml"))
        {
            var env = -1; // the indentation of the env: block the line is in, or -1 outside one
            foreach (var line in File.ReadAllLines(file))
            {
                var indent = line.Length - line.TrimStart().Length;
                if (line.Trim().Length == 0 || line.TrimStart().StartsWith('#')) continue;
                if (env >= 0 && indent <= env) env = -1;
                if (env >= 0) Assert.DoesNotContain(line.Trim().Split(':')[0], properties, StringComparer.OrdinalIgnoreCase);
                else if (line.Trim() == "env:") env = indent;
            }
        }
    }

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
