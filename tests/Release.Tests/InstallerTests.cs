namespace Release.Tests;

// Every scenario runs against install.sh (sh, or TEST_SHELL) and install.ps1 (pwsh, and Windows
// PowerShell 5.1 on Windows), with the same expected exit codes and messages. The scenarios live in
// two abstract classes, and each installer gets its own concrete classes so they run in parallel.
// A class whose shell isn't on this machine is skipped; CI sets AZOPS_TEST_REQUIRE so a missing shell fails.
// See Requirements.cs.
public abstract class ScenarioBase(string installer)
{
    protected readonly ReleaseFixture release = ReleaseFixture.Shared;
    protected Installer Need() => Installer.Need(installer);

    protected static void Expect(RunResult r, Installer i, Case c, int exit, params string[] messages)
    {
        Assert.True(r.ExitCode == exit, $"[{i}] expected exit {exit}\n{r}");
        foreach (var m in messages)
        {
            var text = i.Expand(c, m);
            Assert.True(r.Has(text), $"[{i}] missing: {text}\n{r}");
        }
    }

    protected static string InstalledExe(Installer i, Case c) => Path.Combine(c.InstallDir, i.ExeName);
    protected static string MarkerVersion(Case c) =>
        File.ReadAllLines(Path.Combine(c.InstallDir, ".azops-install")).Single(l => l.StartsWith("version=", StringComparison.Ordinal))[8..];
}

public abstract class InstallScenarios(string installer) : ScenarioBase(installer)
{
    [ScenarioFact]
    public void InstallsTheLatestReleaseWithNextSteps()
    {
        var i = Need();
        var c = i.NewCase(release, "latest");
        var r = i.Run(c);
        Expect(r, i, c, 0,
            "Downloading {asset} (latest)",
            "Verified SHA256 ",
            "Installed azops 0.5.0 ({rid}) in {dir}",
            "{cmddir} isn't on PATH. To use azops in new terminals, ",
            "Then open a new terminal.",
            "Next steps:",
            "  az login --tenant '<tenant-id>'",
            "  azops whoami --subscription '<subscription-id>'",
            "Install the skills for GitHub Copilot CLI:",
            "  copilot plugin marketplace add pichuang/azure-sre-skills",
            "  copilot plugin install azure-sre@pichuang");
        Assert.Equal("0.5.0", MarkerVersion(c));
        Assert.True(File.Exists(InstalledExe(i, c)));
        Assert.False(File.Exists(Path.Combine(c.InstallDir, "azops.pdb")));
        Assert.Empty(Directory.GetDirectories(Path.GetDirectoryName(c.InstallDir)!, ".azops-stage*"));
        // The same azops command on every platform.
        Assert.True(File.Exists(Path.Combine(c.CommandDir, i.ExeName)));
    }

    [ScenarioFact]
    public void RerunUpgradesAndPinnedVersionsCanGoBack()
    {
        var i = Need();
        var c = i.NewCase(release, "upgrade");
        Expect(i.Run(c, "--version", "0.4.0"), i, c, 0, "Installed azops 0.4.0 ({rid}) in {dir}");
        Assert.True(File.Exists(Path.Combine(c.InstallDir, "only-0.4.0.txt")));

        Expect(i.Run(c), i, c, 0, "Upgraded azops 0.4.0 -> 0.5.0 ({rid}) in {dir}");
        Assert.False(File.Exists(Path.Combine(c.InstallDir, "only-0.4.0.txt")), "upgrade must drop old files");
        Assert.True(File.Exists(Path.Combine(c.InstallDir, "only-0.5.0.txt")));
        Assert.Empty(Directory.GetDirectories(Path.GetDirectoryName(c.InstallDir)!, "azops.old*"));

        Expect(i.Run(c, "--version", "v0.4.0"), i, c, 0, "Upgraded azops 0.5.0 -> 0.4.0 ({rid}) in {dir}");
        Assert.Equal("0.4.0", MarkerVersion(c));
    }

    [ScenarioFact]
    public void UninstallRemovesOnlyWhatWasInstalled()
    {
        var i = Need();
        var c = i.NewCase(release, "uninstall");
        Assert.Equal(0, i.Run(c).ExitCode);
        Expect(i.Run(c, "--uninstall"), i, c, 0,
            "Removed {dir}",
            "The installer never changes PATH. If you added azops to PATH, remove that entry yourself.",
            "To remove the plugin too, run: copilot plugin uninstall azure-sre@pichuang");
        Assert.False(Directory.Exists(c.InstallDir));
        Assert.False(File.Exists(Path.Combine(c.CommandDir, i.ExeName)));
        Expect(i.Run(c, "--uninstall"), i, c, 0, "azops isn't installed in {dir}");
    }

    [ScenarioFact]
    public void PicksTheAssetForTheCpu()
    {
        var i = Need();
        foreach (var (arch, rid) in i is PsInstaller
            ? new[] { ("ARM64", "win-arm64"), ("AMD64", "win-x64") }
            : [("arm64", "osx-arm64"), ("x86_64", "osx-x64")])
        {
            var c = i.NewCase(release, "cpu");
            c.Env["AZOPS_INSTALL_ARCH"] = arch;
            var r = i.Run(c);
            Assert.True(r.ExitCode == 0 && r.Has($"Installed azops 0.5.0 ({rid})"), $"[{i}] {arch}\n{r}");
        }
    }

    [ScenarioFact]
    public void InstallDirOptionAndEnvironmentVariableWork()
    {
        var i = Need();
        var c = i.NewCase(release, "custom");
        var custom = Path.Combine(c.Dir, "custom", "azops");
        var r = i.Run(c, "--install-dir", custom);
        Assert.True(r.ExitCode == 0 && r.Has($"Installed azops 0.5.0 ({i.DefaultRid}) in {custom}"), r.ToString());
        Assert.True(File.Exists(Path.Combine(custom, i.ExeName)));
        Assert.True(i.Run(c, "--uninstall", "--install-dir", custom).Has($"Removed {custom}"));

        c.Env["AZOPS_INSTALL_DIR"] = custom;
        c.Env["AZOPS_VERSION"] = "0.4.0";
        r = i.Run(c);
        Assert.True(r.ExitCode == 0 && r.Has($"Installed azops 0.4.0 ({i.DefaultRid}) in {custom}"), r.ToString());

        // A relative folder is resolved against the directory the installer runs in.
        r = i.Run(c, "--install-dir", "relative/azops");
        Assert.True(r.ExitCode == 0 && File.Exists(Path.Combine(c.Dir, "relative", "azops", i.ExeName)), r.ToString());
    }

    [ScenarioFact]
    public void WithPluginInstallsThenUpdatesThePlugin()
    {
        var i = Need();
        var c = i.NewCase(release, "plugin");
        var fake = Path.Combine(c.Dir, "fakebin");
        var log = Path.Combine(c.Dir, "copilot.log");
        i.WriteFakeCopilot(fake, log, Path.Combine(c.Dir, "copilot.state"));
        c.PathPrefix.Add(fake);

        var r = i.Run(c, "--with-plugin");
        Assert.Equal(0, r.ExitCode);
        var calls = File.ReadAllLines(log);
        Assert.Contains("plugin marketplace add pichuang/azure-sre-skills", calls);
        Assert.Contains("plugin install azure-sre@pichuang", calls);
        Assert.False(r.Has("Install the skills for GitHub Copilot CLI:"), r.ToString());

        File.WriteAllText(log, "");
        i.Run(c, "--with-plugin");
        calls = File.ReadAllLines(log);
        Assert.Contains("plugin update azure-sre@pichuang", calls);
        Assert.DoesNotContain("plugin install azure-sre@pichuang", calls);

        var none = i.NewCase(release, "noplugin");
        if (i is PsInstaller)
            none.Env["PATH"] = Directory.CreateDirectory(Path.Combine(none.Dir, "emptybin")).FullName;
        Expect(i.Run(none, "--with-plugin"), i, none, 0,
            "azops-install: warning: GitHub Copilot CLI (copilot) isn't on PATH, so the plugin wasn't installed",
            "Install the skills for GitHub Copilot CLI:");
    }

    [ScenarioFact(RealBuild = true)]
    public void InstallsAndRunsARealBuild()
    {
        var i = Need();
        // CI passes the build for its own RID, and the release workflow the finished assets; ScenarioFact skips this
        // unless the installer matches the OS.
        var rid = release.RealRid!;
        var c = i.NewCase(release, "real");
        c.Env["AZOPS_RELEASE_BASE_URL"] = release.RealReleases;
        c.Env["AZOPS_INSTALL_ARCH"] = rid.EndsWith("arm64", StringComparison.Ordinal) ? (i is PsInstaller ? "ARM64" : "arm64") : (i is PsInstaller ? "AMD64" : "x86_64");
        c.Env["AZOPS_INSTALL_OS"] = rid.StartsWith("linux-", StringComparison.Ordinal) ? "Linux" : i.DefaultOs;
        Expect(i.Run(c), i, c, 0, $"Installed azops {release.RealVersion} ({rid}) in {{dir}}");
        Assert.Equal(release.RealVersion, MarkerVersion(c));
        Assert.Equal(release.RealVersion + "\n", File.ReadAllText(Path.Combine(c.InstallDir, "VERSION")));
        var help = Proc.Run(Path.Combine(c.CommandDir, i.ExeName), ["--help"]);
        Assert.True(help.ExitCode == 0 && help.Lines[0] == "Usage: azops <command> [options]", help.ToString());
    }

}

public abstract class FailureScenarios(string installer) : ScenarioBase(installer)
{
    [ScenarioFact]
    public void ChecksumMismatchStopsAndKeepsTheCurrentInstall()
    {
        var i = Need();
        var c = i.NewCase(release, "mismatch");
        i.Run(c, "--version", "0.4.0");
        var r = i.Run(c, "--version", "0.6.0");
        Expect(r, i, c, 5, "azops-install: error: SHA256 mismatch for {asset}: expected " + new string('0', 64) + ", got ", ". Not installing.");
        Assert.DoesNotContain("Verified SHA256", r.Output);
        Assert.True(File.Exists(Path.Combine(c.InstallDir, "only-0.4.0.txt")));
        Assert.Empty(Directory.GetDirectories(Path.GetDirectoryName(c.InstallDir)!, ".azops-stage*"));

        var bad = i.NewCase(release, "malformed");
        Expect(i.Run(bad, "--version", "0.6.1"), i, bad, 5, "azops-install: error: {asset}.sha256 doesn't contain a SHA256 hash; not installing");
        Assert.False(Directory.Exists(bad.InstallDir));
    }

    [ScenarioFact]
    public void UnsupportedPlatformsFailBeforeDownloading()
    {
        var i = Need();
        var c = i.NewCase(release, "os");
        c.Env["AZOPS_INSTALL_OS"] = "FreeBSD";
        Expect(i.Run(c), i, c, 3, "azops-install: error: unsupported OS: FreeBSD. azops releases support macOS, Linux, and Windows.");
        Assert.False(Directory.Exists(c.InstallDir));

        c.Env["AZOPS_INSTALL_OS"] = i.DefaultOs;
        c.Env["AZOPS_INSTALL_ARCH"] = "i686";
        Expect(i.Run(c), i, c, 3, "azops-install: error: unsupported CPU architecture: i686. azops releases support x64 and arm64.");

        // Each installer points to the other one on the other platform family.
        c.Env["AZOPS_INSTALL_ARCH"] = i.DefaultArch;
        c.Env["AZOPS_INSTALL_OS"] = i is PsInstaller ? "Linux" : "Windows_NT";
        var other = i is PsInstaller
            ? "azops-install: error: on macOS and Linux, use install.sh: see https://github.com/pichuang/azure-sre-skills#quick-start"
            : "azops-install: error: on Windows, use install.ps1: irm https://raw.githubusercontent.com/pichuang/azure-sre-skills/main/scripts/install.ps1 | iex";
        Expect(i.Run(c), i, c, 3, other);
    }

    [ScenarioFact]
    public void MissingReleaseAssetsExplainWhatToDo()
    {
        var i = Need();
        var c = i.NewCase(release, "missing");
        Expect(i.Run(c, "--version", "0.7.0"), i, c, 4,
            "azops-install: error: release v0.7.0 has no {asset} (",
            "Check that the version exists at https://github.com/pichuang/azure-sre-skills/releases and that it includes azops binaries.");

        c.Env["AZOPS_RELEASE_BASE_URL"] = release.EmptyReleases;
        Expect(i.Run(c), i, c, 4,
            "azops-install: error: the latest release has no {asset} (",
            "azops binaries may not be published yet. Check https://github.com/pichuang/azure-sre-skills/releases, pass {opt:version} for a release that has them, or build from source.");

        c.Env["AZOPS_RELEASE_BASE_URL"] = "http://127.0.0.1:9/releases";
        Expect(i.Run(c), i, c, 1, "azops-install: error: couldn't download http://127.0.0.1:9/releases/latest/download/{asset}. Check the network, proxy, and AZOPS_RELEASE_BASE_URL.");
        Assert.False(Directory.Exists(c.InstallDir));
    }

    [ScenarioFact]
    public void InvalidOptionsAreUsageErrors()
    {
        var i = Need();
        var c = i.NewCase(release, "usage");
        Expect(i.Run(c, "--version", "1.2"), i, c, 2, "azops-install: error: invalid {opt:version} 1.2; use x.y.z or latest");
        // The same list for every installer and for the packager. A wrong timeout stops an accepted version at the next
        // check, before anything is downloaded.
        c.Env["AZOPS_DOWNLOAD_TIMEOUT"] = "0";
        foreach (var good in VersionCases.Accepted)
        {
            c.Env["AZOPS_VERSION"] = good;
            Expect(i.Run(c), i, c, 2, "azops-install: error: AZOPS_DOWNLOAD_TIMEOUT must be a whole number of seconds, 1 or more");
        }
        foreach (var bad in VersionCases.Refused)
        {
            c.Env["AZOPS_VERSION"] = bad;
            var run = i.Run(c);
            Expect(run, i, c, 2, "azops-install: error: invalid {opt:version} ");
            Assert.DoesNotContain("AZOPS_DOWNLOAD_TIMEOUT", run.Output);
        }
        c.Env.Remove("AZOPS_VERSION");
        c.Env.Remove("AZOPS_DOWNLOAD_TIMEOUT");
        Expect(i.Run(c, "--frobnicate"), i, c, 2, "azops-install: error: unknown option: {opt:frobnicate}. Run with {opt:help} to list the options.");
        var help = i.Run(c, "--help");
        Expect(help, i, c, 0, "Installs the azops release for this OS and CPU, or upgrades it if it's already installed.");
        Assert.False(Directory.Exists(c.InstallDir));
    }

    [ScenarioFact]
    public void RefusesToTouchADirectoryItDidNotCreate()
    {
        var i = Need();
        var c = i.NewCase(release, "foreign");
        Directory.CreateDirectory(c.InstallDir);
        File.WriteAllText(Path.Combine(c.InstallDir, "notes.txt"), "keep");
        Expect(i.Run(c), i, c, 1, "azops-install: error: {dir} exists but wasn't created by this installer. Choose another {opt:install-dir} or remove it yourself.");
        Expect(i.Run(c, "--uninstall"), i, c, 1, "wasn't created by this installer");
        Assert.True(File.Exists(Path.Combine(c.InstallDir, "notes.txt")));
    }

    [ScenarioFact]
    public void TheDocumentedCommandsInstall()
    {
        var i = Need();
        var c = i.NewCase(release, "oneliner");
        Expect(i.OneLiner(c, release.Releases, "0.4.0", continueAfter: false), i, c, 0, "Installed azops 0.4.0 ({rid}) in {dir}");
        if (i is PsInstaller ps)
        {
            var sb = i.NewCase(release, "scriptblock");
            Expect(ps.ScriptBlock(sb, release.Releases, "--version", "0.4.0"), i, sb, 0, "Installed azops 0.4.0 ({rid}) in {dir}");
        }
    }
}

[Installer("sh")] public class ShInstall() : InstallScenarios("sh");
[Installer("sh")] public class ShFailures() : FailureScenarios("sh");
[Installer("pwsh")] public class PwshInstall() : InstallScenarios("pwsh");
[Installer("pwsh")] public class PwshFailures() : FailureScenarios("pwsh");
[Installer("powershell")] public class WindowsPowerShellInstall() : InstallScenarios("powershell");
[Installer("powershell")] public class WindowsPowerShellFailures() : FailureScenarios("powershell");

// install.sh only: Linux CPU names, musl, and the command link in ~/.local/bin.
public class ShInstallerTests
{
    private readonly ReleaseFixture release = ReleaseFixture.Shared;
    private static ShInstaller Sh => (ShInstaller)Installer.Need("sh");

    [NeedsFact("sh")]
    public void LinuxCpuNamesMapToReleaseAssets()
    {
        var i = Sh;
        foreach (var (arch, rid) in new[] { ("x86_64", "linux-x64"), ("aarch64", "linux-arm64") })
        {
            var c = i.NewCase(release, "linux");
            c.Env["AZOPS_INSTALL_OS"] = "Linux";
            c.Env["AZOPS_INSTALL_ARCH"] = arch;
            c.Env["SHELL"] = "/bin/bash";
            var r = i.Run(c);
            Assert.True(r.Has($"Installed azops 0.5.0 ({rid})"), r.ToString());
            Assert.True(r.Has($"add this line to {Path.Combine(c.Dir, ".bashrc")}:"), r.ToString());
        }
    }

    [NeedsFact("sh")]
    public void LinksTheCommandAndKeepsARegularFile()
    {
        var i = Sh;
        var c = i.NewCase(release, "link");
        Assert.Equal(0, i.Run(c).ExitCode);
        var link = new FileInfo(Path.Combine(c.CommandDir, "azops"));
        Assert.Equal(Path.Combine(c.InstallDir, "azops"), link.LinkTarget);
        Assert.Equal("azops fake 0.5.0 whoami", Proc.Run(link.FullName, ["whoami"]).Output.Trim());

        var file = i.NewCase(release, "file");
        Directory.CreateDirectory(file.CommandDir);
        File.WriteAllText(Path.Combine(file.CommandDir, "azops"), "mine");
        var r = i.Run(file);
        Assert.True(r.ExitCode == 0 && r.Has("isn't a link, so it wasn't replaced") && !r.Has("isn't on PATH"), r.ToString());
        Assert.Equal("mine", File.ReadAllText(Path.Combine(file.CommandDir, "azops")));
    }

    [NeedsFact("sh")]
    public void MuslLinuxIsUnsupported()
    {
        var i = Sh;
        var c = i.NewCase(release, "musl");
        c.Env["AZOPS_INSTALL_OS"] = "Linux";
        c.Env["AZOPS_INSTALL_LIBC"] = "musl libc (aarch64)";
        var r = i.Run(c);
        Assert.True(r.ExitCode == 3 && r.Has("azops-install: error: musl-based Linux, such as Alpine, isn't supported. Use a glibc-based distribution."), r.ToString());
        Assert.False(Directory.Exists(c.InstallDir));
    }

    [NeedsFact("sh")]
    public void NoPathHintWhenTheCommandFolderIsOnPath()
    {
        var i = Sh;
        var c = i.NewCase(release, "onpath");
        c.PathPrefix.Add(c.CommandDir);
        var r = i.Run(c);
        Assert.True(r.ExitCode == 0 && !r.Has("isn't on PATH"), r.ToString());
    }
}
