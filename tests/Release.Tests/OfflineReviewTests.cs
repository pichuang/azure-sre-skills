namespace Release.Tests;

// Cases from the reviews of the offline install: a payload next to the online installer, a Copilot CLI that
// fails, a switch between layouts that is stopped, folders synced by a cloud provider, and an install path
// that goes through a link.
public abstract class OfflineReviewScenarios(string installer) : ScenarioBase(installer)
{
    private const string ForceRemove = "copilot plugin marketplace remove --force pichuang";
    private static string OfflineExe(Installer i, Case c) => Path.Combine(c.InstallDir, OfflinePackage.Out, i.ExeName);
    private static string Marker(Case c) => Path.Combine(c.InstallDir, ".azops-install");

    private static string CopyInstaller(Installer i, string folder, string name)
    {
        var copy = Path.Combine(folder, name);
        File.Copy(i.Script, copy);
        return copy;
    }

    private static void IsOnline(Installer i, Case c)
    {
        Assert.Equal("0.5.0", MarkerVersion(c));
        Assert.True(File.Exists(InstalledExe(i, c)));
        Assert.False(Directory.Exists(Path.Combine(c.InstallDir, ".github")));
    }

    // The README command saves the installer under a temporary name in a folder other users may write to. The
    // online installer never looks for a package next to it, whatever it is called, so a payload folder someone
    // left there changes nothing.
    [ScenarioFact]
    public void TheOnlineInstallerIgnoresAPayloadNextToIt()
    {
        var i = Need();
        foreach (var name in new[] { i is ShInstaller ? "tmp.Xa12b3" : "tmp.Xa12b3.ps1", Path.GetFileName(i.Script) })
        {
            var c = i.NewCase(release, "planted-payload");
            var tools = new OfflineTools(i, c);
            var planted = new OfflinePackage(i, c, "9.9.9");
            c.InstallerFile = Path.Combine(planted.Root, name);
            File.Copy(i.Script, c.InstallerFile, overwrite: true);
            Expect(i.Run(c), i, c, 0, "Downloading {asset}", "Installed azops 0.5.0");
            IsOnline(i, c);
            Assert.Empty(tools.Calls);
        }
    }

    // A link or junction that someone put inside the install folder goes with the folder, on an upgrade and on
    // an uninstall. What it points to is never entered.
    [ScenarioFact]
    public void ALinkInsideTheInstallFolderIsRemovedWithoutTouchingItsTarget()
    {
        var i = Need();
        var c = i.NewCase(release, "link-inside");
        var outside = Directory.CreateDirectory(Path.Combine(c.Dir, "outside")).FullName;
        var kept = Path.Combine(outside, "kept.txt");
        File.WriteAllText(kept, "mine");
        void AddLink()
        {
            var link = Path.Combine(Directory.CreateDirectory(Path.Combine(c.InstallDir, "nested")).FullName, "link");
            if (OperatingSystem.IsWindows())
            {
                // A junction needs no elevation or Developer Mode.
                var made = ((PsInstaller)i).Command(c, $"New-Item -ItemType Junction -Path '{link}' -Target '{outside}' | Out-Null");
                Assert.True(made.ExitCode == 0, made.ToString());
            }
            else
                Directory.CreateSymbolicLink(link, outside);
            Assert.True(File.Exists(Path.Combine(link, "kept.txt")));
        }

        Expect(i.Run(c), i, c, 0, "Installed azops 0.5.0");
        AddLink();
        Expect(i.Run(c, "--version", "0.4.0"), i, c, 0, "Upgraded azops 0.5.0 -> 0.4.0");
        Assert.Equal("mine", File.ReadAllText(kept));
        Assert.False(Directory.Exists(Path.Combine(c.InstallDir, "nested")));
        Assert.Empty(Directory.GetFileSystemEntries(Path.GetDirectoryName(c.InstallDir)!, ".azops-*"));

        AddLink();
        Expect(i.Run(c, "--uninstall"), i, c, 0, "Removed {dir}");
        Assert.False(Directory.Exists(c.InstallDir));
        Assert.Equal("mine", File.ReadAllText(kept));
    }

    // An install folder that is itself a link or junction is never uninstalled through: nothing in the folder it
    // points to is removed, the Copilot CLI registration stays, and the run ends with 1.
    [ScenarioFact]
    public void UninstallRefusesAnInstallFolderThatIsALink()
    {
        var i = Need();
        foreach (var offline in new[] { false, true })
        {
            var c = i.NewCase(release, "uninstall-root-link");
            var tools = new OfflineTools(i, c);
            if (offline)
                _ = new OfflinePackage(i, c);
            Expect(i.Run(c), i, c, 0, offline ? "Installed azops 0.4.0" : "Installed azops 0.5.0");
            var kept = Path.Combine(Directory.CreateDirectory(Path.Combine(c.InstallDir, "keep[dir]")).FullName, ".kept");
            File.WriteAllText(kept, "mine");
            var alias = Path.Combine(c.Dir, "alias");
            if (OperatingSystem.IsWindows())
            {
                // A junction needs no elevation or Developer Mode.
                var made = ((PsInstaller)i).Command(c, $"New-Item -ItemType Junction -Path '{alias}' -Target '{c.InstallDir}' | Out-Null");
                Assert.True(made.ExitCode == 0, made.ToString());
            }
            else
                Directory.CreateSymbolicLink(alias, c.InstallDir);
            var marker = File.ReadAllText(Marker(c));
            var exe = offline ? OfflineExe(i, c) : InstalledExe(i, c);
            var calls = tools.Calls;
            var commandLink = new FileInfo(Path.Combine(c.CommandDir, i.ExeName)).LinkTarget;

            foreach (var named in new[] { alias, alias + Path.DirectorySeparatorChar })
            {
                var r = i.Run(c, "--uninstall", "--install-dir", named);
                Assert.True(r.ExitCode == 1, r.ToString());
                Assert.Contains(i.Expand(c, $"azops-install: error: {alias} is a link, so nothing was removed. Pass the folder it points to as {{opt:install-dir}}, or remove the link yourself."), r.Lines);
                Assert.DoesNotContain("Removed", r.Output);
                Assert.Equal("mine", File.ReadAllText(kept));
                Assert.Equal(marker, File.ReadAllText(Marker(c)));
                Assert.True(File.Exists(exe));
                Assert.True(File.Exists(Path.Combine(alias, ".azops-install")));
                Assert.Equal(commandLink, new FileInfo(Path.Combine(c.CommandDir, i.ExeName)).LinkTarget);
                Assert.Equal(calls, tools.Calls);
                Assert.Equal(offline, File.Exists(tools.Plugin));
                if (offline)
                    Assert.Equal($"Local: {c.InstallDir}", tools.Source);
            }

            // Named by the folder itself, the install is removed as usual.
            Expect(i.Run(c, "--uninstall"), i, c, 0, "Removed {dir}");
            Assert.False(Directory.Exists(c.InstallDir));
        }
    }

    // The upgrade is done when the new version is in place. A previous version that then can't be removed is
    // named, so that the folder isn't left behind unnoticed.
    [ScenarioFact]
    public void AnUpgradeSaysWhereThePreviousVersionIsWhenItCannotBeRemoved()
    {
        var i = Need();
        var c = i.NewCase(release, "backup-stays");
        Expect(i.Run(c, "--version", "0.4.0"), i, c, 0, "Installed azops 0.4.0");
        RunResult r;
        if (i is ShInstaller)
        {
            var bin = Directory.CreateDirectory(Path.Combine(c.Dir, "rmbin")).FullName;
            OfflinePackage.WriteShell(Path.Combine(bin, "rm"), "case \"$*\" in *.azops-old*) echo 'rm: Permission denied' >&2; exit 1 ;; esac\nexec /bin/rm \"$@\"");
            c.PathPrefix.Insert(0, bin);
            r = i.Run(c);
        }
        else
            r = ((PsInstaller)i).RunWithPrelude(c, """
                function Remove-Item {
                    if ("$args" -like '*.azops-old*') { throw 'Access is denied' }
                    Microsoft.PowerShell.Management\Remove-Item @args
                }
                """);
        Expect(r, i, c, 0, "Upgraded azops 0.4.0 -> 0.5.0");
        var left = Assert.Single(Directory.GetFileSystemEntries(Path.GetDirectoryName(c.InstallDir)!, ".azops-old*"));
        Assert.Single(r.Lines, l => l == $"azops-install: warning: couldn't remove the previous version in {left}. Remove that folder yourself.");
        Assert.Equal("0.5.0", MarkerVersion(c));
    }

    // Removing an online install never needed Copilot CLI, so a broken one doesn't stop it.
    [ScenarioFact]
    public void OnlineUninstallDoesNotCallCopilot()
    {
        var i = Need();
        var c = i.NewCase(release, "online-uninstall-copilot");
        var tools = new OfflineTools(i, c);
        Expect(i.Run(c), i, c, 0, "Installed azops 0.5.0");
        c.Env["AZOPS_TEST_COPILOT_FAIL"] = "plugin marketplace list";
        Expect(i.Run(c, "--uninstall"), i, c, 0, "Removed {dir}", "To remove the plugin too, run: copilot plugin uninstall azure-sre@pichuang");
        Assert.Empty(tools.Calls);
        Assert.False(Directory.Exists(c.InstallDir));
    }

    // An offline install is still removed when Copilot CLI fails. The registration stays, the run ends with 1,
    // and the command it prints removes the registration once Copilot CLI works.
    [ScenarioFact]
    public void OfflineUninstallRemovesAzopsWhenCopilotFails()
    {
        var i = Need();
        foreach (var failing in new[] { "plugin marketplace list", "plugin list", "plugin uninstall azure-sre@pichuang", "plugin marketplace remove pichuang" })
        {
            var c = i.NewCase(release, "offline-uninstall-copilot");
            var tools = new OfflineTools(i, c);
            _ = new OfflinePackage(i, c);
            Expect(i.Run(c), i, c, 0, "Installed azops 0.4.0", "Installed the azure-sre plugin");
            c.Env["AZOPS_TEST_COPILOT_FAIL"] = failing;
            var r = i.Run(c, "--uninstall");
            Expect(r, i, c, 1, "Removed {dir}", "azops-install: warning: azops was removed, but its plugin registration in GitHub Copilot CLI wasn't.");
            // The commands name the folder that was removed, so that the user can compare it with what copilot lists.
            Assert.Equal(OfflineScenarios.ForceRemoveLines(c), OfflineScenarios.WithoutWarnings(r)[^5..]);
            Assert.False(Directory.Exists(c.InstallDir));
            Assert.Null(new FileInfo(Path.Combine(c.CommandDir, i.ExeName)).LinkTarget);
            Assert.Equal($"Local: {c.InstallDir}", tools.Source);

            c.Env.Remove("AZOPS_TEST_COPILOT_FAIL");
            var cleanup = i switch
            {
                ShInstaller sh => sh.Shell(c, ForceRemove),
                PsInstaller ps => ps.Command(c, ForceRemove + "; exit $LASTEXITCODE"),
                _ => throw new PlatformNotSupportedException()
            };
            Assert.True(cleanup.ExitCode == 0, cleanup.ToString());
            Assert.False(File.Exists(tools.Marketplace));
            Assert.False(File.Exists(tools.Plugin));
        }
    }

    // The registration is removed before the folders are swapped. When the swap then fails or is interrupted,
    // the offline install is back in place and the run ends by saying how to register it again.
    [ScenarioFact]
    public void OfflineToOnlineFailedOrInterruptedSwapSaysHowToRegisterAgain()
    {
        var i = Need();
        (string Signal, int Exit)[] attempts = i is ShInstaller ? [("", 1), ("TERM", 143), ("INT", 130)]
            : OperatingSystem.IsWindows() ? [("", 1)] : [("", 1), ("INT", 1)];
        foreach (var (signal, exit) in attempts)
        {
            var c = i.NewCase(release, "offline-to-online-swap");
            var tools = new OfflineTools(i, c);
            _ = new OfflinePackage(i, c);
            Expect(i.Run(c), i, c, 0, "Installed azops 0.4.0", "Installed the azure-sre plugin");
            var marker = File.ReadAllLines(Marker(c));
            c.InstallerFile = null;
            if (signal.Length != 0)
                c.Env["AZOPS_TEST_SIGNAL"] = signal;
            var r = i.RunWithFailingSwap(c);
            Expect(r, i, c, exit, "Removed the pichuang marketplace from GitHub Copilot CLI");
            Assert.Equal(signal.Length == 0, r.Has("couldn't replace"));
            RegistersAgain(i, c, tools, r);
            Assert.Equal(marker, File.ReadAllLines(Marker(c)));
            Assert.True(File.Exists(OfflineExe(i, c)));
            Assert.Equal(["azops"], Directory.GetFileSystemEntries(Path.GetDirectoryName(c.InstallDir)!).Select(Path.GetFileName));
        }
    }

    // The last lines printed are the two commands that register the offline install again, and they work.
    internal static void RegistersAgain(Installer i, Case c, OfflineTools tools, RunResult r)
    {
        var lines = OfflineScenarios.WithoutWarnings(r);
        Assert.Equal(
        [
            $"The offline install is still in {c.InstallDir}, but its plugin registration in GitHub Copilot CLI may be gone. To register it again, run:",
            $"  copilot plugin marketplace add '{c.InstallDir}'",
            "  copilot plugin install azure-sre@pichuang",
            $"If copilot plugin marketplace list already shows pichuang (Local: {c.InstallDir}), run only the second command."
        ], lines[^4..]);
        Assert.False(File.Exists(tools.Marketplace));
        c.Env.Remove("AZOPS_TEST_SIGNAL");
        foreach (var command in lines[^3..^1])
        {
            var run = i switch
            {
                ShInstaller sh => sh.Shell(c, command),
                PsInstaller ps => ps.Command(c, command.Trim() + "; exit $LASTEXITCODE"),
                _ => throw new PlatformNotSupportedException()
            };
            Assert.True(run.ExitCode == 0, run.ToString());
        }
        Assert.Equal($"Local: {c.InstallDir}", tools.Source);
        Assert.True(File.Exists(tools.Plugin));
    }
}

[Installer("sh")] public class ShOfflineReview() : OfflineReviewScenarios("sh");
[Installer("pwsh")] public class PwshOfflineReview() : OfflineReviewScenarios("pwsh");
[Installer("powershell")] public class WindowsPowerShellOfflineReview() : OfflineReviewScenarios("powershell");

// OneDrive and similar providers mark the files and folders they sync as reparse points that have no link
// target. These tests simulate that with stand-ins for Get-Item and Get-ChildItem; they don't run on OneDrive.
public abstract class CloudFolderScenarios(string installer) : ScenarioBase(installer)
{
    private const string Prelude = """
        function Add-CloudMark($items) {
            foreach ($item in $items) {
                if ($item.FullName.StartsWith($env:AZOPS_TEST_CLOUD_ROOT, [StringComparison]::Ordinal)) {
                    Add-Member -InputObject $item -NotePropertyName Attributes -NotePropertyValue ($item.Attributes -bor [IO.FileAttributes]::ReparsePoint) -Force
                }
                $item
            }
        }
        function Get-Item { Add-CloudMark @(Microsoft.PowerShell.Management\Get-Item @args) }
        function Get-ChildItem { Add-CloudMark @(Microsoft.PowerShell.Management\Get-ChildItem @args) }
        """;

    [ScenarioFact]
    public void AnInstallerInACloudSyncedFolderInstallsOnline()
    {
        var i = (PsInstaller)Need();
        var c = i.NewCase(release, "cloud-online");
        var cloud = Directory.CreateDirectory(Path.Combine(c.Dir, "OneDrive", "Documents")).FullName;
        c.InstallerFile = Path.Combine(cloud, "install.ps1");
        File.Copy(i.Script, c.InstallerFile);
        c.Env["AZOPS_TEST_CLOUD_ROOT"] = Path.Combine(c.Dir, "OneDrive");
        Expect(i.RunWithPrelude(c, Prelude), i, c, 0, "Downloading {asset}", "Installed azops 0.5.0");
        Assert.True(File.Exists(InstalledExe(i, c)));
    }

    [ScenarioFact]
    public void AnOfflinePackageInACloudSyncedFolderInstalls()
    {
        var i = (PsInstaller)Need();
        var c = i.NewCase(release, "cloud-offline");
        var package = new OfflinePackage(i, c);
        _ = new OfflineTools(i, c);
        c.Env["AZOPS_TEST_CLOUD_ROOT"] = package.Root;
        Expect(i.RunWithPrelude(c, Prelude), i, c, 0, "Verified the offline payload (SHA256)", "Installed azops 0.4.0");
        Assert.True(File.Exists(Path.Combine(c.InstallDir, OfflinePackage.Out, i.ExeName)));

        // A real link in the package is still refused, and so is anything marked this way in the copy that is installed.
        if (!OperatingSystem.IsWindows())
        {
            File.CreateSymbolicLink(package.InPayload("linked"), package.InPayload("VERSION"));
            Expect(i.RunWithPrelude(c, Prelude, "--install-dir", c.InstallDir + "-2"), i, c, 5);
            File.Delete(package.InPayload("linked"));
        }
        c.Env["AZOPS_TEST_CLOUD_ROOT"] = Path.GetDirectoryName(c.InstallDir)!;
        Expect(i.RunWithPrelude(c, Prelude, "--install-dir", c.InstallDir + "-3"), i, c, 5);
        Assert.False(Directory.Exists(c.InstallDir + "-3"));
    }
}

[Installer("pwsh")] public class PwshCloudFolder() : CloudFolderScenarios("pwsh");
[Installer("powershell")] public class WindowsPowerShellCloudFolder() : CloudFolderScenarios("powershell");

// install.sh only: TERM at the two points of a switch between the layouts. The folder and the link in
// ~/.local/bin must end up for the same version.
public class ShSwitchSignalTests
{
    private static string Link(Case c) => Path.Combine(c.CommandDir, "azops");
    private static string OfflineExe(Case c) => Path.Combine(c.InstallDir, OfflinePackage.Out, "azops");
    private static string[] Leftovers(Case c) => Directory.GetFileSystemEntries(Path.GetDirectoryName(c.InstallDir)!).Select(n => Path.GetFileName(n)!).Where(n => n != "azops").ToArray();

    // TERM arrives while the previous version is moved away, before the new one is in the folder.
    [NeedsFact("sh")]
    public void TermBeforeTheFoldersAreSwappedPutsThePreviousVersionBack()
    {
        var i = (ShInstaller)Installer.Need("sh");
        var c = i.NewCase(ReleaseFixture.Shared, "term-before-swap");
        var tools = new OfflineTools(i, c);
        _ = new OfflinePackage(i, c);
        var first = i.Run(c);
        Assert.True(first.ExitCode == 0, first.ToString());
        var marker = File.ReadAllLines(Path.Combine(c.InstallDir, ".azops-install"));

        c.InstallerFile = null;
        var r = i.RunWithTermDuringSwap(c, "old");
        Assert.True(r.ExitCode == 143, r.ToString());
        Assert.DoesNotContain("couldn't replace", r.Output);
        Assert.DoesNotContain("Upgraded azops", r.Output);
        Assert.Equal(marker, File.ReadAllLines(Path.Combine(c.InstallDir, ".azops-install")));
        Assert.Equal(OfflineExe(c), new FileInfo(Link(c)).LinkTarget);
        Assert.True(File.Exists(OfflineExe(c)));
        Assert.Empty(Leftovers(c));
        // The registration was already removed, so the run ends with the commands that put it back.
        OfflineReviewScenarios.RegistersAgain(i, c, tools, r);
    }

    // TERM arrives while the new version is moved into the folder, before the link is changed.
    [NeedsFact("sh")]
    public void TermAfterTheFoldersAreSwappedLinksTheNewVersion()
    {
        var i = (ShInstaller)Installer.Need("sh");
        foreach (var toOnline in new[] { true, false })
        {
            var c = i.NewCase(ReleaseFixture.Shared, "term-after-swap");
            var tools = new OfflineTools(i, c);
            if (toOnline)
                _ = new OfflinePackage(i, c);
            var first = i.Run(c);
            Assert.True(first.ExitCode == 0, first.ToString());
            if (toOnline)
                c.InstallerFile = null;
            else
                _ = new OfflinePackage(i, c, "0.6.0");

            var r = i.RunWithTermDuringSwap(c, "new");
            Assert.True(r.ExitCode == 143, r.ToString());
            var version = toOnline ? "0.5.0" : "0.6.0";
            Assert.Contains($"azops-install: warning: the installer stopped after it put azops {version} in {c.InstallDir}. Run it again to finish.", r.Lines);
            Assert.DoesNotContain("To register it again", r.Output);
            var exe = toOnline ? Path.Combine(c.InstallDir, "azops") : OfflineExe(c);
            Assert.Equal(exe, new FileInfo(Link(c)).LinkTarget);
            var run = Proc.Run(Link(c), ["whoami"], c.Env, workDir: c.Dir);
            Assert.True(run.ExitCode == 0, run.ToString());
            Assert.StartsWith($"version={version}", File.ReadAllText(Path.Combine(c.InstallDir, ".azops-install")));
            Assert.Empty(Leftovers(c));

            // Running it again finishes what was left: for the offline package, the plugin.
            var again = i.Run(c);
            Assert.True(again.ExitCode == 0, again.ToString());
            Assert.Equal(!toOnline, File.Exists(tools.Plugin));
        }
    }
}

// install.sh only: the link in ~/.local/bin can't be written while an offline install is replaced by an online
// one. The link still points into the offline layout, so the offline install goes back, and running the
// installer again once the link can be written finishes the switch.
public class ShLinkFailureTests
{
    private static string Link(Case c) => Path.Combine(c.CommandDir, "azops");
    private static string OfflineExe(Case c) => Path.Combine(c.InstallDir, OfflinePackage.Out, "azops");

    // A stand-in for ln that fails, as in a folder that can't be written to, while the flag file is there.
    private static string BreakLn(Case c)
    {
        var bin = Directory.CreateDirectory(Path.Combine(c.Dir, "lnbin")).FullName;
        var flag = Path.Combine(c.Dir, "ln-fails");
        OfflinePackage.WriteShell(Path.Combine(bin, "ln"), $"if [ -e '{flag}' ]; then echo 'ln: Permission denied' >&2; exit 1; fi\nexec /bin/ln \"$@\"");
        c.PathPrefix.Insert(0, bin);
        File.WriteAllText(flag, "");
        return flag;
    }

    [NeedsTheory("sh")]
    [InlineData(false)]
    [InlineData(true)]
    public void ALinkThatCannotBeChangedPutsTheOfflineInstallBack(bool term)
    {
        var i = (ShInstaller)Installer.Need("sh");
        var c = i.NewCase(ReleaseFixture.Shared, "link-failure");
        var tools = new OfflineTools(i, c);
        _ = new OfflinePackage(i, c);
        var first = i.Run(c);
        Assert.True(first.ExitCode == 0, first.ToString());
        var marker = File.ReadAllLines(Path.Combine(c.InstallDir, ".azops-install"));

        c.InstallerFile = null;
        var flag = BreakLn(c);
        var r = term ? i.RunWithTermDuringSwap(c, "new") : i.Run(c);
        Assert.True(r.ExitCode == (term ? 143 : 1), r.ToString());
        Assert.Equal(!term, r.Has($"azops-install: error: couldn't write {Link(c)}."));
        Assert.Contains($"azops-install: warning: {Link(c)} couldn't be written, so the previous version was put back in {c.InstallDir}.", r.Lines);
        Assert.DoesNotContain("Upgraded azops", r.Output);
        // The offline install is back, the link still reaches it, and no work folder is left.
        Assert.Equal(marker, File.ReadAllLines(Path.Combine(c.InstallDir, ".azops-install")));
        Assert.Equal(OfflineExe(c), new FileInfo(Link(c)).LinkTarget);
        var old = Proc.Run(Link(c), ["whoami"], c.Env, workDir: c.Dir);
        Assert.True(old.ExitCode == 0 && old.Output.Trim() == "azops fake 0.4.0 whoami", old.ToString());
        Assert.Equal(["azops"], Directory.GetFileSystemEntries(Path.GetDirectoryName(c.InstallDir)!).Select(Path.GetFileName));
        // Its registration was removed before the swap: the run ends with the commands that put it back.
        OfflineReviewScenarios.RegistersAgain(i, c, tools, r);

        // With the fault gone, running the installer again completes the switch.
        File.Delete(flag);
        var again = i.Run(c);
        Assert.True(again.ExitCode == 0 && again.Has("Upgraded azops 0.4.0 -> 0.5.0"), again.ToString());
        Assert.Equal(Path.Combine(c.InstallDir, "azops"), new FileInfo(Link(c)).LinkTarget);
        var current = Proc.Run(Link(c), ["whoami"], c.Env, workDir: c.Dir);
        Assert.True(current.ExitCode == 0, current.ToString());
        Assert.False(File.Exists(tools.Marketplace));
    }

    // A first install has no previous version to put back: azops stays, the run fails, and running it again
    // makes the link.
    [NeedsFact("sh")]
    public void AFirstInstallWhoseLinkCannotBeMadeFailsAndIsFinishedByRunningAgain()
    {
        var i = (ShInstaller)Installer.Need("sh");
        var c = i.NewCase(ReleaseFixture.Shared, "link-failure-first");
        var flag = BreakLn(c);
        var r = i.Run(c);
        Assert.True(r.ExitCode == 1 && r.Has($"azops-install: error: couldn't write {Link(c)}."), r.ToString());
        Assert.Contains($"azops-install: warning: azops 0.5.0 is in {c.InstallDir}, but {Link(c)} couldn't be written. Run {Path.Combine(c.InstallDir, "azops")} directly, or run the installer again when {c.CommandDir} can be written to.", r.Lines);
        Assert.True(File.Exists(Path.Combine(c.InstallDir, "azops")));
        Assert.Null(new FileInfo(Link(c)).LinkTarget);
        File.Delete(flag);
        var again = i.Run(c);
        Assert.True(again.ExitCode == 0, again.ToString());
        Assert.Equal(Path.Combine(c.InstallDir, "azops"), new FileInfo(Link(c)).LinkTarget);
    }
}

public class ShLinkedPathTests
{
    // The folder above the install folder is reached through a link, as /tmp is on macOS.
    [NeedsFact("sh")]
    public void AnInstallPathThroughALinkInstallsUpgradesAndUninstalls()
    {
        var i = Installer.Need("sh");
        foreach (var offline in new[] { false, true })
        {
            var c = i.NewCase(ReleaseFixture.Shared, "linked-path");
            var tools = new OfflineTools(i, c);
            var real = Directory.CreateDirectory(Path.Combine(c.Dir, "real")).FullName;
            var alias = Path.Combine(c.Dir, "alias");
            Directory.CreateSymbolicLink(alias, real);
            var viaLink = Path.Combine(alias, "azops");
            var physical = Path.Combine(real, "azops");
            if (offline)
                _ = new OfflinePackage(i, c);
            for (var run = 0; run < 2; run++)
            {
                var r = i.Run(c, "--install-dir", viaLink);
                Assert.True(r.ExitCode == 0, r.ToString());
                Assert.True(File.Exists(Path.Combine(physical, ".azops-install")));
                var exe = new FileInfo(Path.Combine(c.CommandDir, "azops")).LinkTarget!;
                Assert.True(File.Exists(exe), exe);
            }
            if (offline)
                Assert.Equal($"Local: {physical}", tools.Source);
            var removed = i.Run(c, "--uninstall", "--install-dir", viaLink);
            Assert.True(removed.ExitCode == 0, removed.ToString());
            Assert.False(Directory.Exists(physical));
            Assert.Null(new FileInfo(Path.Combine(c.CommandDir, "azops")).LinkTarget);
            Assert.True(Directory.Exists(real));
            if (offline)
                Assert.False(File.Exists(tools.Marketplace));
        }
    }
}
