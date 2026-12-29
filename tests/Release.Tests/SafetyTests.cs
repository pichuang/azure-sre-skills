using System.Formats.Tar;
using System.IO.Compression;
using System.Text;

namespace Release.Tests;

// Installing, upgrading, and uninstalling must never damage files, links, or PATH settings the user
// already has, and a failure must leave the previous version in place and report a failing status.
public abstract class SafetyScenarios(string installer) : ScenarioBase(installer)
{
    private static byte[] TarGz(params (string Name, string? Text, string? LinkTo)[] entries)
    {
        var buffer = new MemoryStream();
        using (var gzip = new GZipStream(buffer, CompressionLevel.Fastest, leaveOpen: true))
        using (var tar = new TarWriter(gzip, TarEntryFormat.Pax))
            foreach (var (name, text, linkTo) in entries)
                tar.WriteEntry(linkTo is null
                    ? new PaxTarEntry(TarEntryType.RegularFile, name) { DataStream = new MemoryStream(Encoding.UTF8.GetBytes(text!)), Mode = (UnixFileMode)0b111_101_101 }
                    : new PaxTarEntry(TarEntryType.SymbolicLink, name) { LinkName = linkTo });
        return buffer.ToArray();
    }

    private static byte[] Zip(params (string Name, string Text)[] entries)
    {
        var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (name, text) in entries)
            {
                using var writer = new StreamWriter(zip.CreateEntry(name).Open());
                writer.Write(text);
            }
        return buffer.ToArray();
    }

    private byte[] Archive(Installer i, params (string Name, string Text)[] extra) => i is PsInstaller
        ? Zip([("azops.exe", "fake"), .. extra])
        : TarGz([("azops", "#!/bin/sh\n", null), .. extra.Select(e => (e.Name, (string?)e.Text, (string?)null))]);

    [ScenarioFact]
    public void ArchivesCannotWriteOutsideTheInstallFolderOrForgeTheMarker()
    {
        var i = Need();
        var c = i.NewCase(release, "archive");
        var outside = Path.Combine(c.Dir, "outside.txt");
        File.WriteAllText(outside, "mine");

        release.AddRelease($"9.1.{Tag(i)}", i.AssetFor(i.DefaultRid), Archive(i, (".azops-install", "version=forged\n")));
        var r = i.Run(c, "--version", $"9.1.{Tag(i)}");
        Assert.True(r.ExitCode == 1 && r.Has("azops-install: error: ") && r.Has(".azops-install"), r.ToString());
        Assert.False(Directory.Exists(c.InstallDir));

        if (i is PsInstaller)
        {
            release.AddRelease($"9.2.{Tag(i)}", i.AssetFor(i.DefaultRid), Zip(("azops.exe", "fake"), ("../../escaped.txt", "escaped")));
            r = i.Run(c, "--version", $"9.2.{Tag(i)}");
            Assert.True(r.ExitCode == 1 && r.Has("azops-install: error: "), r.ToString());
            Assert.Empty(Directory.GetFiles(c.Dir, "escaped.txt", SearchOption.AllDirectories));
        }
        else
        {
            // The marker is a link to a file outside the archive. Writing the marker must not follow it.
            release.AddRelease($"9.2.{Tag(i)}", i.AssetFor(i.DefaultRid), TarGz(("azops", "#!/bin/sh\n", null), (".azops-install", null, outside)));
            r = i.Run(c, "--version", $"9.2.{Tag(i)}");
            Assert.True(r.ExitCode == 1 && r.Has("azops-install: error: "), r.ToString());
            release.AddRelease($"9.3.{Tag(i)}", i.AssetFor(i.DefaultRid), TarGz(("real", "#!/bin/sh\n", null), ("azops", null, outside)));
            r = i.Run(c, "--version", $"9.3.{Tag(i)}");
            Assert.True(r.ExitCode == 1 && r.Has("azops-install: error: "), r.ToString());
        }
        Assert.Equal("mine", File.ReadAllText(outside));
        Assert.False(Directory.Exists(c.InstallDir));
        Assert.Empty(Directory.GetFileSystemEntries(Path.GetDirectoryName(Path.GetDirectoryName(c.InstallDir)!)!, ".azops-*", SearchOption.AllDirectories));
    }

    // The archive's content changed after the archive recorded its checksum, and the .sha256 file matches the damaged
    // archive: the SHA256 check passes, and only the archive's own checksum shows the damage.
    [ScenarioFact]
    public void ADamagedArchiveWithAMatchingSha256IsNotInstalled()
    {
        var i = Need();
        var c = i.NewCase(release, "damaged");
        Expect(i.Run(c, "--version", "0.4.0"), i, c, 0, "Installed azops 0.4.0");
        byte[] content = "test-content"u8.ToArray(), version = "9.9.9\n"u8.ToArray();
        var sound = i is PsInstaller
            ? TestArchives.Zip(("azops.exe", "fake"u8.ToArray()), ("empty.txt", []), ("notes.txt", content), ("VERSION", version))
            : TestArchives.TarGz(("azops", "#!/bin/sh\n"u8.ToArray()), ("empty.txt", []), ("notes.txt", content), ("VERSION", version));

        release.AddRelease($"9.6.{Tag(i)}", i.AssetFor(i.DefaultRid), TestArchives.Damaged(sound));
        var r = i.Run(c, "--version", $"9.6.{Tag(i)}");
        Expect(r, i, c, 1, "Verified SHA256 ", "azops-install: error: couldn't extract {asset}");
        Assert.Equal("0.4.0", MarkerVersion(c));
        Assert.True(File.Exists(Path.Combine(c.InstallDir, "only-0.4.0.txt")));
        Assert.False(File.Exists(Path.Combine(c.InstallDir, "notes.txt")));
        Assert.Empty(Directory.GetFileSystemEntries(Path.GetDirectoryName(c.InstallDir)!, ".azops-*"));
        Assert.Empty(Directory.GetFileSystemEntries(c.Env["TMPDIR"]!));

        // The same archive without the damage installs, with its empty file.
        release.AddRelease($"9.7.{Tag(i)}", i.AssetFor(i.DefaultRid), sound);
        Expect(i.Run(c, "--version", $"9.7.{Tag(i)}"), i, c, 0, "Upgraded azops 0.4.0 -> 9.9.9");
        Assert.Equal("test-content", File.ReadAllText(Path.Combine(c.InstallDir, "notes.txt")));
        Assert.Equal(0, new FileInfo(Path.Combine(c.InstallDir, "empty.txt")).Length);
    }

    // Each installer class gets its own fake versions, because the classes run in parallel.
    private static int Tag(Installer i) => i.Name switch { "sh" => 1, "pwsh" => 2, _ => 3 };

    [ScenarioFact]
    public void RemoteSourcesMustUseHttps()
    {
        var i = Need();
        var c = i.NewCase(release, "http");
        c.Env["AZOPS_RELEASE_BASE_URL"] = "http://releases.example.invalid/releases";
        Expect(i.Run(c), i, c, 2, "azops-install: error: AZOPS_RELEASE_BASE_URL must start with https://");

        // Plain HTTP is for this machine only: a URL that merely starts like a local one is refused before
        // anything is requested. The dead local proxy keeps a mistake here from leaving the machine.
        foreach (var proxy in new[] { "http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY" })
            c.Env[proxy] = "http://127.0.0.1:9";
        foreach (var url in new[]
        {
            "http://localhost:80@mirror.invalid/releases", "http://127.0.0.1:80@mirror.invalid/releases",
            "http://localhost@mirror.invalid/releases", "http://localhost.mirror.invalid/releases",
            "http://127.0.0.1.mirror.invalid/releases", "http://localhost:80:81/releases", "http://localhost:/releases",
            "http://localhost:80x/releases", "http://localhost/releases?@mirror.invalid", "http://localhost/releases#@mirror.invalid",
            "http://localhost\\@mirror.invalid/releases", "http://localhost/a b", "HTTP://localhost/releases", "http://[::1]/releases",
        })
        {
            c.Env["AZOPS_RELEASE_BASE_URL"] = url;
            var r = i.Run(c);
            Assert.True(r.ExitCode == 2 && r.Has("azops-install: error: AZOPS_RELEASE_BASE_URL must start with https://"), url + "\n" + r);
        }
        Assert.False(Directory.Exists(c.InstallDir));
    }

    // The local test server may not send the installer anywhere else, not even to itself.
    [ScenarioFact]
    public void PlainHttpDownloadsDoNotFollowRedirects()
    {
        var i = Need();
        var c = i.NewCase(release, "redirect");
        c.Env["AZOPS_RELEASE_BASE_URL"] = release.MovedReleases;
        var r = i.Run(c);
        Assert.True(r.ExitCode == 1 && r.Has($"azops-install: error: downloading {release.MovedReleases}/latest/download/{i.AssetFor(i.DefaultRid)} returned HTTP 302"), r.ToString());
        Assert.False(Directory.Exists(c.InstallDir));
    }

    [ScenarioFact]
    public void AFailedUpgradeKeepsThePreviousVersion()
    {
        var i = Need();
        var c = i.NewCase(release, "swap");
        Expect(i.Run(c, "--version", "0.4.0"), i, c, 0, "Installed azops 0.4.0");
        var r = i.RunWithFailingSwap(c);
        Assert.True(r.ExitCode != 0, r.ToString());
        Assert.True(File.Exists(Path.Combine(c.InstallDir, "only-0.4.0.txt")), "the previous version must be back in place\n" + r);
        Assert.Equal("0.4.0", MarkerVersion(c));
        Assert.Equal(["azops"], Directory.GetFileSystemEntries(Path.GetDirectoryName(c.InstallDir)!).Select(Path.GetFileName));
        Expect(i.Run(c), i, c, 0, "Upgraded azops 0.4.0 -> 0.5.0");
    }

    // A download that stops answering, before or after it starts, ends at the time limit.
    [ScenarioFact]
    public void AStalledDownloadStopsAtTheTimeLimit()
    {
        var i = Need();
        var c = i.NewCase(release, "stall");
        Expect(i.Run(c, "--version", "0.4.0"), i, c, 0, "Installed azops 0.4.0");
        c.Env["AZOPS_DOWNLOAD_TIMEOUT"] = "3";
        foreach (var source in new[] { release.StalledReleases, release.SilentReleases })
        {
            c.Env["AZOPS_RELEASE_BASE_URL"] = source;
            var clock = System.Diagnostics.Stopwatch.StartNew();
            var r = i.Run(c);
            Assert.True(r.ExitCode == 1 && r.Has($"azops-install: error: couldn't download {source}/latest/download/{i.AssetFor(i.DefaultRid)}. Check the network, proxy, and AZOPS_RELEASE_BASE_URL."), r.ToString());
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(45), $"took {clock.Elapsed}");
            Assert.Equal("0.4.0", MarkerVersion(c));
            Assert.True(File.Exists(Path.Combine(c.InstallDir, "only-0.4.0.txt")));
        }
        foreach (var bad in new[] { "0", "soon", "-5", "1.5" })
        {
            c.Env["AZOPS_DOWNLOAD_TIMEOUT"] = bad;
            Expect(i.Run(c), i, c, 2, "azops-install: error: AZOPS_DOWNLOAD_TIMEOUT must be a whole number of seconds, 1 or more");
        }
    }

    // The version in the marker comes from the archive's VERSION file. Whatever the archive holds, the
    // marker the installer writes is one it accepts later, so the install can be upgraded and removed.
    [ScenarioFact]
    public void TheArchiveVersionNeverLocksTheInstall()
    {
        var i = Need();
        var c = i.NewCase(release, "version");
        var n = 0;
        // No usable VERSION: the tag is recorded instead.
        foreach (var blank in new[] { "\n", "", "  \t\r\n0.9.9\n" })
        {
            var version = $"9.5.{Tag(i) * 100 + n++}";
            release.AddRelease(version, i.AssetFor(i.DefaultRid), Archive(i, ("VERSION", blank)));
            Expect(i.Run(c, "--version", version), i, c, 0, $"Installed azops v{version}");
            Assert.Equal("v" + version, MarkerVersion(c));
            Expect(i.Run(c), i, c, 0, $"Upgraded azops v{version} -> 0.5.0");
            Expect(i.Run(c, "--uninstall"), i, c, 0, "Removed {dir}");
        }
        // A release can be named with a prerelease part, build metadata, or both, as Semantic Versioning writes them.
        foreach (var suffix in new[] { "-rc.1", "+build.5", "-rc.1+build.5", "-rc-2.x+b-1.c" })
        {
            var named = $"9.5.{Tag(i) * 100 + n++}{suffix}";
            release.AddRelease(named, i.AssetFor(i.DefaultRid), Archive(i, ("VERSION", $"7.7.{n}\n")));
            Expect(i.Run(c, "--version", named), i, c, 0, $"Downloading {i.AssetFor(i.DefaultRid)} (v{named})", $" 7.7.{n} (");
        }
        Expect(i.Run(c, "--uninstall"), i, c, 0, "Removed {dir}");
        // Surrounding spaces and a carriage return don't matter.
        var padded = $"9.5.{Tag(i) * 100 + n++}";
        release.AddRelease(padded, i.AssetFor(i.DefaultRid), Archive(i, ("VERSION", " 1.2.3-rc.1+build \r\n")));
        Expect(i.Run(c, "--version", padded), i, c, 0, "Installed azops 1.2.3-rc.1+build");
        Expect(i.Run(c, "--version", "0.4.0"), i, c, 0, "Upgraded azops 1.2.3-rc.1+build -> 0.4.0");

        // A VERSION that isn't a version: the archive is refused and the installed version stays.
        foreach (var bad in new[] { "1.0 beta\n", "version=1\n", "\u001b[31m1.0\n", "-1\n", "1.0;rm\n" })
        {
            var version = $"9.5.{Tag(i) * 100 + n++}";
            release.AddRelease(version, i.AssetFor(i.DefaultRid), Archive(i, ("VERSION", bad)));
            Expect(i.Run(c, "--version", version), i, c, 1, "azops-install: error: {asset} has a VERSION file that isn't a version; not installing");
            Assert.Equal("0.4.0", MarkerVersion(c));
            Assert.True(File.Exists(Path.Combine(c.InstallDir, "only-0.4.0.txt")));
            Assert.Equal(["azops"], Directory.GetFileSystemEntries(Path.GetDirectoryName(c.InstallDir)!).Select(Path.GetFileName));
        }
        Expect(i.Run(c), i, c, 0, "Upgraded azops 0.4.0 -> 0.5.0");
        Expect(i.Run(c, "--uninstall"), i, c, 0, "Removed {dir}");
        Assert.False(Directory.Exists(c.InstallDir));
        // The classes of the installers publish into one folder at the same time, and two of them use one asset name.
        // Each has 100 numbers of its own (9.5.100, 9.5.200, 9.5.300), so no release of one is replaced by another's.
        Assert.InRange(n, 1, 100);
    }

    // Only a marker file that this installer wrote proves that it created the folder. Anything else
    // with that name, such as a folder, a link, or another file, doesn't.
    [ScenarioFact]
    public void AFolderWithoutAValidMarkerIsNeverReplacedOrRemoved()
    {
        var i = Need();
        var c = i.NewCase(release, "marker");
        var elsewhere = Path.Combine(c.Dir, "real-marker");
        File.WriteAllText(elsewhere, "version=0.4.0\nrid=osx-arm64\nsource=https://example.invalid/a\n");
        var shapes = new List<(string Name, Action<string> Make)>
        {
            ("a folder", m => Directory.CreateDirectory(m)),
            ("an empty file", m => File.WriteAllText(m, "")),
            ("another file", m => File.WriteAllText(m, "my notes\n")),
            ("only a version", m => File.WriteAllText(m, "version=0.4.0\n")),
        };
        if (!OperatingSystem.IsWindows())
            shapes.Add(("a link", m => File.CreateSymbolicLink(m, elsewhere)));
        foreach (var (name, make) in shapes)
        {
            var dir = Path.Combine(c.Dir, "mine-" + shapes.FindIndex(s => s.Name == name));
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, "sentinel.txt"), "mine");
            make(Path.Combine(dir, ".azops-install"));
            foreach (var args in new[] { new[] { "--uninstall", "--install-dir", dir }, ["--install-dir", dir] })
            {
                var r = i.Run(c, args);
                Assert.True(r.ExitCode == 1 && r.Has($"azops-install: error: {dir} exists but wasn't created by this installer."), $"[{name}] {string.Join(' ', args)}\n{r}");
                Assert.True(File.Exists(Path.Combine(dir, "sentinel.txt")) && File.ReadAllText(Path.Combine(dir, "sentinel.txt")) == "mine", $"[{name}] the folder was changed\n{r}");
                Assert.False(File.Exists(Path.Combine(dir, i.ExeName)));
            }
        }

        // An empty folder isn't the installer's either: uninstalling leaves it, installing may use it.
        var empty = Directory.CreateDirectory(Path.Combine(c.Dir, "empty")).FullName;
        var u = i.Run(c, "--uninstall", "--install-dir", empty);
        Assert.True(u.ExitCode == 0 && u.Has($"azops isn't installed in {empty}") && Directory.Exists(empty), u.ToString());
        Assert.Equal(0, i.Run(c, "--install-dir", empty).ExitCode);
        u = i.Run(c, "--uninstall", "--install-dir", empty);
        Assert.True(u.ExitCode == 0 && u.Has($"Removed {empty}") && !Directory.Exists(empty), u.ToString());
    }

    [ScenarioFact]
    public void AnOptionWithoutItsValueIsAUsageError()
    {
        var i = Need();
        var c = i.NewCase(release, "novalue");
        Expect(i.Run(c, "--version"), i, c, 2, "azops-install: error: {opt:version} needs a value");
        Expect(i.Run(c, "--install-dir"), i, c, 2, "azops-install: error: {opt:install-dir} needs a value");
        Assert.False(Directory.Exists(c.InstallDir));
    }

    // The installer prints how to add azops to PATH; it never edits startup files or the user PATH itself.
    [ScenarioFact]
    public void UserSettingsAreNeverChanged()
    {
        var i = Need();
        var c = i.NewCase(release, "settings");
        c.Env["HOME"] = c.Dir;
        c.Env["USERPROFILE"] = c.Dir;
        var settings = new Dictionary<string, string>
        {
            [Path.Combine(c.Dir, ".zshrc")] = "# my settings",
            [Path.Combine(c.Dir, ".bashrc")] = "export PATH=\"$HOME/tools:$PATH\" # added by the azops installer",
            [Path.Combine(c.Dir, ".profile")] = "",
        };
        foreach (var (file, text) in settings)
            File.WriteAllText(file, text);
        var other = Path.Combine(c.Dir, "other", "azops");

        void CheckSettings()
        {
            foreach (var (file, text) in settings)
                Assert.Equal(text, File.ReadAllText(file));
            Assert.False(Directory.Exists(Path.Combine(c.Dir, ".config")));
        }

        Expect(i.Run(c, "--add-to-path"), i, c, 2, "azops-install: error: unknown option: {opt:add-to-path}.");
        Assert.Equal(0, i.Run(c).ExitCode);
        Assert.Equal(0, i.Run(c, "--install-dir", other).ExitCode);
        Assert.Equal(0, i.Run(c, "--uninstall", "--install-dir", Path.Combine(c.Dir, "missing")).ExitCode);
        Assert.Equal(0, i.Run(c, "--uninstall", "--install-dir", other).ExitCode);
        Assert.Equal(0, i.Run(c, "--uninstall").ExitCode);
        CheckSettings();

        var gitConfig = Path.Combine(c.Dir, ".gitconfig");
        File.WriteAllText(gitConfig, "[user]\n");
        settings[gitConfig] = "[user]\n";
        _ = new OfflineTools(i, c);
        _ = new OfflinePackage(i, c);
        Expect(i.Run(c), i, c, 0, "Installed the azure-sre plugin");
        CheckSettings();
        _ = new OfflinePackage(i, c, "0.5.0");
        Expect(i.Run(c), i, c, 0, "Upgraded azops 0.4.0 -> 0.5.0");
        CheckSettings();
        Expect(i.Run(c, "--uninstall"), i, c, 0, "Removed the pichuang marketplace");
        CheckSettings();
    }

    [ScenarioFact]
    public void PathsWithQuotesSpacesAndDollarSignsWork()
    {
        var i = Need();
        var c = i.NewCase(release, "quoting");
        // Straight and curly quotes: PowerShell reads all of them as quotes. Windows file names can't contain a double quote.
        var odd = Path.Combine(c.Dir, OperatingSystem.IsWindows() ? "it's O\u2019Brien\u2018s \u201A\u201B $HOME dir" : "it's O\u2019Brien\u2018s \u201A\u201B $HOME \"dir\"");
        Directory.CreateDirectory(odd);
        var dir = Path.Combine(odd, "azops");
        RunResult Run(params string[] args) => i is PsInstaller utf8 ? utf8.RunUtf8(c, args) : i.Run(c, args);
        var r = Run("--install-dir", dir);
        Assert.True(r.ExitCode == 0 && r.Has($"Installed azops 0.5.0 ({i.DefaultRid}) in {dir}"), r.ToString());
        Assert.True(File.Exists(Path.Combine(dir, i.ExeName)));

        if (i is PsInstaller ps)
        {
            // The whole printed line, run against a stand-in for [Environment], keeps the old entries and adds the folder.
            var line = r.Lines.Single(l => l.StartsWith("  [Environment]::SetEnvironmentVariable(", StringComparison.Ordinal));
            Assert.Equal($"Path|User|C:\\old one;C:\\two;{dir}", ps.RunPathLine(c, line, "C:\\old one;C:\\two"));

            // A folder with a semicolon can't be one PATH entry, so no command is printed for it.
            var split = Path.Combine(odd, "a;b", "azops");
            r = Run("--install-dir", split);
            Assert.True(r.ExitCode == 0 && File.Exists(Path.Combine(split, i.ExeName)), r.ToString());
            Assert.True(!r.Has("SetEnvironmentVariable") && r.Has($"{split} contains a semicolon, so it can't be added to PATH. Run {Path.Combine(split, "azops.exe")} directly, or install into another folder with -InstallDir."), r.ToString());
            Assert.Equal(0, Run("--uninstall", "--install-dir", split).ExitCode);
            Directory.Delete(Path.Combine(odd, "a;b"));
        }
        r = Run("--uninstall", "--install-dir", dir);
        Assert.True(r.ExitCode == 0 && !Directory.Exists(dir) && Directory.Exists(odd), r.ToString());
    }

    [ScenarioFact]
    public void TheDocumentedCommandsFailWhenTheInstallFails()
    {
        var i = Need();
        var c = i.NewCase(release, "status");
        if (i is PsInstaller ps)
        {
            // In a script block there's no script file to exit from: the failure is thrown, with the code in $LASTEXITCODE.
            var r = ps.ScriptBlock(c, release.Releases, "--version", "0.7.0");
            Assert.True(r.ExitCode != 0 && r.Has("azops-install: error: release v0.7.0 has no"), r.ToString());
            r = ps.Command(c, $"try {{ & ([scriptblock]::Create((irm '{release.Releases}/install.ps1'))) -Version 0.7.0 }} catch {{ \"caught $LASTEXITCODE\" }}; 'still-running'");
            Assert.True(r.ExitCode == 0 && r.Has("caught 4") && r.Has("still-running"), r.ToString());
            // A script that can't be downloaded fails too.
            r = ps.Command(c, $"irm '{release.Releases}/missing.ps1' | iex");
            Assert.True(r.ExitCode != 0, r.ToString());
        }
        else
        {
            var sh = (ShInstaller)i;
            // The README command, run in a folder that already has files with the installer's name.
            var mine = new[] { "install.sh", "install", "azops" }.Select(n => Path.Combine(c.Dir, n)).ToArray();
            foreach (var file in mine)
                File.WriteAllText(file, "mine");
            void Untouched(RunResult result)
            {
                foreach (var file in mine)
                    Assert.True(File.ReadAllText(file) == "mine", file + " was changed\n" + result);
                Assert.True(Directory.GetFileSystemEntries(c.Env["TMPDIR"]!).Length == 0, "the download must be removed\n" + result);
                Assert.Equal(mine.Length + 1, Directory.GetFileSystemEntries(c.Dir).Count(e => !Path.GetFileName(e).StartsWith('.')));
            }

            var r = sh.Shell(c, ShInstaller.QuickStart(release.Releases, "missing.sh"));
            Assert.True(r.ExitCode != 0 && !Directory.Exists(c.InstallDir), r.ToString());
            Untouched(r);
            r = sh.Shell(c, ShInstaller.QuickStart(release.Releases) + " --version 0.7.0");
            Assert.True(r.ExitCode == 4, r.ToString());
            Untouched(r);
            r = sh.Shell(c, ShInstaller.QuickStart(release.Releases) + " --version 0.4.0");
            Assert.True(r.ExitCode == 0 && r.Has("Installed azops 0.4.0"), r.ToString());
            Untouched(r);
        }
    }
}

[Installer("sh")] public class ShSafety() : SafetyScenarios("sh");
[Installer("pwsh")] public class PwshSafety() : SafetyScenarios("pwsh");
[Installer("powershell")] public class WindowsPowerShellSafety() : SafetyScenarios("powershell");

// install.sh only: signals, the command link, and the PATH line it prints.
public class ShSafetyTests
{
    private readonly ReleaseFixture release = ReleaseFixture.Shared;
    private static ShInstaller Sh => (ShInstaller)Installer.Need("sh");

    // The time limit covers the retries too: a file that fails once and then stalls still ends on time.
    [NeedsFact("sh")]
    public void RetriesShareTheTimeLimit()
    {
        var i = Sh;
        var c = i.NewCase(release, "retry");
        Assert.Equal(0, i.Run(c, "--version", "0.4.0").ExitCode);
        c.Env["AZOPS_RELEASE_BASE_URL"] = release.FlakyReleases;
        c.Env["AZOPS_DOWNLOAD_TIMEOUT"] = "5";
        // A stand-in for curl records the time limit each attempt was given, then runs curl.
        var bin = Directory.CreateDirectory(Path.Combine(c.Dir, "curlbin")).FullName;
        var limits = Path.Combine(c.Dir, "curl-limits");
        File.WriteAllText(Path.Combine(bin, "curl"), $"#!/bin/sh\nprintf '%s\\n' \"$*\" | sed -n 's/.*--max-time \\([0-9]*\\) .*/\\1/p' >> '{limits}'\nPATH=/usr/bin:/bin:/usr/sbin:/sbin exec curl \"$@\"\n");
        File.SetUnixFileMode(Path.Combine(bin, "curl"), (UnixFileMode)0b111_101_101);
        c.PathPrefix.Insert(0, bin);
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var r = i.Run(c);
        var elapsed = clock.Elapsed;
        var asset = "latest/download/" + i.AssetFor(i.DefaultRid);
        Assert.True(r.ExitCode == 1 && r.Has($"azops-install: error: couldn't download {release.FlakyReleases}/{asset}."), r.ToString());
        Assert.Equal(2, release.Server.FlakyHits(asset));
        // The first attempt gets the whole limit. The retry, after a failed attempt and a second of waiting, gets
        // what is left of the same 5 seconds, and never the whole limit again. The installer computes it in whole
        // seconds from the time elapsed, so on a busy machine it is smaller, never larger.
        var given = File.ReadAllLines(limits).Select(int.Parse).ToArray();
        Assert.True(given.Length == 2 && given[0] == 5 && given[1] is >= 1 and <= 3, $"curl was given {string.Join(", ", given)}\n{r}");
        // The run ends when the retry's limit does: 5 seconds, plus the time to start the shell and curl, which
        // on a loaded machine is more than a fraction of a second. A retry that ignored its limit would hang.
        Assert.True(elapsed < TimeSpan.FromSeconds(5) + TimeSpan.FromSeconds(given[1]), $"took {elapsed}\n{r}");
        Assert.Equal("0.4.0", File.ReadAllLines(Path.Combine(c.InstallDir, ".azops-install"))[0]["version=".Length..]);
    }

    // The routing command in README.md refuses a destination that exists in any form, without writing
    // to it and without waiting on it.
    [NeedsFact("sh")]
    public void ReadmeRoutingCommandRefusesAnyExistingDestination()
    {
        var i = Sh;
        var readme = File.ReadAllText(Repo.Path("README.md"));
        const string url = "https://raw.githubusercontent.com/pichuang/azure-sre-skills/main/.github/plugins/azure-sre/instructions/azure-sre.instructions.md";
        var from = readme.IndexOf("## Add the routing instructions", StringComparison.Ordinal);
        var routing = System.Text.RegularExpressions.Regex.Match(readme[from..], "```bash\n(.*?)\n```", System.Text.RegularExpressions.RegexOptions.Singleline).Groups[1].Value
            .Replace(url, release.Releases + "/install.sh").Replace("=https", "=http");
        Assert.Contains("set -C", routing);

        foreach (var shape in new[] { "fifo", "fifo with a reader", "link to a fifo", "dangling link", "folder", "link to a folder", "link to a file" })
        {
            var c = i.NewCase(release, "routing");
            var folder = Directory.CreateDirectory(Path.Combine(c.Dir, ".github", "instructions")).FullName;
            var target = Path.Combine(folder, "azure-sre.instructions.md");
            var other = Path.Combine(c.Dir, "other");
            void Fifo(string path) => Assert.Equal(0, Proc.Run("/usr/bin/mkfifo", [path]).ExitCode);
            System.Diagnostics.Process? reader = null;
            switch (shape)
            {
                case "fifo": Fifo(target); break;
                case "fifo with a reader":
                    Fifo(target);
                    reader = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("/bin/cat", [target]) { RedirectStandardOutput = true })!;
                    break;
                case "link to a fifo": Fifo(other); File.CreateSymbolicLink(target, other); break;
                case "dangling link": File.CreateSymbolicLink(target, other); break;
                case "folder": Directory.CreateDirectory(target); break;
                case "link to a folder": Directory.CreateDirectory(other); File.CreateSymbolicLink(target, other); break;
                default: File.WriteAllText(other, "mine"); File.CreateSymbolicLink(target, other); break;
            }
            try
            {
                var r = i.ShellWithin(c, 20, routing);
                Assert.True(r.ExitCode != 0, $"[{shape}] {r}");
                // Nothing was written through the destination, and nothing else is left in the folder.
                Assert.Equal([target], Directory.GetFileSystemEntries(folder));
                Assert.Equal(shape.StartsWith("link", StringComparison.Ordinal) || shape == "dangling link" ? other : null, new FileInfo(target).LinkTarget);
                if (shape == "dangling link")
                    Assert.False(File.Exists(other) || Directory.Exists(other), $"[{shape}] the link's target was created");
                if (shape == "link to a file")
                    Assert.Equal("mine", File.ReadAllText(other));
                if (Directory.Exists(target))
                    Assert.Empty(Directory.GetFileSystemEntries(target));
                Assert.Empty(Directory.GetFileSystemEntries(c.Env["TMPDIR"]!));
                if (reader is not null)
                {
                    reader.Kill();
                    Assert.Equal("", reader.StandardOutput.ReadToEnd());
                }
            }
            finally
            {
                if (reader is { HasExited: false })
                    reader.Kill();
                reader?.Dispose();
            }
        }
    }

    // The other commands in README.md that write files don't replace a file that's already there.
    [NeedsFact("sh")]
    public void ReadmeCommandsDoNotReplaceExistingFiles()
    {
        var i = Sh;
        var c = i.NewCase(release, "readme");
        var readme = File.ReadAllText(Repo.Path("README.md"));
        string Block(string heading)
        {
            var from = readme.IndexOf(heading, StringComparison.Ordinal);
            Assert.True(from > 0, heading);
            return System.Text.RegularExpressions.Regex.Match(readme[from..], "```bash\n(.*?)\n```", System.Text.RegularExpressions.RegexOptions.Singleline).Groups[1].Value;
        }

        // Routing instructions: a new file is created, an existing one is kept, and a failed download leaves nothing.
        const string url = "https://raw.githubusercontent.com/pichuang/azure-sre-skills/main/.github/plugins/azure-sre/instructions/azure-sre.instructions.md";
        var routing = Block("## Add the routing instructions");
        Assert.Contains(url, routing);
        var target = Path.Combine(c.Dir, ".github", "instructions", "azure-sre.instructions.md");
        var r = i.Shell(c, routing.Replace(url, release.Releases + "/missing.md").Replace("=https", "=http"));
        Assert.True(r.ExitCode != 0 && !File.Exists(target), r.ToString());
        r = i.Shell(c, routing.Replace(url, release.Releases + "/install.sh").Replace("=https", "=http"));
        Assert.True(r.ExitCode == 0 && File.ReadAllText(target) == File.ReadAllText(i.Script), r.ToString());
        File.WriteAllText(target, "mine");
        r = i.Shell(c, routing.Replace(url, release.Releases + "/install.sh").Replace("=https", "=http"));
        Assert.True(r.ExitCode != 0 && File.ReadAllText(target) == "mine", r.ToString());
        Assert.Empty(Directory.GetFileSystemEntries(c.Env["TMPDIR"]!));

        // Extracting the offline archive: an existing folder stops the commands before tar runs.
        var extract = Block("### Verify and extract the archive");
        Assert.Contains("'<archive>'", extract);
        var archive = Path.Combine(release.Work, "releases", "latest", "download", "azops-osx-arm64.tar.gz");
        var folder = Directory.CreateDirectory(Path.Combine(c.Dir, "offline-install")).FullName;
        File.WriteAllText(Path.Combine(folder, "azops"), "mine");
        r = i.Shell(c, extract.Replace("'<archive>'", $"'{archive}'"));
        Assert.True(r.ExitCode != 0 && File.ReadAllText(Path.Combine(folder, "azops")) == "mine", r.ToString());
        Directory.Delete(folder, recursive: true);
        r = i.Shell(c, extract.Replace("'<archive>'", $"'{archive}'"));
        Assert.True(r.ExitCode == 0 && File.Exists(Path.Combine(folder, "azops")), r.ToString());
    }

    [NeedsTheory("sh")]
    [InlineData("TERM", 143)]
    [InlineData("INT", 130)]
    public void AnInterruptedUpgradeKeepsThePreviousVersion(string signal, int exit)
    {
        var i = Sh;
        var c = i.NewCase(release, "signal");
        Assert.Equal(0, i.Run(c, "--version", "0.4.0").ExitCode);
        c.Env["AZOPS_TEST_SIGNAL"] = signal;
        var r = i.RunWithFailingSwap(c);
        Assert.True(r.ExitCode == exit, r.ToString());
        Assert.True(File.Exists(Path.Combine(c.InstallDir, "only-0.4.0.txt")), "the previous version must be back in place\n" + r);
        Assert.Equal(["azops"], Directory.GetFileSystemEntries(Path.GetDirectoryName(c.InstallDir)!).Select(Path.GetFileName));
        Assert.Equal("azops fake 0.4.0 whoami", Proc.Run(Path.Combine(c.CommandDir, "azops"), ["whoami"]).Output.Trim());
    }

    // The backup of the previous version once used a name built from the process ID. A folder that
    // already had that name lost its contents.
    [NeedsFact("sh")]
    public void UpgradingNeverDeletesAFolderThatSharesTheBackupName()
    {
        var i = Sh;
        var c = i.NewCase(release, "collision");
        Assert.Equal(0, i.Run(c, "--version", "0.4.0").ExitCode);
        var r = i.Shell(c, $"mkdir \"{c.InstallDir}.old.$$\" && echo keep > \"{c.InstallDir}.old.$$/mine.txt\" && exec \"$0\" '{i.Script}'", i.ShellPath);
        Assert.True(r.ExitCode == 0 && r.Has("Upgraded azops 0.4.0 -> 0.5.0"), r.ToString());
        var kept = Directory.GetDirectories(Path.GetDirectoryName(c.InstallDir)!, "azops.old.*").Single();
        Assert.Equal(["mine.txt"], Directory.GetFileSystemEntries(kept).Select(Path.GetFileName));
    }

    [NeedsFact("sh")]
    public void ALinkToAnotherAzopsIsKept()
    {
        var i = Sh;
        var c = i.NewCase(release, "foreign-link");
        var mine = Path.Combine(c.Dir, "mine", "azops");
        Directory.CreateDirectory(Path.GetDirectoryName(mine)!);
        File.WriteAllText(mine, "#!/bin/sh\necho mine\n");
        Directory.CreateDirectory(c.CommandDir);
        var link = Path.Combine(c.CommandDir, "azops");
        File.CreateSymbolicLink(link, mine);

        var r = i.Run(c);
        Assert.True(r.ExitCode == 0 && r.Has($"azops-install: warning: {link} already points to {mine}, so it wasn't changed."), r.ToString());
        Assert.Equal(mine, new FileInfo(link).LinkTarget);
        Assert.Equal(0, i.Run(c, "--uninstall").ExitCode);
        Assert.Equal(mine, new FileInfo(link).LinkTarget);
        Assert.False(Directory.Exists(c.InstallDir));
    }

    [NeedsTheory("sh")]
    [InlineData("/bin/zsh", ".zshrc")]
    [InlineData("/bin/sh", ".profile")]
    public void ThePrintedPathLineIsSafeToRun(string shell, string file)
    {
        var i = Sh;
        var c = i.NewCase(release, "path-line");
        var home = Path.Combine(c.Dir, "it's a $HOME \"dir\"");
        Directory.CreateDirectory(home);
        c.Env["HOME"] = home;
        c.Env["SHELL"] = shell;
        var r = i.Run(c);
        var bin = Path.Combine(home, ".local", "bin");
        Assert.True(r.ExitCode == 0 && r.Has($"{bin} isn't on PATH. To use azops in new terminals, add this line to {Path.Combine(home, file)}:"), r.ToString());
        var line = r.Lines.Single(l => l.StartsWith("  export PATH=", StringComparison.Ordinal)).Trim();
        var path = i.Shell(c, line + "; printf '%s' \"$PATH\"").Output;
        Assert.StartsWith(bin + ":", path);
        Assert.Equal("azops fake 0.5.0 whoami", i.Shell(c, line + "; azops whoami").Output.Trim());
    }

    [NeedsFact("sh")]
    public void FishGetsALineThatOnlyChangesPath()
    {
        var i = Sh;
        var c = i.NewCase(release, "fish");
        var home = Path.Combine(c.Dir, "it's a $HOME dir");
        Directory.CreateDirectory(home);
        c.Env["HOME"] = home;
        c.Env["SHELL"] = "/usr/bin/fish";
        var r = i.Run(c);
        Assert.True(r.Has($"add this line to {Path.Combine(home, ".config", "fish", "config.fish")}:"), r.ToString());
        Assert.True(r.Has($"  fish_add_path --path '{Path.Combine(c.Dir, "it\\'s a $HOME dir", ".local", "bin")}'"), r.ToString());
        Assert.False(Directory.Exists(Path.Combine(home, ".config")));
    }

    // Downloads and their redirects stay on HTTPS. wget can't promise that for redirects, so it isn't used.
    [NeedsFact("sh")]
    public void DownloadsUseCurlRestrictedToHttps()
    {
        var i = Sh;
        var c = i.NewCase(release, "curl");
        var bin = Directory.CreateDirectory(Path.Combine(c.Dir, "curlbin")).FullName;
        var log = Path.Combine(c.Dir, "curl.log");
        File.WriteAllText(Path.Combine(bin, "curl"), $"#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{log}'\nexit 7\n");
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(Path.Combine(bin, "curl"), (UnixFileMode)0b111_101_101);
        c.PathPrefix.Add(bin);
        c.Env["AZOPS_RELEASE_BASE_URL"] = "https://releases.example.invalid/releases";
        var r = i.Run(c);
        Assert.True(r.ExitCode == 1 && r.Has("couldn't download https://releases.example.invalid/releases/latest/download/azops-osx-arm64.tar.gz."), r.ToString());
        Assert.Contains("--proto =https --proto-redir =https", File.ReadAllText(log));

        // Without curl there's no download, even when wget is installed.
        var tools = Directory.CreateDirectory(Path.Combine(c.Dir, "tools")).FullName;
        foreach (var dir in new[] { "/usr/bin", "/bin" })
            foreach (var tool in Directory.EnumerateFiles(dir))
                // wget is left out too: the fake below must be a file of its own. Written through a link it would
                // overwrite the machine's wget, or fail where the test may not write there.
                if (Path.GetFileName(tool) is var name && name is not ("curl" or "wget") && !File.Exists(Path.Combine(tools, name)))
                    File.CreateSymbolicLink(Path.Combine(tools, name), tool);
        File.WriteAllText(Path.Combine(tools, "wget"), "#!/bin/sh\nexit 0\n");
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(Path.Combine(tools, "wget"), (UnixFileMode)0b111_101_101);
        c.PathPrefix.Clear();
        c.Env["PATH"] = tools;
        Expect1(i.Run(c), "azops-install: error: curl is required to download azops");
    }

    // tar alone installs an archive whose content doesn't match the checksum the gzip file records. Without a gzip
    // that can test a file the installer stops before it downloads, and a gzip that can't test isn't trusted.
    [NeedsFact("sh")]
    public void WithoutAGzipThatCanTestNothingIsInstalled()
    {
        var i = Sh;
        var c = i.NewCase(release, "gzip");
        Assert.Equal(0, i.Run(c, "--version", "0.4.0").ExitCode);
        string MarkerVersion(Case installed) => File.ReadAllLines(Path.Combine(installed.InstallDir, ".azops-install")).Single(l => l.StartsWith("version=", StringComparison.Ordinal))[8..];
        var sound = TestArchives.TarGz(("azops", "#!/bin/sh\n"u8.ToArray()), ("notes.txt", "test-content"u8.ToArray()), ("VERSION", "9.9.9\n"u8.ToArray()));
        release.AddRelease("9.8.1", i.AssetFor(i.DefaultRid), TestArchives.Damaged(sound));
        release.AddRelease("9.8.2", i.AssetFor(i.DefaultRid), sound);

        var tools = Directory.CreateDirectory(Path.Combine(c.Dir, "tools")).FullName;
        foreach (var dir in new[] { "/usr/bin", "/bin" })
            foreach (var tool in Directory.EnumerateFiles(dir))
                if (Path.GetFileName(tool) is var name && name is not ("gzip" or "gunzip") && !File.Exists(Path.Combine(tools, name)))
                    File.CreateSymbolicLink(Path.Combine(tools, name), tool);
        c.Env["PATH"] = tools;
        void Tool(string name, string script)
        {
            File.Delete(Path.Combine(tools, name));
            File.WriteAllText(Path.Combine(tools, name), "#!/bin/sh\n" + script + "\n");
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(Path.Combine(tools, name), (UnixFileMode)0b111_101_101);
        }
        void NothingChanged(RunResult r)
        {
            Assert.True(r.ExitCode == 1 && r.Has("azops-install: error: gzip is required to check the download") && !r.Has("Downloading"), r.ToString());
            Assert.Equal("0.4.0", MarkerVersion(c));
            Assert.Empty(Directory.GetFileSystemEntries(Path.GetDirectoryName(c.InstallDir)!, ".azops-*"));
            Assert.Empty(Directory.GetFileSystemEntries(c.Env["TMPDIR"]!));
        }

        // No gzip and no gunzip: the damaged archive, which tar would unpack, is not even downloaded.
        NothingChanged(i.Run(c, "--version", "9.8.1"));
        // A gzip that can't test (it fails), and one that says every file is sound.
        var gzip = Tools.Find("gzip")!;
        Tool("gzip", $"case \"$1\" in -t) exit 1 ;; esac\nexec '{gzip}' \"$@\"");
        NothingChanged(i.Run(c, "--version", "9.8.1"));
        Tool("gzip", $"case \"$1\" in -t) exit 0 ;; esac\nexec '{gzip}' \"$@\"");
        NothingChanged(i.Run(c, "--version", "9.8.1"));

        // gzip still can't test, but gunzip can: the damaged archive is refused and the sound one installs.
        Tool("gunzip", $"exec '{gzip}' -d \"$@\"");
        var r = i.Run(c, "--version", "9.8.1");
        Assert.True(r.ExitCode == 1 && r.Has("azops-install: error: couldn't extract azops-osx-arm64.tar.gz"), r.ToString());
        Assert.Equal("0.4.0", MarkerVersion(c));
        r = i.Run(c, "--version", "9.8.2");
        Assert.True(r.ExitCode == 0 && r.Has("Upgraded azops 0.4.0 -> 9.9.9"), r.ToString());
    }

    private static void Expect1(RunResult r, string message) => Assert.True(r.ExitCode == 1 && r.Has(message), r.ToString());
}
