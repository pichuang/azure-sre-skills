namespace Release.Tests;

internal sealed class OfflinePackage
{
    internal const string Marketplace = ".github/plugin/marketplace.json";
    internal const string Plugin = ".github/plugins/azure-sre/plugin.json";
    internal const string Out = ".github/plugins/azure-sre/tools/azops/out";
    internal const string Manifest = "MANIFEST.sha256";

    internal string Root { get; }
    internal string Payload => Path.Combine(Root, "payload");
    internal string Exe { get; }

    internal OfflinePackage(Installer installer, Case c, string version = "0.4.0", string? rid = null)
    {
        Exe = $"{Out}/{installer.ExeName}";
        Root = Directory.CreateDirectory(Path.Combine(c.Dir, $"offline {version}")).FullName;
        // The installers of a package are the offline copies, as the packager writes them.
        foreach (var name in new[] { "install.sh", "install.ps1" })
            File.WriteAllBytes(Path.Combine(Root, name), AzOpsPackager.OfflineInstaller(name, File.ReadAllBytes(Repo.Path("scripts", name))));
        File.WriteAllText(Path.Combine(Root, "README.txt"), "Offline installer fixture.\n");
        c.InstallerFile = Path.Combine(Root, Path.GetFileName(installer.Script));
        Write("VERSION", version + "\n");
        Write("RID", (rid ?? installer.DefaultRid) + "\n");
        Write(Marketplace, $$"""{"name":"pichuang","owner":{"name":"Test owner"},"plugins":[{"name":"azure-sre","source":"./.github/plugins/azure-sre","version":"{{version}}"}]}""");
        Write(Plugin, $$"""{"name":"azure-sre","version":"{{version}}"}""");
        Write($"{Out}/only-{version}.txt", version);
        Write(".github/plugins/azure-sre/skills/example/with space.txt", "a plugin file\n");
        if (OperatingSystem.IsWindows())
            File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), InPayload(Exe));
        else
            WriteShell(InPayload(Exe), $"printf 'azops fake {version} %s\\n' \"$*\"");
        WriteManifest();
    }

    internal string InPayload(string file) => Path.Combine(Payload, file);
    internal void Write(string file, string text)
    {
        var path = InPayload(file);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
    }

    internal void WriteManifest() => WriteManifest(Payload);

    internal static void WriteManifest(string payload) => File.WriteAllText(Path.Combine(payload, Manifest), string.Concat(
        Directory.EnumerateFiles(payload, "*", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(payload, f).Replace(Path.DirectorySeparatorChar, '/'))
            .Where(f => f != Manifest)
            .Order(StringComparer.Ordinal)
            .Select(f => $"{AzOpsPackager.Sha256(Path.Combine(payload, f))}  {f}\n")));

    internal static void WriteShell(string file, string script)
    {
        if (OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("The sh fixture requires a Unix shell");
        File.WriteAllText(file, "#!/bin/sh\n" + script + "\n");
        File.SetUnixFileMode(file, (UnixFileMode)0b111_101_101);
    }
}

internal sealed class OfflineTools
{
    private readonly string copilotPath;
    internal string Log { get; }
    internal string Marketplace { get; }
    internal string Plugin { get; }
    internal string CurlLog { get; }

    internal OfflineTools(Installer i, Case c, bool copilot = true, bool az = true, bool forbidCurl = false)
    {
        var bin = Directory.CreateDirectory(Path.Combine(c.Dir, "offline-bin")).FullName;
        c.PathPrefix.Insert(0, bin);
        // The case decides whether copilot and az exist: nothing of the machine's own may stand in for them.
        c.Env["PATH"] = i is ShInstaller ? ShInstaller.SystemPath : bin;
        copilotPath = Path.Combine(bin, i is ShInstaller ? "copilot" : "copilot.ps1");
        Log = Path.Combine(c.Dir, "copilot.log");
        Plugin = Path.Combine(c.Dir, "copilot.state");
        Marketplace = Plugin + ".marketplace";
        CurlLog = Path.Combine(c.Dir, "curl.log");
        if (copilot)
            i.WriteFakeCopilot(bin, Log, Plugin);
        if (az)
        {
            if (i is ShInstaller)
                OfflinePackage.WriteShell(Path.Combine(bin, "az"), "exit 0");
            else
                File.WriteAllText(Path.Combine(bin, "az.ps1"), "exit 0\n");
        }
        if (i is ShInstaller && forbidCurl)
            OfflinePackage.WriteShell(Path.Combine(bin, "curl"), $"printf '%s\\n' \"$*\" >> '{CurlLog}'\nexit 7");
    }

    internal string Source => File.ReadAllText(Marketplace).TrimEnd('\r', '\n');
    internal string[] Calls => File.Exists(Log) ? File.ReadAllLines(Log) : [];
    internal void HideCopilot() => File.Delete(copilotPath);
}

public abstract class OfflineScenarios(string installer) : ScenarioBase(installer)
{
    private const string BadManifest = "the offline payload doesn't match its MANIFEST.sha256 or contains an unsafe entry. Not installing. Extract the archive again into a new folder and run the installer from there.";
    private static string OfflineExe(Installer i, Case c) => Path.Combine(c.InstallDir, OfflinePackage.Out, i.ExeName);
    private static string Link(Installer i, Case c) => Path.Combine(c.CommandDir, i.ExeName);
    private static string Marker(Case c) => Path.Combine(c.InstallDir, ".azops-install");

    private static void RunsAzops(Installer i, Case c, string version)
    {
        var exe = OfflineExe(i, c);
        Assert.True(File.Exists(exe), exe);
        var result = OperatingSystem.IsWindows()
            // One word: an argument with a space is passed in quotes, and cmd's echo prints the quotes too.
            ? Proc.Run(exe, ["/d", "/c", "echo", "azops-fixture"], c.Env, workDir: c.Dir)
            : Proc.Run(exe, ["whoami"], c.Env, workDir: c.Dir);
        Assert.True(result.ExitCode == 0, result.ToString());
        Assert.Equal(OperatingSystem.IsWindows() ? "azops-fixture" : $"azops fake {version} whoami", result.Output.Trim());
        if (i is ShInstaller)
            Assert.Equal(exe, new FileInfo(Link(i, c)).LinkTarget);
        else
            Assert.False(File.Exists(Link(i, c)));
    }

    private static void NothingInstalled(Installer i, Case c)
    {
        Assert.False(Directory.Exists(c.InstallDir));
        Assert.Null(new FileInfo(Link(i, c)).LinkTarget);
    }

    // What the installers print when a registration may be left behind: check its source before --force.
    internal static string[] ForceRemoveLines(Case c) =>
    [
        "When copilot works, check where the pichuang marketplace comes from:",
        "  copilot plugin marketplace list",
        $"Only if it shows pichuang (Local: {c.InstallDir}), remove it and its plugin with:",
        "  copilot plugin marketplace remove --force pichuang",
        "If it shows another source or no pichuang marketplace, or you can't check, don't use --force."
    ];

    // The lines written to standard output. Warnings, errors, and what copilot itself writes go to standard
    // error, and where those land among the other lines differs from run to run.
    internal static string[] WithoutWarnings(RunResult r) =>
        r.Stdout.Replace("\r\n", "\n").Split('\n').Where(l => l.Length != 0).ToArray();

    internal static string RetryCommand(Installer i, Case c) => i is ShInstaller
        ? $"sh '{c.InstallerFile}' --install-dir '{c.InstallDir}'"
        : $"powershell -ExecutionPolicy Bypass -File '{c.InstallerFile}' -InstallDir '{c.InstallDir}'";

    [ScenarioFact]
    public void OfflineInstallsTheLivePluginAndAzopsWithoutDownloading()
    {
        var i = Need();
        var c = i.NewCase(release, "offline");
        var package = new OfflinePackage(i, c);
        var tools = new OfflineTools(i, c, forbidCurl: true);
        var route = "/offline-requests-" + Path.GetFileName(c.Dir);
        c.Env["AZOPS_RELEASE_BASE_URL"] = release.Server.BaseUrl + route;
        // A download configuration error can't divert an offline run to the online path.
        c.Env["AZOPS_DOWNLOAD_TIMEOUT"] = "0";
        Expect(i.Run(c), i, c, 0, "Verified the offline payload (SHA256)",
            "Installed azops 0.4.0 ({rid}) in {dir}", "Installed the azure-sre plugin for GitHub Copilot CLI, loaded from {dir}",
            "GitHub Copilot CLI (copilot): found", "Azure CLI (az): found",
            "Next steps:", "az login --tenant '<tenant-id>'", "azops whoami --subscription '<subscription-id>'");
        RunsAzops(i, c, "0.4.0");
        Assert.Equal(["version=0.4.0", $"rid={i.DefaultRid}", $"source=offline:{package.Root}"], File.ReadAllLines(Marker(c)));
        Assert.Equal($"Local: {c.InstallDir}", tools.Source);
        Assert.True(File.Exists(tools.Plugin));
        Assert.Equal(["plugin marketplace list", $"plugin marketplace add {c.InstallDir}", "plugin install azure-sre@pichuang", "plugin list"], tools.Calls);
        Assert.Equal(0, release.Server.RequestsFor(route + "/"));
        Assert.False(File.Exists(tools.CurlLog));
    }

    [ScenarioFact]
    public void OfflineReinstallsTheSameVersionAndUpgradesWithoutDuplicatingTheMarketplace()
    {
        var i = Need();
        var c = i.NewCase(release, "offline-upgrade");
        var tools = new OfflineTools(i, c);
        var original = new OfflinePackage(i, c);
        Expect(i.Run(c), i, c, 0, "Installed azops 0.4.0");
        Expect(i.Run(c, "--with-plugin", "--version", "v0.4.0"), i, c, 0, "Upgraded azops 0.4.0 -> 0.4.0",
            "Installed the azure-sre plugin for GitHub Copilot CLI, loaded from {dir}");
        RunsAzops(i, c, "0.4.0");
        Assert.Equal(["version=0.4.0", $"rid={i.DefaultRid}", $"source=offline:{original.Root}"], File.ReadAllLines(Marker(c)));
        Assert.Equal("0.4.0", File.ReadAllText(Path.Combine(c.InstallDir, "VERSION")).TrimEnd());
        Assert.Equal($"Local: {c.InstallDir}", tools.Source);
        Assert.True(File.Exists(tools.Plugin));
        Assert.Single(tools.Calls, $"plugin marketplace add {c.InstallDir}");

        _ = new OfflinePackage(i, c, "0.5.0");
        Expect(i.Run(c), i, c, 0, "Upgraded azops 0.4.0 -> 0.5.0");
        RunsAzops(i, c, "0.5.0");
        Assert.False(File.Exists(Path.Combine(c.InstallDir, OfflinePackage.Out, "only-0.4.0.txt")));
        Assert.Equal("0.5.0", MarkerVersion(c));
        Assert.Equal($"Local: {c.InstallDir}", tools.Source);
        Assert.Single(tools.Calls, $"plugin marketplace add {c.InstallDir}");
        Assert.Equal(3, tools.Calls.Count(call => call == "plugin install azure-sre@pichuang"));
    }

    [ScenarioFact]
    public void OfflineFailedSwapRestoresThePreviousVersion() => CheckOfflineSwapRollback(interrupted: false);

    [ScenarioFact(UnixOnly = true)]
    public void OfflineInterruptedUpgradeRestoresThePreviousVersion() => CheckOfflineSwapRollback(interrupted: true);

    private void CheckOfflineSwapRollback(bool interrupted)
    {
        var i = Need();
        var c = i.NewCase(release, "offline-swap");
        var tools = new OfflineTools(i, c);
        _ = new OfflinePackage(i, c);
        Expect(i.Run(c), i, c, 0, "Installed azops 0.4.0");
        var marker = File.ReadAllLines(Marker(c));
        var calls = tools.Calls;
        _ = new OfflinePackage(i, c, "0.5.0");

        (string Signal, int Exit)[] attempts = (interrupted, i) switch
        {
            (true, ShInstaller) => [("TERM", 143), ("INT", 130)],
            (true, _) => [("INT", 1)],
            _ => [("", 1)]
        };
        foreach (var (signal, exit) in attempts)
        {
            if (interrupted)
                c.Env["AZOPS_TEST_SIGNAL"] = signal;
            var r = i.RunWithFailingSwap(c);
            Expect(r, i, c, exit, "Verified the offline payload (SHA256)");
            if (interrupted)
            {
                Assert.DoesNotContain("couldn't replace", r.Output);
                Assert.DoesNotContain("Upgraded azops", r.Output);
            }
            Assert.Equal(marker, File.ReadAllLines(Marker(c)));
            Assert.Equal(calls, tools.Calls);
            Assert.Equal(["azops"], Directory.GetFileSystemEntries(Path.GetDirectoryName(c.InstallDir)!).Select(Path.GetFileName));
            RunsAzops(i, c, "0.4.0");
        }
    }

    [ScenarioFact]
    public void OfflineUninstallRemovesOnlyTheOwnedRegistrationAndFiles()
    {
        var i = Need();
        var c = i.NewCase(release, "offline-uninstall");
        var tools = new OfflineTools(i, c);
        var package = new OfflinePackage(i, c);
        Expect(i.Run(c), i, c, 0, "Installed azops 0.4.0");
        var before = tools.Calls.Length;
        Expect(i.Run(c, "--uninstall"), i, c, 0, "Removed the azure-sre plugin from GitHub Copilot CLI",
            "Removed the pichuang marketplace from GitHub Copilot CLI", "Removed {dir}");
        Assert.Equal(["plugin marketplace list", "plugin list", "plugin uninstall azure-sre@pichuang", "plugin marketplace remove pichuang"], tools.Calls[before..]);
        Assert.False(File.Exists(tools.Marketplace));
        Assert.False(File.Exists(tools.Plugin));
        Assert.True(File.Exists(package.InPayload(package.Exe)));
        NothingInstalled(i, c);

        foreach (var source in new[] { "GitHub: pichuang/azure-sre-skills", $"Local: {package.Root}" })
        {
            Expect(i.Run(c), i, c, 0, "Installed azops 0.4.0");
            File.WriteAllText(tools.Marketplace, source + "\n");
            before = tools.Calls.Length;
            Expect(i.Run(c, "--uninstall"), i, c, 0, "To remove the plugin too, run: copilot plugin uninstall azure-sre@pichuang");
            Assert.Equal(["plugin marketplace list"], tools.Calls[before..]);
            Assert.Equal(source, tools.Source);
            Assert.True(File.Exists(tools.Plugin));
            NothingInstalled(i, c);
            File.Delete(tools.Marketplace);
            File.Delete(tools.Plugin);
        }
    }

    [ScenarioFact]
    public void OfflineUninstallRefusesToTouchAnInstallWithoutAValidMarker()
    {
        var i = Need();
        var c = i.NewCase(release, "offline-unowned");
        var tools = new OfflineTools(i, c);
        _ = new OfflinePackage(i, c);
        Expect(i.Run(c), i, c, 0, "Installed azops 0.4.0");
        var calls = tools.Calls;
        var sentinel = Path.Combine(c.InstallDir, "keep.txt");
        File.WriteAllText(sentinel, "mine");
        foreach (var marker in new[] { null, "version=0.4.0\n" })
        {
            if (marker is null)
                File.Delete(Marker(c));
            else
                File.WriteAllText(Marker(c), marker);

            var r = i.Run(c, "--uninstall");
            Expect(r, i, c, 1, "azops-install: error: {dir} exists but wasn't created by this installer. Choose another {opt:install-dir} or remove it yourself.");
            Assert.Equal("mine", File.ReadAllText(sentinel));
            Assert.Equal(marker, File.Exists(Marker(c)) ? File.ReadAllText(Marker(c)) : null);
            RunsAzops(i, c, "0.4.0");
            Assert.Equal(calls, tools.Calls);
            Assert.Equal($"Local: {c.InstallDir}", tools.Source);
            Assert.True(File.Exists(tools.Plugin));
        }
    }

    [ScenarioFact]
    public void OfflineReportsMissingPrerequisitesWithoutFailing()
    {
        var i = Need();
        foreach (var (copilot, az) in new[] { (false, true), (true, false), (false, false) })
        {
            var c = i.NewCase(release, "offline-prereqs");
            var tools = new OfflineTools(i, c, copilot: copilot, az: az);
            _ = new OfflinePackage(i, c);
            var r = i.Run(c);
            Expect(r, i, c, 0, "Installed azops 0.4.0", "Next steps:",
                copilot ? "GitHub Copilot CLI (copilot): found" : "GitHub Copilot CLI (copilot): NOT FOUND. azops is installed; the plugin isn't. This installer doesn't download it.",
                az ? "Azure CLI (az): found" : "Azure CLI (az): NOT FOUND. azops and the skills need Azure CLI to sign in. This installer doesn't download it.");
            Assert.Equal(copilot, r.Has("Installed the azure-sre plugin"));
            Assert.Equal(copilot, File.Exists(tools.Marketplace));
            Assert.Equal(copilot, File.Exists(tools.Plugin));
            Assert.Equal(!copilot, r.Has("GitHub Copilot CLI (copilot): NOT FOUND"));
            Assert.Equal(!az, r.Has("Azure CLI (az): NOT FOUND"));
            RunsAzops(i, c, "0.4.0");
            if (!copilot)
            {
                Assert.Contains($"copilot plugin marketplace add '{c.InstallDir}'", r.Output);
                Assert.Contains("copilot plugin install azure-sre@pichuang", r.Output);
                var removed = i.Run(c, "--uninstall");
                Expect(removed, i, c, 0, "the local plugin registration couldn't be removed", "Removed {dir}",
                    "azops-install: warning: azops was removed, but its plugin registration in GitHub Copilot CLI wasn't.");
                Assert.Equal(ForceRemoveLines(c), WithoutWarnings(removed)[^5..]);
                NothingInstalled(i, c);
            }
        }
    }

    [ScenarioFact]
    public void OfflineKeepsAGitHubOrForeignLocalMarketplace()
    {
        var i = Need();
        foreach (var source in new[] { "GitHub: pichuang/azure-sre-skills", "Local: another marketplace" })
        {
            var c = i.NewCase(release, "offline-conflict");
            var tools = new OfflineTools(i, c);
            _ = new OfflinePackage(i, c);
            var registered = source.StartsWith("Local:", StringComparison.Ordinal) ? $"Local: {Path.Combine(c.Dir, "another marketplace")}" : source;
            File.WriteAllText(tools.Marketplace, registered + "\n");
            File.WriteAllText(tools.Plugin, "existing");
            var r = i.Run(c);
            Expect(r, i, c, 1, "azops 0.4.0 is installed in {dir}; the plugin was NOT installed from this package",
                $"a marketplace named pichuang is already registered from {registered}.", "Next steps:");
            // stderr can arrive between stdout lines when Proc captures both streams.
            Assert.Equal(["  copilot plugin uninstall azure-sre@pichuang", "  copilot plugin marketplace remove pichuang", "  " + RetryCommand(i, c)],
                r.Lines.Where(l => !l.StartsWith("azops-install: warning:", StringComparison.Ordinal))
                    .SkipWhile(l => l != "To use this package's plugin, run:").Skip(1).Take(3));
            Assert.Equal(["plugin marketplace list"], tools.Calls);
            Assert.Equal(registered, tools.Source);
            Assert.Equal("existing", File.ReadAllText(tools.Plugin));
            RunsAzops(i, c, "0.4.0");
        }
    }

    [ScenarioFact]
    public void OfflineReportsCopilotFailuresAndRequiresAnEnabledPlugin()
    {
        var i = Need();
        foreach (var command in new[] { "plugin marketplace list", "plugin marketplace add", "plugin install azure-sre@pichuang", "plugin list", "" })
        {
            var c = i.NewCase(release, "offline-cli-failure");
            _ = new OfflineTools(i, c);
            _ = new OfflinePackage(i, c);
            if (command.Length == 0)
                c.Env["AZOPS_TEST_COPILOT_STAYS_DISABLED"] = "1";
            else
                c.Env["AZOPS_TEST_COPILOT_FAIL"] = command == "plugin marketplace add" ? $"{command} {c.InstallDir}" : command;
            var r = i.Run(c);
            Expect(r, i, c, 1, "azops 0.4.0 is installed in {dir}; couldn't confirm that the azure-sre plugin was installed from this package",
                RetryCommand(i, c), "Next steps:");
            if (command.Length != 0)
                Assert.Contains("injected Copilot CLI failure", r.Output);
            Assert.DoesNotContain("Installed the azure-sre plugin", r.Output);
            RunsAzops(i, c, "0.4.0");
        }
    }

    [ScenarioFact]
    public void OfflineIncompletePackagesNeverFallBackToDownloading()
    {
        var i = Need();
        var route = "/offline-incomplete-" + Guid.NewGuid().ToString("N");
        foreach (var missing in new[] { "payload", "everything but the installer", "VERSION", "RID", OfflinePackage.Manifest, OfflinePackage.Marketplace, OfflinePackage.Plugin,
            $"{OfflinePackage.Out}/{i.ExeName}", "payload file", "invalid VERSION", "multiline VERSION", "invalid RID" })
        {
            var c = i.NewCase(release, "offline-incomplete");
            var package = new OfflinePackage(i, c);
            var tools = new OfflineTools(i, c, forbidCurl: true);
            c.Env["AZOPS_RELEASE_BASE_URL"] = release.Server.BaseUrl + route;
            switch (missing)
            {
                case "payload": Directory.Delete(package.Payload, recursive: true); break;
                case "everything but the installer":
                    // The installer copied out of its package, as when only that file is carried to the machine.
                    var alone = Directory.CreateDirectory(Path.Combine(c.Dir, "alone")).FullName;
                    File.Copy(c.InstallerFile!, Path.Combine(alone, Path.GetFileName(c.InstallerFile!)));
                    c.InstallerFile = Path.Combine(alone, Path.GetFileName(c.InstallerFile!));
                    break;
                case "payload file": Directory.Delete(package.Payload, recursive: true); File.WriteAllText(package.Payload, "not a directory"); break;
                case "invalid VERSION": package.Write("VERSION", "v0.4.0\n"); break;
                case "multiline VERSION": package.Write("VERSION", "0.4.0\n\n"); break;
                case "invalid RID": package.Write("RID", "win-x86\n"); break;
                default: File.Delete(package.InPayload(missing)); break;
            }
            Expect(i.Run(c), i, c, 4, "the offline package next to this installer is incomplete",
                "Download and extract azure-sre-offline-{rid} again. Nothing was downloaded or installed.");
            NothingInstalled(i, c);
            Assert.Empty(tools.Calls);
            Assert.False(File.Exists(tools.CurlLog));
        }
        Assert.Equal(0, release.Server.RequestsFor(route + "/"));
    }

    // What the installer is called doesn't decide where it installs from.
    [ScenarioFact]
    public void ARenamedOfflineInstallerStillInstallsFromItsPackage()
    {
        var i = Need();
        var c = i.NewCase(release, "offline-renamed");
        var package = new OfflinePackage(i, c);
        var tools = new OfflineTools(i, c, forbidCurl: true);
        var route = "/offline-renamed-" + Guid.NewGuid().ToString("N");
        c.Env["AZOPS_RELEASE_BASE_URL"] = release.Server.BaseUrl + route;
        var renamed = Path.Combine(package.Root, i is ShInstaller ? "setup" : "setup.ps1");
        File.Move(c.InstallerFile!, renamed);
        c.InstallerFile = renamed;
        Expect(i.Run(c), i, c, 0, "Verified the offline payload (SHA256)", "Installed azops 0.4.0");
        RunsAzops(i, c, "0.4.0");
        Assert.Equal(0, release.Server.RequestsFor(route + "/"));
        Assert.False(File.Exists(tools.CurlLog));
    }

    [ScenarioFact]
    public void OfflineRejectsDamagedOrUnlistedPayloadEntriesAndKeepsTheOldInstall()
    {
        var i = Need();
        foreach (var damage in new[] { "hash mismatch", "unlisted file", "unlisted directory", "link", "listed marker", "traversal", "duplicate" })
        {
            var c = i.NewCase(release, "offline-damaged");
            var tools = new OfflineTools(i, c);
            var package = new OfflinePackage(i, c, "0.5.0");
            switch (damage)
            {
                case "hash mismatch": package.Write(OfflinePackage.Plugin, "{}"); break;
                case "unlisted file": package.Write("unexpected.txt", "unlisted"); break;
                case "unlisted directory": Directory.CreateDirectory(package.InPayload("unexpected")); break;
                case "link":
                    if (OperatingSystem.IsWindows())
                    {
                        // Junctions need no elevation or Developer Mode and exercise reparse-point rejection.
                        var ps = Assert.IsType<PsInstaller>(i);
                        var link = ps.Command(c, $"New-Item -ItemType Junction -Path '{package.InPayload("linked")}' -Target '{c.Dir}'");
                        Assert.True(link.ExitCode == 0, link.ToString());
                    }
                    else
                        File.CreateSymbolicLink(package.InPayload("linked"), package.InPayload("VERSION"));
                    break;
                case "listed marker": package.Write(".azops-install", "forged"); package.WriteManifest(); break;
                case "traversal": File.AppendAllText(package.InPayload(OfflinePackage.Manifest), $"{new string('0', 64)}  ../outside\n"); break;
                case "duplicate": File.AppendAllText(package.InPayload(OfflinePackage.Manifest), File.ReadLines(package.InPayload(OfflinePackage.Manifest)).First() + "\n"); break;
            }
            var invalid = c.InstallerFile;
            Expect(i.Run(c), i, c, 5, BadManifest);
            NothingInstalled(i, c);
            Assert.Empty(tools.Calls);

            var old = new OfflinePackage(i, c);
            Expect(i.Run(c), i, c, 0, "Installed azops 0.4.0");
            var calls = tools.Calls;
            c.InstallerFile = invalid;
            Expect(i.Run(c), i, c, 5, BadManifest);
            RunsAzops(i, c, "0.4.0");
            Assert.Equal(["version=0.4.0", $"rid={i.DefaultRid}", $"source=offline:{old.Root}"], File.ReadAllLines(Marker(c)));
            Assert.Equal(calls, tools.Calls);
            Assert.Empty(Directory.GetFileSystemEntries(Path.GetDirectoryName(c.InstallDir)!, ".azops-*"));
        }
    }

    [ScenarioFact]
    public void OfflineChecksThePackageRidAndRequestedVersion()
    {
        var i = Need();
        var c = i.NewCase(release, "offline-rid");
        var otherRid = i is PsInstaller ? "win-arm64" : "osx-x64";
        _ = new OfflinePackage(i, c, rid: otherRid);
        Expect(i.Run(c), i, c, 3, $"this offline package is for {otherRid}, but this machine is {{rid}}. Download azure-sre-offline-{{rid}}.");
        NothingInstalled(i, c);

        c = i.NewCase(release, "offline-version");
        _ = new OfflinePackage(i, c);
        Expect(i.Run(c, "--version", "0.5.0"), i, c, 2, "requested {opt:version} 0.5.0, but this offline package contains 0.4.0.");
        c.Env["AZOPS_VERSION"] = "v0.5.0";
        Expect(i.Run(c), i, c, 2, "requested {opt:version} v0.5.0, but this offline package contains 0.4.0.");
        NothingInstalled(i, c);
    }

    [ScenarioFact]
    public void OnlineToOfflineReplacesAzopsButDoesNotTakeOverGitHub()
    {
        var i = Need();
        bool[] flags = [false, true];
        foreach (var onlineWithPlugin in flags)
        foreach (var offlineWithPlugin in flags)
        {
            var c = i.NewCase(release, "online-to-offline");
            var tools = new OfflineTools(i, c);
            Expect(i.Run(c, onlineWithPlugin ? ["--with-plugin"] : []), i, c, 0, "Installed azops 0.5.0");
            var before = tools.Calls.Length;
            _ = new OfflinePackage(i, c, "0.6.0");
            Expect(i.Run(c, offlineWithPlugin ? ["--with-plugin"] : []), i, c, onlineWithPlugin ? 1 : 0, "Upgraded azops 0.5.0 -> 0.6.0",
                onlineWithPlugin ? "plugin was NOT installed from this package" : "Installed the azure-sre plugin");
            string[] offlineCalls = onlineWithPlugin
                ? ["plugin marketplace list"]
                : ["plugin marketplace list", $"plugin marketplace add {c.InstallDir}", "plugin install azure-sre@pichuang", "plugin list"];
            Assert.Equal(offlineCalls, tools.Calls[before..]);
            Assert.False(File.Exists(InstalledExe(i, c)));
            Assert.Equal(onlineWithPlugin ? "GitHub: pichuang/azure-sre-skills" : $"Local: {c.InstallDir}", tools.Source);
            Assert.True(File.Exists(tools.Plugin));
            RunsAzops(i, c, "0.6.0");
        }
    }

    [ScenarioFact]
    public void OfflineToOnlineRemovesTheLocalRegistrationBeforeAnyOnlinePluginInstall()
    {
        var i = Need();
        bool[] flags = [false, true];
        foreach (var offlineWithPlugin in flags)
        foreach (var onlineWithPlugin in flags)
        {
            var c = i.NewCase(release, "offline-to-online");
            var tools = new OfflineTools(i, c);
            _ = new OfflinePackage(i, c);
            Expect(i.Run(c, offlineWithPlugin ? ["--with-plugin"] : []), i, c, 0, "Installed azops 0.4.0");
            var before = tools.Calls.Length;
            c.InstallerFile = null;
            Expect(i.Run(c, onlineWithPlugin ? ["--with-plugin"] : []), i, c, 0, "Upgraded azops 0.4.0 -> 0.5.0",
                "Removed the azure-sre plugin from GitHub Copilot CLI", "Removed the pichuang marketplace from GitHub Copilot CLI");
            var calls = tools.Calls[before..];
            Assert.Equal(["plugin marketplace list", "plugin list", "plugin uninstall azure-sre@pichuang", "plugin marketplace remove pichuang"], calls[..4]);
            if (onlineWithPlugin)
            {
                Assert.Equal(["plugin list", "plugin marketplace list", "plugin marketplace add pichuang/azure-sre-skills", "plugin install azure-sre@pichuang"], calls[4..]);
                Assert.Equal("GitHub: pichuang/azure-sre-skills", tools.Source);
            }
            else
            {
                Assert.Equal(4, calls.Length);
                Assert.False(File.Exists(tools.Marketplace));
            }
            Assert.Equal(onlineWithPlugin, File.Exists(tools.Plugin));
            CheckOnlineLayout(i, c);
        }
    }

    // Without copilot the switch goes ahead and the registration stays. The last thing printed says so, with
    // the check to make before --force.
    [ScenarioFact]
    public void OfflineToOnlineWithoutCopilotEndsByListingTheRegistrationThatIsLeft()
    {
        var i = Need();
        foreach (var withPlugin in new[] { false, true })
        {
            var c = i.NewCase(release, "offline-to-online-no-copilot");
            var tools = new OfflineTools(i, c);
            _ = new OfflinePackage(i, c);
            Expect(i.Run(c), i, c, 0, "Installed azops 0.4.0", "Installed the azure-sre plugin");
            var calls = tools.Calls;
            tools.HideCopilot();
            c.InstallerFile = null;
            var r = i.Run(c, withPlugin ? ["--with-plugin"] : []);
            Expect(r, i, c, 0, "Upgraded azops 0.4.0 -> 0.5.0", "Next steps:",
                "azops-install: warning: GitHub Copilot CLI (copilot) isn't on PATH, so the local plugin registration couldn't be removed",
                "azops-install: warning: the plugin registration of the offline install that was replaced is still in GitHub Copilot CLI.");
            Assert.Equal(ForceRemoveLines(c), WithoutWarnings(r)[^5..]);
            Assert.DoesNotContain(r.Lines, l => l.StartsWith("  copilot plugin uninstall ", StringComparison.Ordinal));
            Assert.DoesNotContain("Removed the", r.Output);
            Assert.Equal(calls, tools.Calls);
            Assert.Equal($"Local: {c.InstallDir}", tools.Source);
            Assert.True(File.Exists(tools.Plugin));
            CheckOnlineLayout(i, c);
        }
    }

    [ScenarioFact]
    public void OfflineToOnlineKeepsTheOfflineInstallWhenPluginCleanupFails()
    {
        var i = Need();
        var c = i.NewCase(release, "offline-cleanup-failure");
        var tools = new OfflineTools(i, c);
        _ = new OfflinePackage(i, c);
        Expect(i.Run(c), i, c, 0, "Installed azops 0.4.0");
        var before = tools.Calls.Length;
        var marker = File.ReadAllLines(Marker(c));

        c.InstallerFile = null;
        c.Env["AZOPS_TEST_COPILOT_FAIL"] = "plugin uninstall azure-sre@pichuang";
        var r = i.Run(c, "--with-plugin");
        Expect(r, i, c, 1, "couldn't remove the local plugin registration, so the offline install in {dir} wasn't replaced. Fix copilot and run this again, or remove the offline install first with {opt:uninstall}.",
            "The offline install is still in {dir}, but its plugin registration in GitHub Copilot CLI may be gone. To register it again, run:");
        // No command that removes by name is offered when copilot couldn't say where the marketplace comes from.
        Assert.DoesNotContain("marketplace remove", r.Output);
        Assert.Equal(marker, File.ReadAllLines(Marker(c)));
        RunsAzops(i, c, "0.4.0");
        Assert.Equal(["plugin marketplace list", "plugin list", "plugin uninstall azure-sre@pichuang"], tools.Calls[before..]);
        Assert.Equal($"Local: {c.InstallDir}", tools.Source);
        Assert.True(File.Exists(tools.Plugin));
        Assert.Empty(Directory.GetFileSystemEntries(Path.GetDirectoryName(c.InstallDir)!, ".azops-*"));
    }

    private static void CheckOnlineLayout(Installer i, Case c)
    {
        Assert.Equal("0.5.0", MarkerVersion(c));
        Assert.False(File.Exists(OfflineExe(i, c)));
        Assert.True(File.Exists(InstalledExe(i, c)));
        if (i is ShInstaller)
            Assert.Equal(InstalledExe(i, c), new FileInfo(Link(i, c)).LinkTarget);
    }

    [ScenarioFact(WindowsOnly = true)]
    public void WindowsClearsZoneIdentifierOnlyFromTheInstalledPayload()
    {
        var i = Assert.IsType<PsInstaller>(Need());
        var c = i.NewCase(release, "offline-zone");
        var package = new OfflinePackage(i, c);
        _ = new OfflineTools(i, c);
        var exe = package.InPayload(package.Exe);
        File.WriteAllText(exe + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n");
        bool IsMarked(string path)
        {
            var result = i.Command(c, $"if (Get-Item -LiteralPath '{path}' -Stream Zone.Identifier -ErrorAction SilentlyContinue) {{ 'marked' }}");
            Assert.True(result.ExitCode == 0, result.ToString());
            return result.Lines.Contains("marked");
        }
        Assert.True(IsMarked(exe));
        Expect(i.Run(c), i, c, 0, "Installed azops 0.4.0");
        Assert.False(IsMarked(OfflineExe(i, c)));
        Assert.True(IsMarked(exe));
    }
}

[Installer("sh")] public class ShOffline() : OfflineScenarios("sh");
[Installer("pwsh")] public class PwshOffline() : OfflineScenarios("pwsh");
[Installer("powershell")] public class WindowsPowerShellOffline() : OfflineScenarios("powershell");

public class ShOfflineTests
{
    [NeedsFact("sh", "macOS", "xattr")]
    public void MacClearsQuarantineOnlyFromTheInstalledPayload()
    {
        var i = Installer.Need("sh");
        var c = i.NewCase(ReleaseFixture.Shared, "offline-quarantine");
        var package = new OfflinePackage(i, c);
        _ = new OfflineTools(i, c);
        var exe = package.InPayload(package.Exe);
        const string attribute = "com.apple.quarantine";
        const string quarantine = "0081;00000000;test;";
        var xattr = Tools.Find("xattr")!;
        foreach (var path in new[] { package.Payload, exe })
            Assert.Equal(0, Proc.Run(xattr, ["-w", attribute, quarantine, path]).ExitCode);
        var r = i.Run(c);
        Assert.True(r.ExitCode == 0, r.ToString());
        Assert.NotEqual(0, Proc.Run(xattr, ["-p", attribute, Path.Combine(c.InstallDir, package.Exe)]).ExitCode);
        foreach (var path in new[] { package.Payload, exe })
            Assert.Equal(quarantine, Proc.Run(xattr, ["-p", attribute, path]).Output.Trim());
    }
}
