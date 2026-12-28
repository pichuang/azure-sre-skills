using System.Formats.Tar;
using System.IO.Compression;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Release.Tests;

public abstract class RealOfflinePackageScenarios(string installer)
{
    [ScenarioFact(RealOfflinePackage = true)]
    public async Task OfflinePackageInstallsWithTheNetworkBlocked()
    {
        if (OperatingSystem.IsMacOS())
        {
            // VSTest itself needs a loopback socket. Sandbox the process running the install scenario, not VSTest.
            var dotnet = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? Tools.Find("dotnet") ?? "dotnet";
            var result = Proc.Run("/usr/bin/sandbox-exec",
                ["-p", "(version 1)(allow default)(deny network*)", dotnet, "exec", typeof(RealOfflinePackageScenarios).Assembly.Location, "--offline-scenario", installer],
                new Dictionary<string, string?> { ["DOTNET_EnableDiagnostics"] = "0" }, timeoutSeconds: 240);
            Assert.True(result.ExitCode == 0, result.ToString());
        }
        else
            await CheckInstall(installer);
    }

    internal static async Task CheckInstall(string shell)
    {
        var i = Installer.Need(shell);
        Assert.True(Tools.Find("copilot") is not null, "The real offline package test needs copilot on PATH.");
        var dist = Environment.GetEnvironmentVariable("AZOPS_TEST_OFFLINE_DIR")!;
        Assert.True(Path.IsPathFullyQualified(dist) && Directory.Exists(dist), "AZOPS_TEST_OFFLINE_DIR must be an existing absolute path.");
        var version = Environment.GetEnvironmentVariable("AZOPS_TEST_RELEASE_VERSION")!.TrimStart('v');
        var rid = RuntimeInformation.RuntimeIdentifier;
        var asset = Path.Combine(dist, AzOpsPackager.AssetName(rid, offline: true));

        var baseDir = Environment.GetEnvironmentVariable("AZOPS_TEST_OFFLINE_WORK_DIR");
        var work = baseDir is null ? Directory.CreateTempSubdirectory("azops-real-offline-") : new DirectoryInfo(Path.Combine(baseDir, shell));
        if (baseDir is not null)
        {
            Assert.True(Path.IsPathFullyQualified(baseDir) && !work.Exists, "The firewall test needs a fresh absolute work path per shell.");
            work.Create();
        }
        var dir = ReleaseFixture.PhysicalPath(work);
        var home = Directory.CreateDirectory(Path.Combine(dir, "home")).FullName;
        var c = new Case
        {
            Dir = home,
            InstallDir = Path.Combine(dir, "installed"),
            CommandDir = Path.Combine(home, ".local", "bin")
        };
        foreach (var key in new[] { "HOME", "USERPROFILE" })
            c.Env[key] = home;
        foreach (var (key, folder) in new[]
        {
            ("LOCALAPPDATA", "local-appdata"), ("APPDATA", "appdata"), ("COPILOT_HOME", "copilot-home"),
            ("COPILOT_CACHE_HOME", "copilot-cache"), ("AZURE_CONFIG_DIR", "azure"), ("TMPDIR", "tmp"), ("TEMP", "tmp"), ("TMP", "tmp")
        })
            c.Env[key] = Directory.CreateDirectory(Path.Combine(dir, folder)).FullName;
        foreach (var key in new[] { "GH_TOKEN", "GITHUB_TOKEN", "COPILOT_GITHUB_TOKEN", "AZOPS_VERSION", "AZOPS_INSTALL_DIR", "AZOPS_INSTALL_OS", "AZOPS_INSTALL_ARCH", "AZOPS_INSTALL_LIBC" })
            c.Env[key] = null;
        c.Env["PATH"] = Environment.GetEnvironmentVariable("PATH");
        c.Env["NO_COLOR"] = "1";
        c.Env["SHELL"] = "/bin/sh";

        Exception? failure = null;
        try
        {
            await AssertTestProcessIsOffline();
            var control = i switch
            {
                ShInstaller sh => sh.Shell(c, """
                    curl --noproxy '*' --connect-timeout 5 --max-time 8 -sS -o /dev/null https://github.com/
                    case "$?" in 6|7|28) exit 10 ;; 0) exit 0 ;; *) exit 11 ;; esac
                    """),
                PsInstaller ps => ps.Command(c, """
                    $ErrorActionPreference = 'Stop'
                    $tcp = [Net.Sockets.TcpClient]::new()
                    try {
                        $connect = $tcp.ConnectAsync('github.com', 443)
                        if (-not ([IAsyncResult]$connect).AsyncWaitHandle.WaitOne(5000)) { exit 10 }
                        if ($connect.IsFaulted -and $connect.Exception.GetBaseException() -is [Net.Sockets.SocketException]) { exit 10 }
                        $connect.GetAwaiter().GetResult()
                        exit 0
                    } finally { $tcp.Dispose() }
                    """),
                _ => throw new PlatformNotSupportedException(shell)
            };
            Assert.True(control.ExitCode == 10, control.ExitCode == 0
                ? $"The {shell} control could reach github.com:443: the network isn't blocked."
                : $"The {shell} network control failed to run correctly: {control}");

            Assert.Equal($"{AzOpsPackager.Sha256(asset)}  {Path.GetFileName(asset)}\n", File.ReadAllText(asset + ".sha256"));
            string Extract(string copy)
            {
                var dest = Directory.CreateDirectory(Path.Combine(dir, copy)).FullName;
                if (OperatingSystem.IsWindows())
                    ZipFile.ExtractToDirectory(asset, dest);
                else
                {
                    using var gzip = new GZipStream(File.OpenRead(asset), CompressionMode.Decompress);
                    TarFile.ExtractToDirectory(gzip, dest, overwriteFiles: false);
                }
                return Path.Combine(dest, $"azure-sre-offline-{rid}");
            }

            void RunInstaller(string args = "")
            {
                string[] options = args.Length == 0 ? ["--install-dir", c.InstallDir] : ["--install-dir", c.InstallDir, args];
                var run = i.Run(c, options);
                Assert.True(run.ExitCode == 0, run.ToString());
            }

            string[] Copilot(string command)
            {
                var run = i switch
                {
                    ShInstaller sh => sh.Shell(c, "copilot " + command),
                    PsInstaller ps => ps.Command(c, "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); & copilot " + command + "; exit $LASTEXITCODE"),
                    _ => throw new PlatformNotSupportedException(shell)
                };
                Assert.True(run.ExitCode == 0, run.ToString());
                return run.Lines;
            }

            void CheckInstalled(string expectedVersion)
            {
                var exe = Path.Combine(c.InstallDir, OfflinePackage.Out, i.ExeName);
                var help = Proc.Run(exe, ["--help"], c.Env, workDir: home);
                Assert.True(help.ExitCode == 0 && help.Lines[0] == "Usage: azops <command> [options]", help.ToString());
                var capability = Proc.Run(exe, ["preview-capability"], c.Env, workDir: home);
                Assert.True(capability.ExitCode == 0, capability.ToString());
                Assert.Equal("azure-sre-preview-7\n", capability.Output.ReplaceLineEndings("\n"));
                Assert.Equal(expectedVersion + "\n", File.ReadAllText(Path.Combine(c.InstallDir, "VERSION")));
                Assert.Contains(Copilot("plugin list"), line => line.Trim() == $"• azure-sre@pichuang (v{expectedVersion}) (enabled)");
                Assert.Contains(Copilot("plugin marketplace list"), line => line.Trim() == $"• pichuang (Local: {c.InstallDir})");
                var skills = string.Join('\n', Copilot("skill list"));
                var names = Directory.GetDirectories(Repo.Path(".github", "plugins", "azure-sre", "skills")).Select(Path.GetFileName).ToArray();
                Assert.Equal(10, names.Length);
                foreach (var name in names)
                    Assert.Matches($@"(?<![\w-]){Regex.Escape(name!)}(?![\w-])", skills);
                if (i is ShInstaller)
                    Assert.Equal(exe, new FileInfo(Path.Combine(c.CommandDir, "azops")).LinkTarget);
            }

            c.InstallerFile = Path.Combine(Extract("original"), Path.GetFileName(i.Script));
            RunInstaller();
            CheckInstalled(version);
            RunInstaller();
            CheckInstalled(version);

            var current = Version.Parse(version.Split('-', '+')[0]);
            var next = new Version(current.Major, current.Minor, checked(current.Build + 1)).ToString();
            var upgraded = Extract("upgrade");
            RewriteVersion(Path.Combine(upgraded, "payload"), next);
            c.InstallerFile = Path.Combine(upgraded, Path.GetFileName(i.Script));
            RunInstaller();
            CheckInstalled(next);

            RunInstaller("--uninstall");
            Assert.DoesNotContain(Copilot("plugin list"), line => line.Contains("azure-sre@pichuang", StringComparison.Ordinal));
            Assert.DoesNotContain(Copilot("plugin marketplace list"), line => line.Contains("pichuang", StringComparison.Ordinal));
            Assert.Null(new FileInfo(Path.Combine(c.CommandDir, "azops")).LinkTarget);
            Assert.False(Directory.Exists(c.InstallDir));
        }
        catch (Exception ex) { failure = ex; }
        TestFolders.DeleteAfter(failure, work.FullName);
    }

    private static async Task AssertTestProcessIsOffline()
    {
        using var tcp = new TcpClient();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try { await tcp.ConnectAsync("github.com", 443, timeout.Token); }
        catch (SocketException) { return; }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested) { return; }
        Assert.Fail("The test process could reach github.com:443: the network isn't blocked.");
    }

    private static void RewriteVersion(string payload, string version)
    {
        foreach (var name in new[] { "VERSION", OfflinePackage.Out + "/VERSION" })
            File.WriteAllText(Path.Combine(payload, name), version + "\n");
        foreach (var name in new[] { OfflinePackage.Plugin, OfflinePackage.Marketplace })
        {
            var path = Path.Combine(payload, name);
            var root = JsonNode.Parse(File.ReadAllText(path))!;
            var plugin = name == OfflinePackage.Plugin ? root : root["plugins"]!.AsArray().Single(p => p!["name"]!.GetValue<string>() == "azure-sre")!;
            plugin["version"] = version;
            File.WriteAllText(path, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n");
        }
        OfflinePackage.WriteManifest(payload);
    }
}

[Installer("sh")] public class ShRealOfflinePackage() : RealOfflinePackageScenarios("sh");
[Installer("pwsh")] public class PwshRealOfflinePackage() : RealOfflinePackageScenarios("pwsh");
[Installer("powershell")] public class WindowsPowerShellRealOfflinePackage() : RealOfflinePackageScenarios("powershell");

internal static class OfflineScenarioProgram
{
    public static async Task<int> Main(string[] args)
    {
        if (args is not ["--offline-scenario", "sh"] || !OperatingSystem.IsMacOS() ||
            Requirements.Missing([Requirements.RealOfflinePackage]) is not null)
        {
            Console.Error.WriteLine("Run the offline package scenario with dotnet test.");
            return 2;
        }
        await RealOfflinePackageScenarios.CheckInstall("sh");
        return 0;
    }
}
