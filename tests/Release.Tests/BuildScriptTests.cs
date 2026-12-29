namespace Release.Tests;

public class BuildScriptTests
{
    private static readonly string Dir = Repo.Path(".github", "plugins", "azure-sre", "tools", "azops");

    // A PATH with only what build.sh itself needs, plus an optional fake pwsh that prints its arguments.
    private static RunResult RunBuildSh(bool withPwsh, params string[] args)
    {
        if (Tools.Sh is null || OperatingSystem.IsWindows())
            throw new InvalidOperationException("AZOPS_TEST_REQUIRE lists sh, but it isn't on this machine");
        var bin = Directory.CreateTempSubdirectory("azops-build-sh-").FullName;
        foreach (var tool in new[] { "dirname", "cat" })
            File.CreateSymbolicLink(Path.Combine(bin, tool), Tools.Find(tool)!);
        if (withPwsh)
        {
            var pwsh = Path.Combine(bin, "pwsh");
            File.WriteAllText(pwsh, "#!/bin/sh\nprintf '<%s>' \"$@\"\n");
            File.SetUnixFileMode(pwsh, (UnixFileMode)0b111_101_101);
        }
        return Proc.Run(Tools.Sh, [Path.Combine(Dir, "build.sh"), .. args], new Dictionary<string, string?> { ["PATH"] = bin }, clearEnv: true);
    }

    [NeedsFact("sh")]
    public void BuildShForwardsItsOptionsToBuildPs1()
    {
        var r = RunBuildSh(withPwsh: true, "-Rid", "linux-arm64", "-Output", "my out", "-SkipTests");
        Assert.Equal(0, r.ExitCode);
        Assert.Equal($"<-NoProfile><-File><{Path.Combine(Dir, "build.ps1")}><-Rid><linux-arm64><-Output><my out><-SkipTests>", r.Output.Trim());
    }

    [NeedsFact("sh")]
    public void BuildShExplainsWhatToRunWithoutPwsh()
    {
        var r = RunBuildSh(withPwsh: false);
        Assert.Equal(2, r.ExitCode);
        Assert.Contains("build.sh runs build.ps1 with PowerShell 7 (pwsh)", r.Output);
        Assert.Contains($"dotnet publish \"{Path.Combine(Dir, "AzOps.csproj")}\" -c Release", r.Output);
    }

    [NeedsFact("pwsh")]
    public void BuildPs1RejectsUnsupportedRids()
    {
        if (Tools.Pwsh is null)
            throw new InvalidOperationException("AZOPS_TEST_REQUIRE lists pwsh, but it isn't on this machine");
        var r = Proc.Run(Tools.Pwsh, ["-NoProfile", "-File", Path.Combine(Dir, "build.ps1"), "-Rid", "linux-musl-x64", "-SkipTests"]);
        Assert.NotEqual(0, r.ExitCode);
        Assert.Contains("linux-musl-x64", r.Output);
    }

    [NeedsFact("pwsh")]
    public void BuildPs1RequiresDotnet10()
    {
        if (Tools.Pwsh is null)
            throw new InvalidOperationException("AZOPS_TEST_REQUIRE lists pwsh, but it isn't on this machine");
        var fake = Directory.CreateTempSubdirectory("azops-fake-dotnet-").FullName;
        var script = Path.Combine(fake, OperatingSystem.IsWindows() ? "dotnet.cmd" : "dotnet");
        File.WriteAllText(script, OperatingSystem.IsWindows() ? "@echo 9.0.100\r\n" : "#!/bin/sh\necho 9.0.100\n");
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(script, (UnixFileMode)0b111_101_101);
        var r = Proc.Run(Tools.Pwsh, ["-NoProfile", "-File", Path.Combine(Dir, "build.ps1"), "-SkipTests"],
            new Dictionary<string, string?> { ["DOTNET"] = script });
        Assert.Equal(2, r.ExitCode);
        Assert.Contains("azops requires the .NET 10 SDK", r.Output);
        // The message also says how to fix it.
        Assert.Contains("put its folder first on PATH", r.Output);
        Assert.Contains("dotnet --list-sdks", r.Output);
    }

    // A runner or a laptop can have a newer SDK next to .NET 10. dotnet then uses the newest one unless a global.json
    // above the current directory says otherwise, and build.ps1 refuses any SDK that isn't 10.
    [Fact]
    public void TheRepositoryPinsTheNet10Sdk()
    {
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(Repo.Path("global.json")));
        var sdk = doc.RootElement.GetProperty("sdk");
        Assert.StartsWith("10.0.", sdk.GetProperty("version").GetString());
        Assert.Equal("latestFeature", sdk.GetProperty("rollForward").GetString());
    }

    // A Release build maps the project folder away, also when the folder's name has the two characters that PathMap
    // itself uses. The copy is built from a folder with a comma, an equals sign, and a space.
    [Fact]
    public void AReleaseBuildNamesNoBuildFolderEvenFromAFolderWithACommaAndAnEqualsSign()
    {
        var dotnet = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } host ? host : Tools.Find("dotnet")
            ?? throw new InvalidOperationException("dotnet isn't on PATH");
        var outer = Directory.CreateTempSubdirectory("azops-pathmap-").FullName;
        try
        {
            var copy = Directory.CreateDirectory(Path.Combine(outer, "a,b=c d", "azops")).FullName;
            File.Copy(Repo.Path("global.json"), Path.Combine(outer, "global.json"));
            foreach (var file in Directory.GetFiles(Dir).Where(f => Path.GetExtension(f) is ".cs" or ".csproj" or ".ps1"))
                File.Copy(file, Path.Combine(copy, Path.GetFileName(file)));
            Directory.CreateDirectory(Path.Combine(copy, "Kql"));
            foreach (var file in Directory.GetFiles(Path.Combine(Dir, "Kql")))
                File.Copy(file, Path.Combine(copy, "Kql", Path.GetFileName(file)));

            var r = Proc.Run(dotnet, ["build", "AzOps.csproj", "-c", "Release", "--nologo"], workDir: copy, timeoutSeconds: 300);
            Assert.True(r.ExitCode == 0, r.ToString());
            var built = File.ReadAllBytes(Path.Combine(copy, "bin", "Release", "net10.0", "azops.dll"));
            Assert.True(built.AsSpan().IndexOf("/_/azops/"u8) >= 0, "the build records its symbols under /_/azops");
            foreach (var encoding in new[] { System.Text.Encoding.UTF8, System.Text.Encoding.Unicode })
                Assert.True(built.AsSpan().IndexOf(encoding.GetBytes("a,b=c d")) < 0, "the build names its own folder");
        }
        finally
        {
            try { Directory.Delete(outer, recursive: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    // A fake SDK in <outer>/sdk that answers --version and --list-runtimes as .NET 10 does and writes one line for
    // each call, "<current directory>|<arguments>", to <outer>/calls.log. FAKE_EXIT is the exit code of publish.
    private static (string Outer, string RelativeSdk, Dictionary<string, string?> Env) FakeSdk(string exit = "0")
    {
        var outer = Directory.CreateTempSubdirectory("azops-build-outer-").FullName;
        var root = Directory.CreateDirectory(Path.Combine(outer, "sdk")).FullName;
        Directory.CreateDirectory(Path.Combine(root, "shared", "Microsoft.NETCore.App"));
        string relative;
        if (OperatingSystem.IsWindows())
        {
            File.WriteAllText(Path.Combine(root, "dotnet.cmd"),
                "@echo off\r\n>>\"%FAKE_LOG%\" echo %CD%^|%*\r\n" +
                "if \"%~1\"==\"--version\" echo 10.0.100\r\n" +
                "if \"%~1\"==\"--list-runtimes\" echo Microsoft.NETCore.App 10.0.0 [%FAKE_ROOT%\\shared\\Microsoft.NETCore.App]\r\n" +
                "if \"%~1\"==\"publish\" exit /b %FAKE_EXIT%\r\nexit /b 0\r\n");
            relative = @".\sdk\dotnet.cmd";
        }
        else
        {
            var script = Path.Combine(root, "dotnet");
            File.WriteAllText(script, "#!/bin/sh\nprintf '%s|%s\\n' \"$(pwd -P)\" \"$*\" >> \"$FAKE_LOG\"\ncase \"$1\" in\n" +
                "  --version) echo 10.0.100 ;;\n  --list-runtimes) echo \"Microsoft.NETCore.App 10.0.0 [$FAKE_ROOT/shared/Microsoft.NETCore.App]\" ;;\n" +
                "  publish) exit \"$FAKE_EXIT\" ;;\nesac\nexit 0\n");
            File.SetUnixFileMode(script, (UnixFileMode)0b111_101_101);
            relative = "./sdk/dotnet";
        }
        return (outer, relative, new Dictionary<string, string?>
        {
            ["DOTNET"] = relative, ["FAKE_LOG"] = Path.Combine(outer, "calls.log"), ["FAKE_ROOT"] = root, ["FAKE_EXIT"] = exit
        });
    }

    // The same folder under two names is one folder: macOS reaches its temporary folder through a link.
    private static string Real(string path) =>
        (Directory.ResolveLinkTarget(path, returnFinalTarget: true)?.FullName ?? Path.GetFullPath(path)).TrimEnd(Path.DirectorySeparatorChar);

    private static string RealTree(string path)
    {
        // Resolve links in every existing part of the path; the output folder itself need not exist.
        var full = Path.GetFullPath(path);
        var root = Path.GetPathRoot(full)!;
        var current = root;
        foreach (var part in full[root.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            if (Directory.Exists(current) && new DirectoryInfo(current).LinkTarget is not null)
                current = Real(current);
        }
        return current;
    }

    [NeedsFact("pwsh")]
    public void BuildPs1CalledFromAnotherFolderRunsEveryStepInItsOwnFolder()
    {
        if (Tools.Pwsh is null)
            throw new InvalidOperationException("AZOPS_TEST_REQUIRE lists pwsh, but it isn't on this machine");
        // Called from a folder outside the repository, with DOTNET and -Output both relative to that folder, and a
        // space in the output path.
        var (outer, _, env) = FakeSdk();
        var relativeOutput = Path.Combine("my out", "dist");
        var r = Proc.Run(Tools.Pwsh, ["-NoProfile", "-File", Path.Combine(Dir, "build.ps1"), "-Output", relativeOutput], env, workDir: outer);
        Assert.True(r.ExitCode == 0, r.ToString());
        var calls = File.ReadAllLines(Path.Combine(outer, "calls.log")).Select(l => l.Split('|', 2)).ToArray();
        Assert.Equal(["--version", "--list-runtimes", "test", "publish"], calls.Select(c => c[1].Split(' ')[0]));
        // The repository's global.json is found from the script's folder, so that is where every call must run.
        Assert.All(calls, c => Assert.Equal(RealTree(Dir), RealTree(c[0].Trim()), ignoreCase: OperatingSystem.IsWindows()));
        // The output folder is the caller's, not the script's.
        var publish = calls[3][1];
        var at = publish.IndexOf(" -o ", StringComparison.Ordinal);
        Assert.True(at > 0, publish);
        // The same folder can be spelled in more than one way (a link on macOS, a short name on Windows), so compare
        // the folders themselves: a file written through one name is read through the other.
        var reported = publish[(at + 4)..].Trim().Trim('"');
        Assert.True(Path.IsPathFullyQualified(reported), publish);
        Assert.False(Directory.Exists(Path.Combine(outer, "my out")), "the fake SDK writes nothing");
        // The test writes only inside its own folder, and reads through the path the script reported.
        var marker = Guid.NewGuid().ToString("N");
        File.WriteAllText(Path.Combine(Directory.CreateDirectory(Path.Combine(outer, relativeOutput)).FullName, marker), "here");
        Assert.True(File.Exists(Path.Combine(reported, marker)), publish);
    }

    [NeedsFact("pwsh")]
    public void BuildPs1ReportsAFailedSdkStepAndADotnetPathThatDoesNotExist()
    {
        if (Tools.Pwsh is null)
            throw new InvalidOperationException("AZOPS_TEST_REQUIRE lists pwsh, but it isn't on this machine");
        var (outer, relative, env) = FakeSdk(exit: "17");
        var failed = Proc.Run(Tools.Pwsh, ["-NoProfile", "-File", Path.Combine(Dir, "build.ps1"), "-SkipTests", "-Output", "out"], env, workDir: outer);
        Assert.Equal(1, failed.ExitCode);
        Assert.Contains("failed with exit code 17", failed.Output);
        // A path that names no file is refused before anything runs; a bare name would be looked up on PATH instead.
        env["DOTNET"] = relative.Replace("sdk", "no-such-folder");
        File.Delete(env["FAKE_LOG"]!);
        var missing = Proc.Run(Tools.Pwsh, ["-NoProfile", "-File", Path.Combine(Dir, "build.ps1"), "-SkipTests"], env, workDir: outer);
        Assert.Equal(2, missing.ExitCode);
        Assert.Contains("no such file exists", missing.Output);
        Assert.Contains("no-such-folder", missing.Output);
        Assert.False(File.Exists(env["FAKE_LOG"]));
    }
}
