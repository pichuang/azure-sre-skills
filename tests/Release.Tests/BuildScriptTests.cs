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
    }
}
