using System.Diagnostics;
using System.Text;

namespace AzOps.Tests;

public class PlatformTests
{
    private const string Id = "12345678-1234-1234-1234-123456789abc";

    [Fact]
    public void WindowsResolvesAzCmdFromPath()
    {
        var files = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"C:\Program Files\Azure CLI\wbin\az.cmd" };
        var resolved = Platform.ResolveExecutable("az", windows: true,
            path: @"C:\Windows\System32;""C:\Program Files\Azure CLI\wbin\""", pathExt: ".COM;.EXE;.BAT;.CMD", files.Contains);
        Assert.Equal(@"C:\Program Files\Azure CLI\wbin\az.cmd", resolved);
    }

    [Fact]
    public void WindowsPrefersPathOrderAndPathExtOrder()
    {
        var files = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"C:\a\az.cmd", @"C:\a\az.exe", @"C:\b\az.exe" };
        Assert.Equal(@"C:\a\az.exe", Platform.ResolveExecutable("az", true, @"C:\a;C:\b", ".EXE;.CMD", files.Contains));
        Assert.Equal(@"C:\a\az.exe", Platform.ResolveExecutable("az", true, @"C:\a\;C:\b", null, files.Contains));
    }

    [Theory]
    [InlineData(false, "az")]
    [InlineData(true, "az.exe")]
    [InlineData(true, @"C:\tools\az")]
    public void KeepsNamesThatNeedNoLookup(bool windows, string name) =>
        Assert.Equal(name, Platform.ResolveExecutable(name, windows, @"C:\a", null, _ => true));

    [Fact]
    public void MissingExecutableFallsBackToBareName() =>
        Assert.Equal("az", Platform.ResolveExecutable("az", true, @"C:\a;;C:\b", null, _ => false));

    // CreateProcess runs a .cmd file when it gets the full path. Only the Windows CI job can check that;
    // on other platforms this test passes without running.
    [Fact]
    public async Task WindowsStartsTheResolvedCmdFileWithItsArguments()
    {
        if (!OperatingSystem.IsWindows())
            return;
        var dir = Directory.CreateTempSubdirectory("azops-cmd-").FullName;
        try
        {
            File.WriteAllText(Path.Combine(dir, "fakeaz.cmd"), "@echo off\r\necho %1 %2 %3 %4\r\n");
            var exe = Platform.ResolveExecutable("fakeaz", true, dir, Environment.GetEnvironmentVariable("PATHEXT"), File.Exists);
            Assert.Equal(Path.Combine(dir, "fakeaz.cmd"), exe, ignoreCase: true);
            var info = new ProcessStartInfo(exe) { UseShellExecute = false, RedirectStandardOutput = true };
            foreach (var arg in new[] { "account", "show", "--subscription", Id })
                info.ArgumentList.Add(arg);
            using var process = Process.Start(info)!;
            var output = await process.StandardOutput.ReadToEndAsync();
            await process.WaitForExitAsync();
            Assert.Equal(0, process.ExitCode);
            Assert.Equal($"account show --subscription {Id}", output.Trim());
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Theory]
    [InlineData("~/.config/azops/profile.json", false, true)]
    [InlineData("~/.config/azops/profile.json", true, true)]
    [InlineData(@"~\.config\azops\profile.json", true, true)]
    [InlineData(@"~\profile.json", false, false)]
    [InlineData("profile.json", true, false)]
    public void ExpandsHomeWithPlatformSeparators(string path, bool windows, bool expanded)
    {
        var home = Path.Combine(Path.GetTempPath(), "home");
        var result = Platform.ExpandHome(path, home, windows);
        if (expanded)
            Assert.Equal(Path.Combine(home, path[2..]), result);
        else
            Assert.Equal(path, result);
        Assert.Equal(home, Platform.ExpandHome("~", home, windows));
    }

    [Fact]
    public void ProfileErrorShowsExpandedHomePath()
    {
        var error = Assert.Throws<UsageException>(() =>
            OpsProfile.LoadAsync("~/azops-missing-dir/profile.json", CancellationToken.None).GetAwaiter().GetResult());
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Assert.Contains(Path.Combine(home, "azops-missing-dir/profile.json"), error.Message);
    }

    [Fact]
    public void SpAuthNamesThePlatformOutsideMacOs()
    {
        Assert.Equal("--auth sp reads the certificate from macOS Keychain and isn't supported on Windows. Use --auth cli after az login.",
            Platform.SpUnsupportedMessage("Windows"));
        if (OperatingSystem.IsMacOS())
            return;
        var cli = Cli.Parse(["arg", "Resources", "--auth", "sp", "--subs", Id])!;
        var error = Assert.Throws<UsageException>(() => Authentication.CreateAsync(cli, CancellationToken.None).GetAwaiter().GetResult());
        Assert.Equal(Platform.SpUnsupportedMessage(Platform.Name), error.Message);
    }

    [Fact]
    public void OnlyWindowsSwitchesConsoleToUtf8WithoutBom()
    {
        Assert.Null(Platform.ConsoleEncoding(false));
        var encoding = Assert.IsType<UTF8Encoding>(Platform.ConsoleEncoding(true));
        Assert.Empty(encoding.GetPreamble());
    }

    [Fact]
    public void ConsoleEncodingIsRestoredAfterUse()
    {
        var before = Console.OutputEncoding.CodePage;
        using (Platform.UseUtf8Console()) { }
        Assert.Equal(before, Console.OutputEncoding.CodePage);
    }
}
