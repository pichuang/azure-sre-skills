using System.Text.RegularExpressions;

namespace Release.Tests;

// install.sh and install.ps1 must offer the same options and print the same messages, apart from
// option spelling (--install-dir vs -InstallDir), paths, asset names, and the PATH line itself.
public class ParityTests
{
    private readonly ReleaseFixture release = ReleaseFixture.Shared;
    // Both installers take exactly the same options and environment variables.
    private static readonly string[] ShOnlyOptions = [];
    private static readonly string[] ShOnlyVariables = [];

    private static string Kebab(string pascal) => Regex.Replace(pascal, "(?<!^)([A-Z])", "-$1").ToLowerInvariant();

    [Fact]
    public void ScriptsDocumentTheSameOptionsAndVariables()
    {
        var sh = File.ReadAllText(Repo.Path("scripts", "install.sh"));
        var ps = File.ReadAllText(Repo.Path("scripts", "install.ps1"));
        var shUsage = Regex.Match(sh, "usage\\(\\) \\{\\s*cat <<'EOF'\\n(.*?)\\nEOF", RegexOptions.Singleline).Groups[1].Value;
        var psUsage = Regex.Match(ps, "AzOpsInstallUsage = @'\\r?\\n(.*?)\\r?\\n'@", RegexOptions.Singleline).Groups[1].Value;
        Assert.NotEmpty(shUsage);
        Assert.NotEmpty(psUsage);

        var shOptions = Regex.Matches(shUsage, @"^\s+--([a-z-]+)", RegexOptions.Multiline).Select(m => m.Groups[1].Value).ToHashSet();
        var psOptions = Regex.Matches(psUsage, @"^\s+-([A-Z][A-Za-z]+)", RegexOptions.Multiline).Select(m => Kebab(m.Groups[1].Value)).ToHashSet();
        Assert.Equal(shOptions.Except(ShOnlyOptions).Order(), psOptions.Order());

        // The parser of each script accepts exactly what its help lists.
        var shParsed = Regex.Matches(sh, @"^\s+--([a-z-]+)\)", RegexOptions.Multiline).Select(m => m.Groups[1].Value).ToHashSet();
        Assert.Equal(shOptions.Order(), shParsed.Order());
        var psParsed = Regex.Matches(ps, @"^\s+'-([A-Za-z]+)' \{", RegexOptions.Multiline).Select(m => Kebab(m.Groups[1].Value)).ToHashSet();
        Assert.Equal(psOptions.Order(), psParsed.Order());

        // Option descriptions match line for line.
        string Describe(string usage, string pattern) => string.Join('\n', Regex.Matches(usage, pattern, RegexOptions.Multiline)
            .Select(m => m.Groups[1].Value + ": " + m.Groups[2].Value.Trim()));
        var shText = Describe(shUsage, @"^\s+--([a-z-]+)(?: <[^>]+>)?\s+(.*)$");
        var psText = Describe(psUsage, @"^\s+-([A-Za-z]+)(?: <[^>]+>)?\s+(.*)$");
        psText = Regex.Replace(psText, "^[A-Za-z]+", m => Kebab(m.Value), RegexOptions.Multiline);
        Assert.Equal(Normalize(shText), Normalize(psText));

        var shVars = Regex.Matches(shUsage, "AZOPS_[A-Z_]+").Select(m => m.Value).ToHashSet();
        var psVars = Regex.Matches(psUsage, "AZOPS_[A-Z_]+").Select(m => m.Value).ToHashSet();
        Assert.Equal(shVars.Except(ShOnlyVariables).Order(), psVars.Order());
    }

    // The README lists every option of both installers side by side.
    [Fact]
    public void ReadmeListsEveryInstallerOption()
    {
        var readme = File.ReadAllText(Repo.Path("README.md"));
        var sh = File.ReadAllText(Repo.Path("scripts", "install.sh"));
        var options = Regex.Matches(sh, @"^\s+--([a-z-]+)\)", RegexOptions.Multiline).Select(m => m.Groups[1].Value).ToList();
        Assert.Equal(5, options.Count);
        foreach (var option in options)
        {
            Assert.Contains($"`--{option}", readme);
            if (!ShOnlyOptions.Contains(option))
                Assert.Matches($@"\| `--{option}[^|]*\| `{new PsInstaller("pwsh", "pwsh").Opt("--" + option)}[^|]*\|", readme);
        }
    }

    // The two scripts use the same exit codes for the same failures.
    [Fact]
    public void ScriptsUseTheSameExitCodesAndErrorTexts()
    {
        var sh = File.ReadAllText(Repo.Path("scripts", "install.sh"));
        var ps = File.ReadAllText(Repo.Path("scripts", "install.ps1"));
        static IEnumerable<string> Errors(string text, string pattern) => Regex.Matches(text, pattern)
            .Select(m => m.Groups[1].Value + " " + Placeholders(m.Groups[2].Value)).Distinct().Order();
        var shErrors = Errors(sh, "die ([0-9]) \"((?:[^\"\\\\]|\\\\.)*)\"")
            // sh-only: musl, and the tools a Unix machine might lack.
            .Where(e => !e.Contains("musl") && !e.Contains("SHA256 tool") && !e.Contains("curl is required") && !e.Contains("gzip is required"));
        var psErrors = Errors(ps, "Fail ([0-9]) \"((?:[^\"`]|`.)*)\"").Concat(Errors(ps, "Fail ([0-9]) '([^']*)'"))
            // Windows-only: LOCALAPPDATA can be unset.
            .Where(e => !e.Contains("LOCALAPPDATA")).Distinct().Order();
        Assert.Equal(shErrors, psErrors);
    }

    // Replace variables with a placeholder so sh and PowerShell interpolation compare equal.
    private static string Placeholders(string text) => Normalize(Regex.Replace(text,
        @"\$\{?[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?\}?|\$\([^)]*\)|\$[0-9]", "<v>").Replace("azops.exe", "azops"))
        .Replace("on macOS and Linux, use <script>: see", "<other-installer>").Replace("on Windows, use <script>: irm", "<other-installer>")
        is var t && t.Contains("<other-installer>") ? "<other-installer>" : t;

    private static string Normalize(string text) => text
        .Replace("--version", "<opt>").Replace("-Version", "<opt>")
        .Replace("--install-dir", "<opt>").Replace("-InstallDir", "<opt>")
        .Replace("--help", "<opt>").Replace("-Help", "<opt>")
        .Replace("~/.local/share/azops", "<default-dir>").Replace("%LOCALAPPDATA%\\Programs\\azops", "<default-dir>")
        .Replace("install.sh", "<script>").Replace("install.ps1", "<script>");

    // Run the same scenarios with both installers and compare what they print, line for line.
    // Windows has no sh for install.sh, so this runs on macOS and Linux; the scenario classes check
    // the same expected messages against each installer on every platform, Windows PowerShell 5.1 included.
    [NeedsFact("sh", "pwsh")]
    public void BothInstallersPrintTheSameMessages()
    {
        var sh = Installer.Need("sh");
        var ps = Installer.Need("pwsh");
        (string, string[], Action<Case>?)[] scenarios =
        [
            ("fresh", [], null),
            ("pinned", ["--version", "0.4.0"], null),
            ("no-value", ["--version"], null),
            ("http", [], c => c.Env["AZOPS_RELEASE_BASE_URL"] = "http://releases.example.invalid/releases"),
            ("mismatch", ["--version", "0.6.0"], null),
            ("missing", ["--version", "0.7.0"], null),
            ("missing-latest", [], c => c.Env["AZOPS_RELEASE_BASE_URL"] = release.EmptyReleases),
            ("bad-version", ["--version", "1.2"], null),
            ("unknown", ["--frobnicate"], null),
            ("cpu", [], c => c.Env["AZOPS_INSTALL_ARCH"] = "i686"),
            ("os", [], c => c.Env["AZOPS_INSTALL_OS"] = "FreeBSD"),
            ("uninstall-empty", ["--uninstall"], null),
        ];
        foreach (var (name, args, setup) in scenarios)
        {
            var a = sh.NewCase(release, "parity-" + name);
            var b = ps.NewCase(release, "parity-" + name);
            setup?.Invoke(a);
            setup?.Invoke(b);
            var ra = sh.Run(a, args);
            var rb = ps.Run(b, args);
            Assert.True(ra.ExitCode == rb.ExitCode, $"{name}: exit {ra.ExitCode} vs {rb.ExitCode}\n{ra}\n---\n{rb}");
            Assert.Equal(Comparable(sh, a, ra), Comparable(ps, b, rb));
        }
    }

    private static string Comparable(Installer i, Case c, RunResult r) => string.Join('\n', r.Lines
        .Where(l => l.Length > 0)
        .Select(l => l
            // install.ps1 puts its install folder on PATH, so its command folder is the install folder.
            .Replace(c.CommandDir, "<cmddir>").Replace(c.InstallDir, "<dir>").Replace("<cmddir>", "<dir>")
            .Replace(i.AssetFor(i.DefaultRid), "<asset>").Replace(i.DefaultRid, "<rid>").Replace("frobnicate", "Frobnicate")
            .Replace(i.Opt("--version"), "<opt:version>")
            .Replace(i.Opt("--install-dir"), "<opt:install-dir>").Replace(i.Opt("--help"), "<opt:help>").Replace(i.Opt("--Frobnicate"), "<opt:frobnicate>"))
        .Select(l => Regex.Replace(l, "[0-9a-f]{64}", "<hash>"))
        .Select(l => l.StartsWith("  export PATH=", StringComparison.Ordinal) || l.StartsWith("  [Environment]::", StringComparison.Ordinal) ? "  <path-command>" : l)
        .Select(l => Regex.Replace(l, "(To use azops in new terminals), (add this line to .*|run this command):", "$1, <how>:"))
        .Select(l => l.StartsWith("Removed ", StringComparison.Ordinal) && l.EndsWith("/.local/bin/azops", StringComparison.Ordinal) ? "" : l)
        .Where(l => l.Length > 0)
        .Select(l => Regex.Replace(l, @"on (macOS and Linux|Windows), use install\.(sh|ps1): .*", "<other-installer>"))
        .Order(StringComparer.Ordinal));
}
