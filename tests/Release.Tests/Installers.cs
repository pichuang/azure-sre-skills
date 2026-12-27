using System.Text.RegularExpressions;

namespace Release.Tests;

// One installer under test. Scenarios use install.sh option names (--version, --install-dir, ...);
// each installer translates them to its own spelling, so both run exactly the same scenarios.
public abstract class Installer
{
    public abstract string Name { get; }
    public abstract string Script { get; }
    // The OS and CPU the installer is told it runs on by default, and the asset it should pick.
    public abstract string DefaultOs { get; }
    public abstract string DefaultArch { get; }
    public abstract string DefaultRid { get; }
    public abstract string AssetFor(string rid);
    public abstract string ExeName { get; }
    public abstract string Opt(string kebab);

    // A fresh install case: its own home or LOCALAPPDATA, user PATH store, and environment.
    public abstract Case NewCase(ReleaseFixture release, string name);
    public abstract RunResult Run(Case c, params string[] args);
    public abstract RunResult OneLiner(Case c, string releasesUrl, string? version, bool continueAfter);
    public abstract void WriteFakeCopilot(string dir, string log, string state);
    // Run the installer so that moving the new version into place fails.
    public abstract RunResult RunWithFailingSwap(Case c, params string[] args);

    public static readonly string[] Names = ["sh", "pwsh", "powershell"];
    public static Installer? Create(string name) => name switch
    {
        "sh" when Tools.Sh is not null => new ShInstaller(Tools.Sh),
        "pwsh" when Tools.Pwsh is not null => new PsInstaller("pwsh", Tools.Pwsh),
        "powershell" when Tools.WindowsPowerShell is not null => new PsInstaller("powershell", Tools.WindowsPowerShell),
        _ => null
    };


    // Tests that reach this have already been skipped when the shell is missing (see Requirements.cs),
    // unless AZOPS_TEST_REQUIRE lists it. Then they fail here.
    public static Installer Need(string name) => Create(name) ??
        throw new InvalidOperationException($"AZOPS_TEST_REQUIRE lists {name}, but it isn't on this machine");

    // Expand {opt:x}, {asset}, {rid}, {dir}, and {cmddir} for this installer and case.
    public string Expand(Case c, string template, string? rid = null) =>
        Regex.Replace(template, @"\{opt:([a-z-]+)\}", m => Opt("--" + m.Groups[1].Value))
            .Replace("{asset}", AssetFor(rid ?? DefaultRid))
            .Replace("{rid}", rid ?? DefaultRid)
            .Replace("{dir}", c.InstallDir)
            .Replace("{cmddir}", c.CommandDir);

    public override string ToString() => Name;
}

public sealed class Case
{
    public required string Dir { get; init; }
    public required string InstallDir { get; init; }
    public required string CommandDir { get; init; }
    public Dictionary<string, string?> Env { get; } = new();
    public List<string> PathPrefix { get; } = [];
}

public sealed class ShInstaller(string shell) : Installer
{
    public override string Name => "sh";
    public override string Script => Repo.Path("scripts", "install.sh");
    public override string DefaultOs => "Darwin";
    public override string DefaultArch => "arm64";
    public override string DefaultRid => "osx-arm64";
    public override string AssetFor(string rid) => $"azops-{rid}.tar.gz";
    public override string ExeName => "azops";
    public override string Opt(string kebab) => kebab;

    public override Case NewCase(ReleaseFixture release, string name)
    {
        var dir = release.NewCaseDir("sh-" + name);
        var c = new Case
        {
            Dir = dir,
            InstallDir = Path.Combine(dir, ".local", "share", "azops"),
            CommandDir = Path.Combine(dir, ".local", "bin")
        };
        c.Env["HOME"] = dir;
        c.Env["SHELL"] = "/bin/zsh";
        c.Env["TMPDIR"] = Directory.CreateDirectory(Path.Combine(dir, "tmp")).FullName;
        c.Env["AZOPS_RELEASE_BASE_URL"] = release.Releases;
        c.Env["AZOPS_INSTALL_OS"] = DefaultOs;
        c.Env["AZOPS_INSTALL_ARCH"] = DefaultArch;
        c.Env["AZOPS_INSTALL_LIBC"] = "glibc";
        return c;
    }

    // A case can replace the system folders on PATH, for example to hide curl.
    private Dictionary<string, string?> Environment(Case c)
    {
        var system = c.Env.TryGetValue("PATH", out var own) && own is not null ? own : "/usr/bin:/bin:/usr/sbin:/sbin";
        return new Dictionary<string, string?>(c.Env) { ["PATH"] = string.Join(':', c.PathPrefix.Append(system)) };
    }

    public override RunResult Run(Case c, params string[] args) =>
        Proc.Run(shell, [Script, .. args], Environment(c), clearEnv: true, workDir: c.Dir);

    public string ShellPath => shell;

    // Run a command line in the shell under test, from the case folder, with the case's environment.
    public RunResult Shell(Case c, string command, params string[] args) =>
        Proc.Run(shell, ["-c", command, .. args], Environment(c), clearEnv: true, workDir: c.Dir);

    // The quick start command from README.md, pointed at the fake release. Options go at the end.
    public static string QuickStart(string releasesUrl, string script = "install.sh")
    {
        var readme = File.ReadAllText(Repo.Path("README.md"));
        var quick = readme[readme.IndexOf("## Quick start", StringComparison.Ordinal)..];
        var command = Regex.Match(quick, @"```bash\s*\n\s*(.+)\n").Groups[1].Value.Trim();
        const string url = "https://raw.githubusercontent.com/pichuang/azure-sre-skills/main/scripts/install.sh";
        if (!command.Contains(url, StringComparison.Ordinal))
            throw new InvalidOperationException("The README quick start doesn't download " + url);
        return command.Replace(url, $"{releasesUrl}/{script}").Replace("=https", "=http");
    }

    // The same, for a command that must not hang: it fails the test after the time limit.
    public RunResult ShellWithin(Case c, int seconds, string command) =>
        Proc.Run(shell, ["-c", command], Environment(c), clearEnv: true, workDir: c.Dir, timeoutSeconds: seconds);

    public override RunResult OneLiner(Case c, string releasesUrl, string? version, bool continueAfter)
    {
        var tail = version is null ? "" : $" --version {version}";
        return Shell(c, QuickStart(releasesUrl) + tail + (continueAfter ? "; echo still-running" : ""));
    }

    // A fake mv that fails when the staged version is moved into place. With AZOPS_TEST_SIGNAL set,
    // it first sends that signal to the installer.
    public override RunResult RunWithFailingSwap(Case c, params string[] args)
    {
        var bin = Directory.CreateDirectory(Path.Combine(c.Dir, "failbin")).FullName;
        var mv = Path.Combine(bin, "mv");
        File.WriteAllText(mv, "#!/bin/sh\ncase \"$1\" in */.azops-stage.*)\n  [ -z \"${AZOPS_TEST_SIGNAL:-}\" ] || { kill -s \"$AZOPS_TEST_SIGNAL\" \"$PPID\"; sleep 1; }\n  exit 1 ;;\nesac\nexec /bin/mv \"$@\"\n");
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(mv, (UnixFileMode)0b111_101_101);
        c.PathPrefix.Insert(0, bin);
        try { return Run(c, args); }
        finally { c.PathPrefix.Remove(bin); }
    }

    public override void WriteFakeCopilot(string dir, string log, string state)
    {
        Directory.CreateDirectory(dir);
        var file = Path.Combine(dir, "copilot");
        File.WriteAllText(file, $$"""
            #!/bin/sh
            echo "$*" >> '{{log}}'
            case "$*" in
              "plugin list") [ -f '{{state}}' ] && echo "  * azure-sre@pichuang (v0.3.0)"; exit 0 ;;
              "plugin install azure-sre@pichuang") : > '{{state}}' ;;
            esac
            exit 0
            """.Replace("\r\n", "\n") + "\n");
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(file, (UnixFileMode)0b111_101_101);
    }
}

public sealed class PsInstaller(string name, string exe) : Installer
{
    public override string Name => name;
    public override string Script => Repo.Path("scripts", "install.ps1");
    public override string DefaultOs => "Windows";
    public override string DefaultArch => "AMD64";
    public override string DefaultRid => "win-x64";
    public override string AssetFor(string rid) => $"azops-{rid}.zip";
    public override string ExeName => "azops.exe";

    // --install-dir -> -InstallDir
    public override string Opt(string kebab) => kebab.StartsWith("--", StringComparison.Ordinal)
        ? "-" + string.Concat(kebab[2..].Split('-').Select(p => p.Length == 0 ? p : char.ToUpperInvariant(p[0]) + p[1..]))
        : kebab;

    public override Case NewCase(ReleaseFixture release, string caseName)
    {
        var dir = release.NewCaseDir(Name + "-" + caseName);
        var local = Path.Combine(dir, "AppData", "Local");
        var c = new Case
        {
            Dir = dir,
            InstallDir = Path.Combine(local, "Programs", "azops"),
            CommandDir = Path.Combine(local, "Programs", "azops")
        };
        // Everything the installer and PowerShell itself write stays inside the test folders.
        c.Env["LOCALAPPDATA"] = local;
        c.Env["HOME"] = release.PowerShellHome;
        c.Env["USERPROFILE"] = release.PowerShellHome;
        foreach (var temp in new[] { "TMPDIR", "TEMP", "TMP" })
            c.Env[temp] = Directory.CreateDirectory(Path.Combine(dir, "tmp")).FullName;
        c.Env["AZOPS_RELEASE_BASE_URL"] = release.Releases;
        c.Env["AZOPS_INSTALL_OS"] = DefaultOs;
        c.Env["AZOPS_INSTALL_ARCH"] = DefaultArch;
        foreach (var inherited in new[] { "AZOPS_VERSION", "AZOPS_INSTALL_DIR", "AZOPS_REPO", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME" })
            c.Env.TryAdd(inherited, null);
        return c;
    }

    private Dictionary<string, string?> Environment(Case c)
    {
        var env = new Dictionary<string, string?>(c.Env);
        // A case can replace PATH, for example to hide a real copilot on the test machine.
        var path = c.Env.TryGetValue("PATH", out var own) && own is not null ? own : System.Environment.GetEnvironmentVariable("PATH") ?? "";
        env["PATH"] = string.Join(Path.PathSeparator, c.PathPrefix.Append(path));
        // A tool started from PowerShell 7 hands its PSModulePath down to the Windows PowerShell it starts. Windows
        // PowerShell then finds PowerShell 7's modules before its own and can't load commands such as Get-FileHash.
        // The installer must work there, so Windows PowerShell always runs with PowerShell 7's module folder first,
        // whatever started the tests.
        if (Name == "powershell" && Tools.Pwsh is not null && !c.Env.ContainsKey("PSModulePath"))
            env["PSModulePath"] = string.Join(';',
                Path.Combine(Path.GetDirectoryName(Tools.Pwsh)!, "Modules"),
                Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.ProgramFiles), "WindowsPowerShell", "Modules"),
                Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "Modules"));
        return env;
    }

    public override RunResult Run(Case c, params string[] args) =>
        Proc.Run(exe, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", Script, .. args.Select(Opt)], Environment(c), workDir: c.Dir);

    // The same as Run, with the output in UTF-8. On Windows, PowerShell writes redirected output in the console's code
    // page, which has no curly quotes, so a path that contains them would come back changed.
    public RunResult RunUtf8(Case c, params string[] args)
    {
        var env = Environment(c);
        env["AZOPS_TEST_SCRIPT"] = Script;
        env["AZOPS_TEST_ARGS"] = string.Join('\n', args.Select(Opt));
        return Proc.Run(exe, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
            "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); $a = @($env:AZOPS_TEST_ARGS -split [char]10); " +
            "& $env:AZOPS_TEST_SCRIPT @a; exit $LASTEXITCODE"], env, workDir: c.Dir);
    }

    public override RunResult OneLiner(Case c, string releasesUrl, string? version, bool continueAfter)
    {
        var env = Environment(c);
        if (version is not null)
            env["AZOPS_VERSION"] = version;
        var command = $"irm '{releasesUrl}/install.ps1' | iex" + (continueAfter ? "; 'still-running'" : "");
        return Proc.Run(exe, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command], env);
    }

    public override RunResult RunWithFailingSwap(Case c, params string[] args) =>
        Proc.Run(exe, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
            "function Move-Item { param($LiteralPath, $Destination) if ($LiteralPath -like '*.azops-stage*') { throw 'injected failure' }; " +
            "Microsoft.PowerShell.Management\\Move-Item -LiteralPath $LiteralPath -Destination $Destination }; " +
            $"& ([scriptblock]::Create((Get-Content -Raw -LiteralPath '{Script}'))) {string.Join(' ', args.Select(Opt))}"], Environment(c), workDir: c.Dir);

    // Run a command line in this PowerShell with the case's environment.
    public RunResult Command(Case c, string command) =>
        Proc.Run(exe, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command], Environment(c), workDir: c.Dir);

    // Run the PATH line the installer printed against a stand-in for [Environment], and return what it stored.
    public string RunPathLine(Case c, string line, string oldPath)
    {
        var env = Environment(c);
        env["AZOPS_TEST_LINE"] = line;
        env["AZOPS_TEST_OLD_PATH"] = oldPath;
        var result = Proc.Run(exe, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", """
            class Environment {
                static [string] $Stored
                static [string] GetEnvironmentVariable([string] $name, [string] $target) { return $env:AZOPS_TEST_OLD_PATH }
                static [void] SetEnvironmentVariable([string] $name, [string] $value, [string] $target) { [Environment]::Stored = "$name|$target|$value" }
            }
            & ([scriptblock]::Create($env:AZOPS_TEST_LINE))
            [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
            [Console]::Out.Write([Environment]::Stored)
            """], env, workDir: c.Dir);
        return result.Output.TrimEnd('\r', '\n');
    }

    public RunResult ScriptBlock(Case c, string releasesUrl, params string[] args) =>
        Proc.Run(exe, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
            $"& ([scriptblock]::Create((irm '{releasesUrl}/install.ps1'))) {string.Join(' ', args.Select(Opt))}"], Environment(c));

    public override void WriteFakeCopilot(string dir, string log, string state)
    {
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "copilot.ps1"), $$"""
            $line = $args -join ' '
            Add-Content -LiteralPath '{{log}}' -Value $line
            if ($line -eq 'plugin list' -and (Test-Path -LiteralPath '{{state}}')) { '  * azure-sre@pichuang (v0.3.0)' }
            if ($line -eq 'plugin install azure-sre@pichuang') { Set-Content -LiteralPath '{{state}}' -Value 1 }
            exit 0
            """);
    }
}
