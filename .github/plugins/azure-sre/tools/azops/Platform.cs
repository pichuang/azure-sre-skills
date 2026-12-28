using System.Text;

namespace AzOps;

// Small, testable helpers for the places where macOS, Linux, and Windows differ.
internal static class Platform
{
    public static string Name =>
        OperatingSystem.IsWindows() ? "Windows" : OperatingSystem.IsMacOS() ? "macOS" : OperatingSystem.IsLinux() ? "Linux" : "this platform";

    // CreateProcess appends only .exe to a name without an extension, so a bare "az" misses az.cmd on Windows.
    // Resolve the full path from PATH and PATHEXT, and fall back to the bare name so the caller reports
    // its own "not installed" error.
    public static string ResolveExecutable(string name, bool windows, string? path, string? pathExt, Func<string, bool> exists)
    {
        if (!windows || Path.HasExtension(name) || name.IndexOfAny(['/', '\\']) >= 0)
            return name;
        var extensions = (string.IsNullOrWhiteSpace(pathExt) ? ".COM;.EXE;.BAT;.CMD" : pathExt)
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var dir in (path ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var folder = dir.Trim('"').TrimEnd('\\', '/');
            foreach (var ext in extensions)
            {
                var candidate = $"{folder}\\{name}{ext.ToLowerInvariant()}";
                if (exists(candidate))
                    return candidate;
            }
        }
        return name;
    }

    public static string ResolveExecutable(string name) => ResolveExecutable(name, OperatingSystem.IsWindows(),
        Environment.GetEnvironmentVariable("PATH"), Environment.GetEnvironmentVariable("PATHEXT"), File.Exists);

    // Expand a leading ~/ (or ~\ on Windows, where both separators are valid) to the user's home directory.
    public static string ExpandHome(string path, string home, bool windows)
    {
        if (path == "~")
            return home;
        if (path.StartsWith("~/", StringComparison.Ordinal) || (windows && path.StartsWith("~\\", StringComparison.Ordinal)))
            return Path.Combine(home, path[2..]);
        return path;
    }

    public static string SpUnsupportedMessage(string platform) =>
        $"--auth sp reads the certificate from macOS Keychain and isn't supported on {platform}. " +
        "Use --auth cli after az login.";

    // Windows consoles default to an OEM code page, which turns non-ASCII resource names into '?'
    // and gives JSON consumers non-UTF-8 bytes. Other platforms already use UTF-8.
    public static Encoding? ConsoleEncoding(bool windows) => windows ? new UTF8Encoding(false) : null;

    public static IDisposable UseUtf8Console()
    {
        var encoding = ConsoleEncoding(OperatingSystem.IsWindows());
        if (encoding is null)
            return new Restore(null);
        Encoding? previous = null;
        try
        {
            previous = Console.OutputEncoding;
            Console.OutputEncoding = encoding;
        }
        catch (Exception ex) when (ex is IOException or PlatformNotSupportedException or System.Security.SecurityException)
        {
            previous = null;
        }
        return new Restore(previous);
    }

    // Put the console code page back so the parent shell isn't left in UTF-8 after azops exits.
    private sealed class Restore(Encoding? previous) : IDisposable
    {
        public void Dispose()
        {
            if (previous is null)
                return;
            try { Console.OutputEncoding = previous; }
            catch (Exception ex) when (ex is IOException or PlatformNotSupportedException or System.Security.SecurityException) { }
        }
    }
}
