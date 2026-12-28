using System.Diagnostics;
using System.Formats.Tar;
using System.IO.Compression;
using System.Net;
using System.Text;

namespace Release.Tests;

public static class Repo
{
    public static readonly string Root = FindRoot();
    public static string Path(params string[] parts) => System.IO.Path.Combine([Root, .. parts]);

    private static string FindRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (File.Exists(System.IO.Path.Combine(dir.FullName, "Agents.md")) && Directory.Exists(System.IO.Path.Combine(dir.FullName, "scripts")))
                return dir.FullName;
        throw new InvalidOperationException("Couldn't find the repository root above " + AppContext.BaseDirectory);
    }
}

public static class Tools
{
    // A POSIX shell for install.sh. TEST_SHELL picks another one, such as dash.
    public static readonly string? Sh = OperatingSystem.IsWindows() ? null : Find(Environment.GetEnvironmentVariable("TEST_SHELL") is { Length: > 0 } s ? s : "sh");
    public static readonly string? Pwsh = Find("pwsh");
    public static readonly string? WindowsPowerShell = OperatingSystem.IsWindows() ? Find("powershell") : null;

    public static string? Find(string name)
    {
        if (System.IO.Path.IsPathRooted(name))
            return File.Exists(name) ? name : null;
        var extensions = OperatingSystem.IsWindows() ? new[] { ".exe", ".cmd", "" } : [""];
        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(System.IO.Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            foreach (var ext in extensions)
            {
                var candidate = System.IO.Path.Combine(dir, name + ext);
                if (File.Exists(candidate))
                    return candidate;
            }
        return null;
    }
}

// Output holds both streams in the order their lines were read, which isn't always the order they were written
// in: a line of standard error can come before or after a line of standard output. Stdout holds only the latter.
public sealed record RunResult(int ExitCode, string Output, string Stdout = "")
{
    public string[] Lines => Output.Replace("\r\n", "\n").Split('\n');
    public bool Has(string text) => Output.Replace("\r\n", "\n").Contains(text, StringComparison.Ordinal);
    public override string ToString() => $"exit {ExitCode}\n{Output}";
}

public static class Proc
{
    public static RunResult Run(string file, IEnumerable<string> args, IDictionary<string, string?>? env = null,
        bool clearEnv = false, string? workDir = null, int timeoutSeconds = 120)
    {
        var info = new ProcessStartInfo(file)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            WorkingDirectory = workDir ?? Repo.Root,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        foreach (var arg in args)
            info.ArgumentList.Add(arg);
        if (clearEnv)
            info.Environment.Clear();
        foreach (var (key, value) in env ?? new Dictionary<string, string?>())
        {
            if (value is null)
                info.Environment.Remove(key);
            else
                info.Environment[key] = value;
        }
        var output = new StringBuilder();
        var stdout = new StringBuilder();
        using var process = new Process { StartInfo = info };
        process.OutputDataReceived += (_, e) => { if (e.Data is not null) lock (output) { output.AppendLine(e.Data); stdout.AppendLine(e.Data); } };
        process.ErrorDataReceived += (_, e) => { if (e.Data is not null) lock (output) output.AppendLine(e.Data); };
        process.Start();
        process.StandardInput.Close();
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        if (!process.WaitForExit(timeoutSeconds * 1000))
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException($"{file} {string.Join(' ', args)} didn't finish in {timeoutSeconds}s:\n{output}");
        }
        process.WaitForExit();
        lock (output)
            return new RunResult(process.ExitCode, output.ToString(), stdout.ToString());
    }
}

public static class TestFolders
{
    // Delete a folder and everything in it. Git marks the objects it writes read-only and hides .git on
    // Windows, and Windows doesn't delete a read-only file, so those files are made writable first.
    // A root that is a link is refused: the files behind it belong to whatever it points to.
    // A link below the root is removed by itself first and never entered. Directory.Delete would not follow it
    // either, but on Windows it treats a junction as a mounted volume and throws when it can't unmount it.
    public static void Delete(string dir)
    {
        dir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(dir));
        if (File.GetAttributes(dir).HasFlag(FileAttributes.ReparsePoint))
            throw new InvalidOperationException($"{dir} is a link, so it wasn't removed and nothing behind it was changed.");
        Prepare(new DirectoryInfo(dir));
        Directory.Delete(dir, recursive: true);

        static void Prepare(DirectoryInfo folder)
        {
            // AttributesToSkip = 0: hidden and system entries are listed too.
            foreach (var entry in folder.EnumerateFileSystemInfos("*", new EnumerationOptions { AttributesToSkip = 0 }))
            {
                if (entry.Attributes.HasFlag(FileAttributes.ReparsePoint))
                {
                    // On Windows a link to a folder is removed as a folder, and that removes only the link.
                    if (OperatingSystem.IsWindows() && entry is DirectoryInfo)
                        Directory.Delete(entry.FullName, recursive: false);
                    else
                        File.Delete(entry.FullName);
                }
                else if (entry is DirectoryInfo inner)
                    Prepare(inner);
                else if (entry.Attributes.HasFlag(FileAttributes.ReadOnly))
                    entry.Attributes = FileAttributes.Normal;
            }
        }
    }

    // Delete a test's work folder after its body ran. A cleanup that fails doesn't replace the failure of the
    // body: both are reported. A cleanup that fails alone still fails the test.
    public static void DeleteAfter(Exception? failure, string dir)
    {
        try { Delete(dir); }
        catch (Exception cleanup) when (failure is not null)
        {
            throw new AggregateException("The test failed, and then its work folder couldn't be removed.", failure, cleanup);
        }
        if (failure is not null)
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failure).Throw();
    }
}

// Serves a directory over HTTP on 127.0.0.1, like a GitHub Releases tree: missing files return 404.
internal sealed class FileServer : IDisposable
{
    private readonly HttpListener listener = new();
    private readonly CancellationTokenSource stopping = new();
    private readonly string root;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, int> requestHits = new();
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, int> flakyHits = new();
    public string BaseUrl { get; }
    public int RequestsFor(string prefix) => requestHits.Where(hit => hit.Key.StartsWith(prefix, StringComparison.Ordinal)).Sum(hit => hit.Value);
    // Requests received so far for one path under /flaky/.
    public int FlakyHits(string relative) => flakyHits.GetValueOrDefault("flaky/" + relative);

    public FileServer(string root)
    {
        this.root = System.IO.Path.GetFullPath(root);
        for (var attempt = 0; ; attempt++)
        {
            var port = FreePort();
            try
            {
                listener.Prefixes.Clear();
                listener.Prefixes.Add($"http://127.0.0.1:{port}/");
                listener.Start();
                BaseUrl = $"http://127.0.0.1:{port}";
                break;
            }
            catch (HttpListenerException) when (attempt < 5) { }
        }
        _ = Task.Run(Loop);
    }

    private static int FreePort()
    {
        var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }

    private async Task Loop()
    {
        while (listener.IsListening)
        {
            HttpListenerContext context;
            try { context = await listener.GetContextAsync(); }
            catch (Exception ex) when (ex is HttpListenerException or ObjectDisposedException or InvalidOperationException) { return; }
            requestHits.AddOrUpdate(context.Request.Url!.AbsolutePath, 1, (_, n) => n + 1);
            _ = Task.Run(() => Serve(context));
        }
    }

    private async Task Serve(HttpListenerContext context)
    {
        try
        {
            var relative = Uri.UnescapeDataString(context.Request.Url!.AbsolutePath).TrimStart('/');
            // /flaky/... answers 503 once for each file, then starts the download and stops sending.
            if (relative.StartsWith("flaky/", StringComparison.Ordinal) && flakyHits.AddOrUpdate(relative, 1, (_, n) => n + 1) == 1)
            {
                context.Response.StatusCode = 503;
                context.Response.AddHeader("Retry-After", "1");
                context.Response.KeepAlive = false;
                context.Response.Close();
                return;
            }
            if (relative.StartsWith("flaky/", StringComparison.Ordinal))
                relative = "stalled/" + relative;
            // /silent/... never answers, and /stalled/... starts a download and then stops sending.
            if (relative.StartsWith("silent/", StringComparison.Ordinal) || relative.StartsWith("stalled/", StringComparison.Ordinal))
            {
                if (relative.StartsWith("stalled/", StringComparison.Ordinal))
                {
                    context.Response.StatusCode = 200;
                    context.Response.ContentLength64 = 1_000_000;
                    context.Response.OutputStream.Write("partial"u8);
                    context.Response.OutputStream.Flush();
                }
                // The wait holds no thread, so many stalled downloads don't keep other requests from being served.
                try { await Task.Delay(TimeSpan.FromSeconds(90), stopping.Token); }
                catch (OperationCanceledException) { }
                context.Response.Abort();
                return;
            }
            // /moved/... redirects to /releases/..., like a mirror that sends downloads elsewhere.
            if (relative.StartsWith("moved/", StringComparison.Ordinal))
            {
                context.Response.StatusCode = 302;
                context.Response.RedirectLocation = BaseUrl + "/releases/" + relative["moved/".Length..];
                context.Response.KeepAlive = false;
                context.Response.Close();
                return;
            }
            var file = System.IO.Path.GetFullPath(System.IO.Path.Combine(root, relative));
            if (!file.StartsWith(root, StringComparison.OrdinalIgnoreCase) || !File.Exists(file))
            {
                context.Response.StatusCode = 404;
                context.Response.KeepAlive = false;
                context.Response.Close();
                return;
            }
            var bytes = File.ReadAllBytes(file);
            context.Response.StatusCode = 200;
            context.Response.KeepAlive = false;
            context.Response.ContentType = "application/octet-stream";
            context.Response.ContentLength64 = bytes.Length;
            context.Response.OutputStream.Write(bytes);
            context.Response.Close();
        }
        catch (Exception ex) when (ex is HttpListenerException or IOException or ObjectDisposedException) { }
    }

    public void Dispose()
    {
        stopping.Cancel();
        try { listener.Stop(); listener.Close(); }
        catch (ObjectDisposedException) { }
    }
}

// A fake GitHub Releases tree built with the real packager, shared and served for the whole test run.
public sealed class ReleaseFixture : IDisposable
{
    private static readonly Lazy<ReleaseFixture> shared = new(() =>
    {
        var fixture = new ReleaseFixture();
        AppDomain.CurrentDomain.ProcessExit += (_, _) => fixture.Dispose();
        return fixture;
    });
    public static ReleaseFixture Shared => shared.Value;

    public string Work { get; } = PhysicalPath(Directory.CreateTempSubdirectory("azops-release-tests-"));

    // The folder with every link above it followed, as the installers print it.
    internal static string PhysicalPath(DirectoryInfo dir)
    {
        // A root is never a link, and Windows throws when a drive root such as C:\ is asked for its target.
        if (dir.Parent is not { } parent)
            return dir.FullName;
        if (dir.ResolveLinkTarget(returnFinalTarget: true) is DirectoryInfo resolved)
            return PhysicalPath(resolved);
        return System.IO.Path.Combine(PhysicalPath(parent), dir.Name);
    }

    internal FileServer Server { get; }
    public string Releases => Server.BaseUrl + "/releases";
    public string FlakyReleases => Server.BaseUrl + "/flaky";
    public string SilentReleases => Server.BaseUrl + "/silent";
    public string StalledReleases => Server.BaseUrl + "/stalled";
    public string MovedReleases => Server.BaseUrl + "/moved";
    public string EmptyReleases => Server.BaseUrl + "/empty";
    public string RealReleases => Server.BaseUrl + "/real";
    // One home folder for every PowerShell under test, so that none of them reads or writes the real one.
    public string PowerShellHome => Directory.CreateDirectory(System.IO.Path.Combine(Work, "pshome")).FullName;
    // Set when AZOPS_TEST_PUBLISH_DIR names a real publish directory, or AZOPS_TEST_RELEASE_DIR a folder of finished
    // release assets, which are then served as they are. AZOPS_TEST_RID defaults to this host's RID.
    public string? RealRid { get; }
    // The version the real build installs as: AZOPS_TEST_RELEASE_VERSION for finished assets.
    public string RealVersion { get; } = "0.0.0-test";

    private ReleaseFixture()
    {
        var releases = System.IO.Path.Combine(Work, "releases");
        var all = AzOpsPackager.Rids;
        Release(System.IO.Path.Combine(releases, "latest", "download"), "0.5.0", all);
        Release(System.IO.Path.Combine(releases, "download", "v0.5.0"), "0.5.0", all);
        Release(System.IO.Path.Combine(releases, "download", "v0.4.0"), "0.4.0", all);
        var bad = System.IO.Path.Combine(releases, "download", "v0.6.0");
        Release(bad, "0.6.0", ["osx-arm64", "win-x64"]);
        foreach (var asset in new[] { "azops-osx-arm64.tar.gz", "azops-win-x64.zip" })
            File.WriteAllText(System.IO.Path.Combine(bad, asset + ".sha256"), new string('0', 64) + "  " + asset + "\n");
        var malformed = System.IO.Path.Combine(releases, "download", "v0.6.1");
        Release(malformed, "0.6.1", ["osx-arm64", "win-x64"]);
        foreach (var asset in new[] { "azops-osx-arm64.tar.gz", "azops-win-x64.zip" })
            File.WriteAllText(System.IO.Path.Combine(malformed, asset + ".sha256"), "not a hash\n");
        Directory.CreateDirectory(System.IO.Path.Combine(releases, "download", "v0.7.0"));
        Directory.CreateDirectory(System.IO.Path.Combine(Work, "empty", "latest", "download"));
        File.Copy(Repo.Path("scripts", "install.sh"), System.IO.Path.Combine(releases, "install.sh"));
        File.Copy(Repo.Path("scripts", "install.ps1"), System.IO.Path.Combine(releases, "install.ps1"));

        var publish = Environment.GetEnvironmentVariable("AZOPS_TEST_PUBLISH_DIR");
        var rid = Environment.GetEnvironmentVariable("AZOPS_TEST_RID");
        if (string.IsNullOrEmpty(rid))
            rid = (OperatingSystem.IsWindows() ? "win" : OperatingSystem.IsMacOS() ? "osx" : "linux") + "-" +
                System.Runtime.InteropServices.RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant();
        var finished = Environment.GetEnvironmentVariable("AZOPS_TEST_RELEASE_DIR");
        if (!string.IsNullOrEmpty(finished))
        {
            // dotnet test runs the tests from their build folder, so a relative path would name a folder there.
            if (!System.IO.Path.IsPathFullyQualified(finished) || !Directory.Exists(finished))
                throw new InvalidOperationException($"AZOPS_TEST_RELEASE_DIR must be the full path of a folder that exists; it is '{finished}'. In sh use \"$PWD/<folder>\", in PowerShell (Resolve-Path <folder>).Path.");
            var version = Environment.GetEnvironmentVariable("AZOPS_TEST_RELEASE_VERSION");
            if (string.IsNullOrEmpty(version))
                throw new InvalidOperationException("AZOPS_TEST_RELEASE_DIR needs AZOPS_TEST_RELEASE_VERSION, the version the assets must install as");
            var real = Directory.CreateDirectory(System.IO.Path.Combine(Work, "real", "latest", "download")).FullName;
            foreach (var name in new[] { AzOpsPackager.AssetName(rid), AzOpsPackager.AssetName(rid) + ".sha256" })
                File.Copy(System.IO.Path.Combine(finished, name), System.IO.Path.Combine(real, name));
            RealRid = rid;
            RealVersion = version.TrimStart('v');
        }
        else if (!string.IsNullOrEmpty(publish))
        {
            AzOpsPackager.Package(rid, publish, System.IO.Path.Combine(Work, "real", "latest", "download"), RealVersion);
            RealRid = rid;
        }
        Server = new FileServer(Work);
    }

    private void Release(string dir, string version, IEnumerable<string> rids)
    {
        foreach (var rid in rids)
        {
            var windows = rid.StartsWith("win-", StringComparison.Ordinal);
            var publish = System.IO.Path.Combine(Work, "publish", version, windows ? "win" : "unix");
            if (!Directory.Exists(publish))
            {
                Directory.CreateDirectory(publish);
                if (windows)
                    File.WriteAllText(System.IO.Path.Combine(publish, "azops.exe"), $"fake azops {version}\n");
                else
                    File.WriteAllText(System.IO.Path.Combine(publish, "azops"), $"#!/bin/sh\necho \"azops fake {version} $*\"\n");
                File.WriteAllText(System.IO.Path.Combine(publish, "azops.dll"), "fake runtime\n");
                File.WriteAllText(System.IO.Path.Combine(publish, "azops.pdb"), "symbols\n");
                File.WriteAllText(System.IO.Path.Combine(publish, $"only-{version}.txt"), version + "\n");
            }
            AzOpsPackager.Package(rid, publish, dir, version);
        }
    }

    // Publish one hand-made asset as release v<version>, with a .sha256 file that matches it.
    public void AddRelease(string version, string asset, byte[] content)
    {
        var dir = Directory.CreateDirectory(System.IO.Path.Combine(Work, "releases", "download", "v" + version)).FullName;
        File.WriteAllBytes(System.IO.Path.Combine(dir, asset), content);
        File.WriteAllText(System.IO.Path.Combine(dir, asset + ".sha256"), $"{AzOpsPackager.Sha256(System.IO.Path.Combine(dir, asset))}  {asset}\n");
    }

    public string NewCaseDir(string name) => Directory.CreateDirectory(System.IO.Path.Combine(Work, "cases", name + "-" + Guid.NewGuid().ToString("N")[..8])).FullName;

    public void Dispose()
    {
        Server.Dispose();
        try { TestFolders.Delete(Work); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}

// Versions a release can be asked for by, and values that are not one. install.sh, install.ps1, and
// package-azops.cs each take the first list and refuse the second.
public static class VersionCases
{
    public static readonly string[] Accepted =
        ["0.4.0", "v0.4.0", "10.20.30", "1.2.3-rc.1", "1.2.3+build.5", "1.2.3-rc.1+build.5", "v1.2.3-rc-2.x+b-1.c", "1.2.3-RC.1+Build"];

    public static readonly string[] Refused =
    [
        "1.2", "1.2.3.4", "1.2.3-", "1.2.3+", "1.2.3+a+b", "1.2.3+a-b+c", "1.2.3-rc.1+", "1.2.3rc1", "1.2.3-rc_1", "V1.2.3", "vv1.2.3", "x1.2.3",
        " 1.2.3", "1.2.3 ", "1.2.3\n", "\n1.2.3", "1.2.3-rc+build\n/x?y", "1.2.3\r", "1.2.3\t", "1.2.3-\u00e9", "\uff11.2.3", "1.2.3/x", "1.2.3?x", "1.2.3;x", "LATEST"
    ];
}

// Hand-made archives for the tests.
public static class TestArchives
{
    public static byte[] Zip(params (string Name, byte[] Content)[] entries)
    {
        var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (name, content) in entries)
            {
                // Stored, not compressed, so that Damaged can find the content.
                using var stream = zip.CreateEntry(name, CompressionLevel.NoCompression).Open();
                stream.Write(content);
            }
        return buffer.ToArray();
    }

    public static byte[] TarGz(params (string Name, byte[] Content)[] entries) =>
        TarGz(0, [.. entries.Select(e => (e.Name, (byte[]?)e.Content, (string?)null))]);

    // An entry with LinkTo is a symbolic link.
    public static byte[] TarGz(int _, (string Name, byte[]? Content, string? LinkTo)[] entries, UnixFileMode mode = (UnixFileMode)0b111_101_101) =>
        Gzip(Tar(entries, mode));

    // A tar file without extended headers, so that each entry is one header block and its content.
    public static byte[] Tar((string Name, byte[] Content)[] entries) =>
        Tar([.. entries.Select(e => (e.Name, (byte[]?)e.Content, (string?)null))], (UnixFileMode)0b111_101_101, TarEntryFormat.Ustar);

    private static byte[] Tar((string Name, byte[]? Content, string? LinkTo)[] entries, UnixFileMode mode, TarEntryFormat format = TarEntryFormat.Pax)
    {
        var buffer = new MemoryStream();
        using (var tar = new TarWriter(buffer, format, leaveOpen: true))
            foreach (var (name, content, linkTo) in entries)
            {
                TarEntry entry = format == TarEntryFormat.Pax
                    ? new PaxTarEntry(linkTo is null ? TarEntryType.RegularFile : TarEntryType.SymbolicLink, name)
                    : new UstarTarEntry(linkTo is null ? TarEntryType.RegularFile : TarEntryType.SymbolicLink, name);
                if (linkTo is null)
                {
                    entry.DataStream = new MemoryStream(content!);
                    entry.Mode = mode;
                }
                else
                    entry.LinkName = linkTo;
                tar.WriteEntry(entry);
            }
        return buffer.ToArray();
    }

    // Stored, not compressed, so that Damaged can find the content.
    public static byte[] Gzip(byte[] content)
    {
        var buffer = new MemoryStream();
        using (var gzip = new GZipStream(buffer, CompressionLevel.NoCompression, leaveOpen: true))
            gzip.Write(content);
        return buffer.ToArray();
    }

    // The same archive with "test-content" changed to "bad!-content" in the one file that holds it. Nothing else
    // changes, so the checksum the archive recorded for that content no longer matches.
    public static byte[] Damaged(byte[] archive)
    {
        var at = archive.AsSpan().IndexOf("test-content"u8);
        if (at < 0 || archive.AsSpan(at + 1).IndexOf("test-content"u8) >= 0)
            throw new InvalidOperationException("The archive must hold test-content exactly once, stored without compression");
        var damaged = (byte[])archive.Clone();
        "bad!"u8.CopyTo(damaged.AsSpan(at));
        return damaged;
    }
}
