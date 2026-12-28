#:property PublishAot=false
// Package azops publish directories as release assets. A .NET 10 file-based app:
//   dotnet run --file scripts/package-azops.cs -- --rid <rid> --input <publish-dir> --output <dist-dir> [--version <x.y.z>]
//   dotnet run --file scripts/package-azops.cs -- --offline --rid <rid> --input <publish-dir> --repo <repo-root> --output <dist-dir> --version <x.y.z>
//   dotnet run --file scripts/package-azops.cs -- --check <dist-dir> [--version <x.y.z>]
//   dotnet run --file scripts/package-azops.cs -- --check-asset <asset> [--version <x.y.z>]
// Writes azops-<rid> or azure-sre-offline-<rid> archives (.tar.gz on macOS/Linux, .zip on Windows),
// their .sha256 files, and SHA256SUMS. Packaging stops when publish output names a folder of the build machine.
// --check is for a directory that collects the assets of every RID. It fails unless each one is there, matches
// its .sha256, and can be read to the end with nothing after it: every entry has the length and the checksum the
// archive records, a ZIP file ends with its directory, a gzip file is one member, every tar header has its checksum, the
// executable is built for the RID, VERSION is there (and is --version when that is given), all assets have one
// version, and no entry is a link, a duplicate, debug symbols, the installers' marker, or a path that leaves the
// install folder. Offline archives also carry a manifest of the plugin payload and both installers, each the
// script next to this file with its one mode line changed from online to offline, and nothing else changed.
// tests/Release.Tests compiles this file with AZOPS_TESTS defined.
using System.Diagnostics;
using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

#if !AZOPS_TESTS
try
{
    return AzOpsPackager.Run(args, Console.Out);
}
catch (AzOpsPackager.UsageError ex)
{
    Console.Error.WriteLine($"package-azops: {ex.Message}");
    return 2;
}
#endif

internal static class AzOpsPackager
{
    public sealed class UsageError(string message) : Exception(message);

    public static readonly string[] Rids = ["osx-arm64", "osx-x64", "linux-x64", "linux-arm64", "win-x64", "win-arm64"];
    private const string Usage = """
        Usage: package-azops.cs --rid <rid> --input <publish-dir> --output <dist-dir> [--version <x.y.z>]
               package-azops.cs --offline --rid <rid> --input <publish-dir> --repo <repo-root> --output <dist-dir> --version <x.y.z>
               package-azops.cs (--check <dist-dir> | --check-asset <asset>) [--version <x.y.z>]
        """;
    private const string Plugin = ".github/plugins/azure-sre";
    private const string Marketplace = ".github/plugin/marketplace.json";
    private const string PublishOut = Plugin + "/tools/azops/out";
    private const string Manifest = "MANIFEST.sha256";
    // Unix builds start these from the archive, so they keep the execute bit even when packaged on Windows.
    private static readonly string[] Executables = ["azops", "createdump"];

    public static int Run(string[] args, TextWriter output)
    {
        string? rid = null, input = null, dist = null, version = null, check = null, checkAsset = null, repo = null;
        var offline = false;
        for (var i = 0; i < args.Length; i++)
        {
            string Next() => i + 1 < args.Length ? args[++i] : throw new UsageError($"{args[i]} needs a value. {Usage}");
            switch (args[i])
            {
                case "--rid": rid = Next(); break;
                case "--input": input = Next(); break;
                case "--output": dist = Next(); break;
                case "--version": version = Next(); break;
                case "--check": check = Next(); break;
                case "--check-asset": checkAsset = Next(); break;
                case "--offline": offline = true; break;
                case "--repo": repo = Next(); break;
                case "-h" or "--help": output.WriteLine(Usage); return 0;
                default: throw new UsageError($"Unknown option {args[i]}. {Usage}");
            }
        }
        if (version is not null && !IsReleaseVersion(version))
            throw new UsageError($"--version {version.ReplaceLineEndings(" ")} isn't a version such as 1.2.3, 1.2.3-rc.1 or 1.2.3+build.5. {Usage}");
        if (check is not null || checkAsset is not null)
        {
            if (rid is not null || input is not null || dist is not null || repo is not null || offline || (check is not null && checkAsset is not null))
                throw new UsageError(Usage);
            var problems = check is not null ? Check(check, version) : CheckAsset(checkAsset!, version);
            foreach (var problem in problems)
                output.WriteLine(problem);
            if (problems.Count == 0)
                output.WriteLine(check is not null ? Path.Combine(Path.GetFullPath(check), "SHA256SUMS") : Path.GetFullPath(checkAsset!));
            return problems.Count == 0 ? 0 : 1;
        }
        if (rid is null || input is null || (offline ? repo is null || version is null : repo is not null) || dist is null)
            throw new UsageError(Usage);
        var path = offline ? PackageOffline(rid, input, repo!, dist, version!) : Package(rid, input, dist, version);
        output.WriteLine(path);
        return 0;
    }

    /// <summary>
    /// The version of a release, as scripts/install.sh and scripts/install.ps1 take it: x.y.z, then a prerelease part,
    /// then build metadata, with or without a leading v. The whole text is checked, and only ASCII counts.
    /// </summary>
    public static bool IsReleaseVersion(string version) =>
        Regex.IsMatch(version, @"\Av?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?\z");

    public static string AssetName(string rid, bool offline = false) => !Rids.Contains(rid)
        ? throw new UsageError($"Unsupported RID {rid}; use one of: {string.Join(' ', Rids)}")
        : (offline ? "azure-sre-offline-" : "azops-") + rid + (IsWindowsRid(rid) ? ".zip" : ".tar.gz");

    private static bool IsWindowsRid(string rid) => rid.StartsWith("win-", StringComparison.Ordinal);
    private static string ExeName(string rid) => IsWindowsRid(rid) ? "azops.exe" : "azops";

    private sealed record ArchiveFile(string Name, string? Source, byte[]? Content, UnixFileMode Mode)
    {
        public static ArchiveFile FromDisk(string name, string file, UnixFileMode mode) => new(name, file, null, mode);
        public static ArchiveFile FromText(string name, string text) => new(name, null, Encoding.UTF8.GetBytes(text), Normal);
        public Stream Open() => Source is null ? new MemoryStream(Content!) : File.OpenRead(Source);
    }

    // The one line of each installer that says where it installs from. In the repository it is the online line.
    private static readonly (string Name, string Online, string Offline)[] Installers =
    [
        ("install.sh", "mode=online", "mode=offline"),
        ("install.ps1", "$script:AzOpsInstallMode = 'online'", "$script:AzOpsInstallMode = 'offline'"),
    ];

    /// <summary>
    /// The installer that goes into an offline archive: scripts/install.sh or scripts/install.ps1 with its mode
    /// line changed to offline. Every other byte stays as it is. The script must have that line exactly once.
    /// </summary>
    public static byte[] OfflineInstaller(string name, byte[] script)
    {
        var (_, online, offline) = Installers.Single(i => i.Name == name);
        // Latin-1 keeps every byte, and the two lines are ASCII.
        var lines = Encoding.Latin1.GetString(script).Split('\n');
        var found = lines.Count(l => l == online);
        if (found != 1 || lines.Contains(offline))
            throw new UsageError($"scripts/{name} must have the line \"{online}\" exactly once, and no line \"{offline}\"; not packaging.");
        return Encoding.Latin1.GetBytes(string.Join('\n', lines.Select(l => l == online ? offline : l)));
    }

    public static string Package(string rid, string input, string dist, string? version = null)
    {
        var asset = AssetName(rid);
        var files = PublishFiles(input, rid);
        if (!string.IsNullOrWhiteSpace(version))
            files.Add(ArchiveFile.FromText("VERSION", version.Trim().TrimStart('v') + "\n"));
        return WriteAsset(dist, asset, files);
    }

    public static string PackageOffline(string rid, string input, string repo, string dist, string version)
    {
        var asset = AssetName(rid, offline: true);
        var root = OfflineRoot(rid);
        var plain = version.TrimStart('v');
        repo = Path.GetFullPath(repo);
        var payload = TrackedPluginFiles(repo);
        foreach (var name in new[] { Marketplace, Plugin + "/plugin.json" })
        {
            var metadata = payload.SingleOrDefault(f => f.Name == name) ?? throw new UsageError($"{name} isn't tracked.");
            try
            {
                if (MetadataVersion(File.ReadAllBytes(metadata.Source!), name == Marketplace) != plain)
                    throw new UsageError($"{name}: azure-sre version must match --version {plain}.");
            }
            catch (JsonException)
            {
                throw new UsageError($"{name} isn't valid JSON.");
            }
        }
        var publish = PublishFiles(input, rid, repo);
        var exe = publish.Single(f => f.Name == ExeName(rid));
        using (var stream = exe.Open())
        {
            var header = new byte[StartLength];
            var length = stream.ReadAtLeast(header.AsSpan(), header.Length, false);
            if (ExecutableRid(header[..length]) is var built && built != rid)
                throw new UsageError($"{exe.Name} is built for {built ?? "an unknown platform"}, not {rid}.");
        }
        payload.AddRange(publish.Select(f => f with { Name = $"{PublishOut}/{f.Name}" }));
        payload.Add(ArchiveFile.FromText($"{PublishOut}/VERSION", plain + "\n"));
        payload.Add(ArchiveFile.FromText("VERSION", plain + "\n"));
        payload.Add(ArchiveFile.FromText("RID", rid + "\n"));
        var manifest = new StringBuilder();
        foreach (var file in payload.OrderBy(f => f.Name, StringComparer.Ordinal))
        {
            using var content = file.Open();
            manifest.Append($"{Convert.ToHexStringLower(SHA256.HashData(content))}  {file.Name}\n");
        }
        payload.Add(ArchiveFile.FromText(Manifest, manifest.ToString()));

        var files = payload.Select(f => f with { Name = $"{root}/payload/{f.Name}" }).ToList();
        foreach (var (name, _, _) in Installers)
            files.Add(new ArchiveFile($"{root}/{name}", null, OfflineInstaller(name, File.ReadAllBytes(RepoFile(repo, "scripts/" + name))), name == "install.sh" ? Exec : Normal));
        files.Add(ArchiveFile.FromText($"{root}/README.txt", """
            Install azure-sre offline

            Put Azure CLI (az) and GitHub Copilot CLI (copilot) on PATH before you install.
            This package doesn't include or download either CLI.

            In this folder, run:
              macOS or Linux: sh install.sh
              Windows: powershell -ExecutionPolicy Bypass -File .\install.ps1

            To uninstall, add --uninstall on macOS or Linux, or -Uninstall on Windows.

            """.ReplaceLineEndings("\n")));
        return WriteAsset(dist, asset, files);
    }

    private static List<ArchiveFile> TrackedPluginFiles(string repo)
    {
        var start = new ProcessStartInfo("git") { WorkingDirectory = repo, UseShellExecute = false, RedirectStandardOutput = true, StandardOutputEncoding = Encoding.UTF8 };
        foreach (var arg in new[] { "ls-files", "--cached", "--stage", "-z", "--", Marketplace, Plugin + "/" })
            start.ArgumentList.Add(arg);
        using var git = Process.Start(start) ?? throw new UsageError("Couldn't start git to list tracked plugin files.");
        var tracked = git.StandardOutput.ReadToEnd();
        git.WaitForExit();
        if (git.ExitCode != 0)
            throw new UsageError("git ls-files failed; --repo must point to the repository root.");

        var files = new List<ArchiveFile>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in tracked.Split('\0', StringSplitOptions.RemoveEmptyEntries))
        {
            var fields = item.Split('\t', 2);
            var mode = fields[0].Split(' ');
            var name = fields[1];
            if (!SafePath(name) || HasMarker(name) || name.StartsWith(PublishOut + "/", StringComparison.OrdinalIgnoreCase) ||
                name.Equals(PublishOut, StringComparison.OrdinalIgnoreCase))
                throw new UsageError($"Unsupported tracked plugin path: {name.ReplaceLineEndings(" ")}.");
            if (mode[0] is not ("100644" or "100755") || mode[2] != "0" || !seen.Add(name))
                throw new UsageError($"{name}: expected one tracked regular file (no links or unmerged entries).");
            files.Add(ArchiveFile.FromDisk(name, RepoFile(repo, name), mode[0] == "100755" ? Exec : Normal));
        }
        return files;
    }

    private static string RepoFile(string repo, string name)
    {
        var path = repo;
        foreach (var part in name.Split('/'))
        {
            path = Path.Combine(path, part);
            if (!Path.Exists(path) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new UsageError($"{name}: missing file or link in the checkout.");
        }
        if (!File.Exists(path))
            throw new UsageError($"{name}: not a file in the checkout.");
        return path;
    }

    private static List<ArchiveFile> PublishFiles(string input, string rid, string? repo = null)
    {
        var exe = ExeName(rid);
        input = Path.GetFullPath(input);
        if (!File.Exists(Path.Combine(input, exe)))
            throw new UsageError($"{exe} not found in {input}; publish azops for {rid} first.");

        IEnumerable<string> Walk(string dir)
        {
            foreach (var path in Directory.EnumerateFileSystemEntries(dir))
            {
                var attributes = File.GetAttributes(path);
                if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Device)) != 0)
                    throw new UsageError($"{path}: the publish folder must not contain links or special files.");
                if ((attributes & FileAttributes.Directory) == 0)
                    yield return path;
                else
                    foreach (var file in Walk(path))
                        yield return file;
            }
        }

        var files = new List<ArchiveFile>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var source in Walk(input).Order(StringComparer.Ordinal))
        {
            var name = Path.GetRelativePath(input, source).Replace(Path.DirectorySeparatorChar, '/');
            if (name.EndsWith(".pdb", StringComparison.OrdinalIgnoreCase) || name == "VERSION")
                continue;
            if (!SafePath(name) || HasMarker(name) || !seen.Add(name))
                throw new UsageError($"{name.ReplaceLineEndings(" ")}: unsafe or duplicate publish path.");
            if (BuildFolderIn(File.ReadAllBytes(source), input, repo) is { } folder)
                throw new UsageError($"{name} names a folder of this machine ({folder}); not packaging. A Release build of AzOps.csproj maps such paths away.");
            files.Add(ArchiveFile.FromDisk(name, source, Mode(source, name)));
        }
        return files;
    }

    private static string WriteAsset(string dist, string asset, List<ArchiveFile> files)
    {
        Directory.CreateDirectory(dist);
        var target = Path.Combine(Path.GetFullPath(dist), asset);
        File.Delete(target);
        if (asset.EndsWith(".zip", StringComparison.Ordinal))
            WriteZip(target, files);
        else
            WriteTarGz(target, files);

        File.WriteAllText(target + ".sha256", $"{Sha256(target)}  {asset}\n");
        WriteSums(Path.GetDirectoryName(target)!);
        return target;
    }

    public static string Sha256(string file)
    {
        using var stream = File.OpenRead(file);
        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }

    // The folders a build of this repository could have recorded: the repository, the current folder, the publish
    // folder, and the CI workspace. The user's home folder isn't one of them: the .NET runtime's own files name
    // the folders of the machines that built the runtime, and on a hosted macOS runner those start with its home.
    private static string? BuildFolderIn(byte[] content, string input, string? repo, [System.Runtime.CompilerServices.CallerFilePath] string script = "")
    {
        var folders = new[] { Path.GetDirectoryName(Path.GetDirectoryName(script)), Environment.CurrentDirectory, input, repo, Environment.GetEnvironmentVariable("GITHUB_WORKSPACE") }
            .Where(f => f is { Length: > 3 }).Select(f => f!.TrimEnd('/', '\\')).Distinct();
        foreach (var folder in folders)
            foreach (var encoding in new Encoding[] { Encoding.UTF8, Encoding.Unicode })
                if (content.AsSpan().IndexOf(encoding.GetBytes(folder)) >= 0)
                    return folder;
        return null;
    }

    // Returns what's wrong with a directory that should hold the assets of every RID. Writes SHA256SUMS when nothing is.
    public static List<string> Check(string dist, string? version = null)
    {
        var problems = new List<string>();
        var expected = string.IsNullOrWhiteSpace(version) ? null : version.Trim().TrimStart('v');
        var versions = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var offline in new[] { false, true })
            foreach (var rid in Rids)
                problems.AddRange(CheckAsset(Path.Combine(dist, AssetName(rid, offline)), rid, offline, expected, versions));
        if (versions.Count > 1)
            problems.Add($"the assets have different versions: {string.Join(", ", versions)}");
        if (problems.Count == 0)
            WriteSums(dist);
        return problems;
    }

    public static List<string> CheckAsset(string asset, string? version = null)
    {
        var name = Path.GetFileName(asset);
        foreach (var rid in Rids)
            foreach (var offline in new[] { false, true })
                if (name == AssetName(rid, offline))
                    return CheckAsset(asset, rid, offline, version?.TrimStart('v'), new(StringComparer.Ordinal));
        throw new UsageError($"{name}: not a supported release asset name.");
    }

    private static List<string> CheckAsset(string asset, string rid, bool offline, string? expected, SortedSet<string> versions)
    {
        var name = Path.GetFileName(asset);
        if (!File.Exists(asset) || !File.Exists(asset + ".sha256"))
            return [$"{name}: the asset or its .sha256 file is missing"];
        var problems = new List<string>();
        if (File.ReadAllText(asset + ".sha256") != $"{Sha256(asset)}  {name}\n")
            problems.Add($"{name}: .sha256 doesn't match the asset");
        problems.AddRange(Inspect(asset, rid, offline, expected, versions).Select(p => $"{name}: {p}"));
        return problems;
    }

    private sealed record Entry(string Name, bool Regular, bool Directory, long Length, byte[] Start, UnixFileMode Mode, string? Hash);

    // Reads one archive to the end and returns what's wrong with it.
    private static List<string> Inspect(string asset, string rid, bool offline, string? expected, SortedSet<string> versions)
    {
        var problems = new List<string>();
        var windows = asset.EndsWith(".zip", StringComparison.Ordinal);
        List<Entry> entries;
        try
        {
            var payload = offline ? $"{OfflineRoot(rid)}/payload/" : null;
            entries = windows ? ReadZip(asset, problems, payload) : ReadTarGz(asset, problems, payload);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or FormatException or ArgumentException or NotSupportedException)
        {
            problems.Add($"the archive can't be read to the end ({ex.Message})");
            return problems;
        }

        foreach (var name in entries.GroupBy(e => offline ? EntryPath(e) : e.Name, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).Select(g => g.Key))
            problems.Add($"{name} is there more than once");
        var root = offline ? OfflineRoot(rid) : "";
        foreach (var entry in entries)
        {
            var name = offline ? EntryPath(entry) : entry.Name;
            if (!entry.Regular && !(offline && entry.Directory))
                problems.Add($"{entry.Name} isn't a regular file");
            if (!SafePath(name) || (offline && !(name == root && entry.Directory) && !name.StartsWith(root + "/", StringComparison.Ordinal)))
                problems.Add($"{entry.Name} isn't a path inside the install folder");
            if (HasMarker(name))
                problems.Add(".azops-install is the installers' marker and can't be in an archive");
            if ((!offline || name.StartsWith($"{root}/payload/{PublishOut}/", StringComparison.Ordinal)) &&
                name.EndsWith(".pdb", StringComparison.OrdinalIgnoreCase))
                problems.Add($"{entry.Name} is debug symbols");
        }
        if (offline)
        {
            InspectOffline(entries, rid, root, expected, versions, problems);
            return problems;
        }

        var exe = entries.FirstOrDefault(e => e.Name == ExeName(rid));
        if (exe is null)
            problems.Add($"{(windows ? "azops.exe" : "azops")} is missing");
        else
        {
            if (ExecutableRid(exe.Start) is var built && built != rid)
                problems.Add($"{exe.Name} is built for {built ?? "an unknown platform"}, not {rid}");
            if (!windows && (exe.Mode & UnixFileMode.UserExecute) == 0)
                problems.Add($"{exe.Name} isn't executable");
        }

        var versionFile = entries.FirstOrDefault(e => e.Name == "VERSION");
        if (versionFile is null)
            problems.Add("VERSION is missing");
        else
        {
            var text = Encoding.UTF8.GetString(versionFile.Start);
            // The same rule as the installers: they write this version into their marker.
            if (versionFile.Length != versionFile.Start.Length || !Regex.IsMatch(text, @"\A[0-9A-Za-z][0-9A-Za-z.+-]*\n\z"))
                problems.Add("VERSION isn't one line with a version");
            else if (expected is not null && text != expected + "\n")
                problems.Add($"VERSION is {text.Trim()}, not {expected}");
            else
                versions.Add(text.Trim());
        }
        return problems;
    }

    private static string OfflineRoot(string rid) => $"azure-sre-offline-{rid}";
    private static string EntryPath(Entry entry) => entry.Directory && entry.Name.EndsWith('/') ? entry.Name[..^1] : entry.Name;
    private static bool SafePath(string name) =>
        name.IndexOfAny(['\\', ':', '\r', '\n', '\0']) < 0 && name.Split('/').All(p => p is not ("" or "." or ".."));
    private static bool HasMarker(string name) => name.Split('/').Contains(".azops-install", StringComparer.OrdinalIgnoreCase);

    private static string? MetadataVersion(byte[] bytes, bool marketplace)
    {
        // A checkout can have a UTF-8 BOM, which the installers leave intact.
        using var json = JsonDocument.Parse(bytes.AsMemory(bytes.AsSpan().StartsWith("\uFEFF"u8) ? 3 : 0));
        var plugin = json.RootElement;
        static string? Text(JsonElement json, string key) =>
            json.ValueKind == JsonValueKind.Object && json.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String
                ? value.GetString() : null;
        if (marketplace)
        {
            if (plugin.ValueKind != JsonValueKind.Object || !plugin.TryGetProperty("plugins", out var list) || list.ValueKind != JsonValueKind.Array)
                return null;
            var matches = list.EnumerateArray().Where(p => Text(p, "name") == "azure-sre").ToArray();
            if (matches.Length != 1)
                return null;
            plugin = matches[0];
        }
        return Text(plugin, "version");
    }

    private static void InspectOffline(List<Entry> entries, string rid, string root, string? expected, SortedSet<string> versions, List<string> problems)
    {
        var prefix = $"{root}/payload/";
        var files = entries.Where(e => e.Regular).ToLookup(e => e.Name, StringComparer.Ordinal);
        Entry? Require(string name)
        {
            var entry = files[name].FirstOrDefault();
            if (entry is null)
                problems.Add($"{name} is missing");
            return entry;
        }
        static string Text(Entry entry) => Encoding.UTF8.GetString(entry.Start);
        var installer = Require($"{root}/install.sh");
        Require($"{root}/install.ps1");
        foreach (var (name, _, _) in Installers)
            if (files[$"{root}/{name}"].FirstOrDefault() is { } packaged &&
                !(packaged.Length == packaged.Start.Length && packaged.Start.AsSpan().SequenceEqual(OfflineInstaller(name, InstallerSource(name)))))
                problems.Add($"{name} isn't scripts/{name} with only its mode line changed to offline");
        Require($"{root}/README.txt");
        var version = Require(prefix + "VERSION");
        var runtime = Require(prefix + "RID");
        var manifest = Require(prefix + Manifest);
        var exe = Require(prefix + PublishOut + "/" + ExeName(rid));
        var publishedVersion = Require(prefix + PublishOut + "/VERSION");
        var marketplace = Require(prefix + Marketplace);
        var plugin = Require(prefix + Plugin + "/plugin.json");

        if (runtime is not null && (runtime.Length != runtime.Start.Length || Text(runtime) != rid + "\n"))
            problems.Add($"payload/RID doesn't match {rid}");
        if (exe is not null && ExecutableRid(exe.Start) is var built && built != rid)
            problems.Add($"{exe.Name} is built for {built ?? "an unknown platform"}, not {rid}");
        if (!IsWindowsRid(rid))
            foreach (var file in new[] { installer, exe, files[prefix + PublishOut + "/createdump"].FirstOrDefault() })
                if (file is not null && file.Mode != Exec)
                    problems.Add($"{file.Name} must have mode 755");

        if (version is not null)
        {
            var text = Text(version);
            var plain = text.TrimEnd('\n');
            if (version.Length != version.Start.Length || text != plain + "\n" || plain.StartsWith('v') || !IsReleaseVersion(plain))
                problems.Add("payload/VERSION isn't one line with a version without a leading v");
            else
            {
                if (expected is not null && plain != expected)
                    problems.Add($"payload/VERSION is {plain}, not {expected}");
                versions.Add(plain);
                if (publishedVersion is not null && (publishedVersion.Length != publishedVersion.Start.Length || Text(publishedVersion) != text))
                    problems.Add($"{publishedVersion.Name} doesn't match payload/VERSION");
                foreach (var entry in new[] { marketplace, plugin }.OfType<Entry>())
                {
                    try
                    {
                        if (MetadataVersion(entry.Start, entry == marketplace) != plain)
                            problems.Add($"{entry.Name}: azure-sre version doesn't match payload/VERSION");
                    }
                    catch (JsonException)
                    {
                        problems.Add($"{entry.Name} isn't valid JSON");
                    }
                }
            }
        }

        var directories = new HashSet<string>(StringComparer.Ordinal);
        foreach (var file in files.Select(g => g.Key))
        {
            if (!file.StartsWith(prefix, StringComparison.Ordinal) && file != $"{root}/install.sh" &&
                file != $"{root}/install.ps1" && file != $"{root}/README.txt")
                problems.Add($"{file} is outside the payload and isn't an installer or README");
            var name = file;
            while (name.LastIndexOf('/') is var slash and >= 0)
            {
                name = name[..slash];
                if (!directories.Add(name)) break;
            }
        }
        foreach (var directory in entries.Where(e => e.Directory && !directories.Contains(EntryPath(e))))
            problems.Add($"{directory.Name} isn't a parent of a package file");
        var parentNames = new HashSet<string>(directories, StringComparer.OrdinalIgnoreCase);
        if (parentNames.Count != directories.Count || files.Any(g => parentNames.Contains(g.Key)))
            problems.Add("package files and folders have conflicting paths");

        if (manifest is not null)
        {
            var lines = Text(manifest).Split('\n');
            var payload = entries.Where(e => e.Regular && e.Name.StartsWith(prefix, StringComparison.Ordinal) && e.Name != manifest.Name)
                .OrderBy(e => e.Name, StringComparer.Ordinal).ToArray();
            if (lines.Length != payload.Length + 1 || lines[^1] != "" ||
                payload.Where((e, i) => lines[i].Length < 66 ||
                    !lines[i].AsSpan(0, 64).Equals(e.Hash, StringComparison.OrdinalIgnoreCase) ||
                    !lines[i].AsSpan(64).SequenceEqual("  " + e.Name[prefix.Length..])).Any())
                problems.Add("payload/MANIFEST.sha256 doesn't match the payload files in ordinal path order");
        }
    }

    private const int StartLength = 4096;

    // The installers next to this file, which an offline archive's installers are compared with.
    private static byte[] InstallerSource(string name, [System.Runtime.CompilerServices.CallerFilePath] string script = "")
    {
        var source = Path.Combine(Path.GetDirectoryName(script) ?? "", name);
        return File.Exists(source) ? File.ReadAllBytes(source) : throw new UsageError($"{source} not found; run --check from a checkout.");
    }

    // The files that are compared whole: the rest is checked by its start and its hash.
    private static int CaptureLength(string name, string? payload) =>
        payload is not null && (name == payload + Manifest || name == payload + Marketplace || name == payload + Plugin + "/plugin.json" ||
            Installers.Any(i => name == payload[..^"payload/".Length] + i.Name))
            ? int.MaxValue : StartLength;

    // Every entry is read to its end. The length and the CRC-32 of what was read must be the ones the archive records.
    private static List<Entry> ReadZip(string asset, List<string> problems, string? payload)
    {
        var entries = new List<Entry>();
        // The packager writes no archive comment, so the directory's end record is the last 22 bytes of the file.
        // Anything after it, or a comment, is not something the packager wrote. The record says where the directory
        // starts and how long it is: the directory must end where the record starts, in one file, not in parts.
        var listed = -1;
        using (var file = File.OpenRead(asset))
        {
            var end = new byte[22];
            if (file.Length < end.Length)
                throw new InvalidDataException("it is too short to be a ZIP file");
            file.Position = file.Length - end.Length;
            file.ReadExactly(end);
            if (BitConverter.ToUInt32(end, 0) != 0x06054b50 || BitConverter.ToUInt16(end, 20) != 0)
                problems.Add("the ZIP file doesn't end with its directory: there is a comment or other data after it");
            else if (BitConverter.ToUInt16(end, 4) != 0 || BitConverter.ToUInt16(end, 6) != 0 || BitConverter.ToUInt16(end, 8) != BitConverter.ToUInt16(end, 10)
                || (long)BitConverter.ToUInt32(end, 16) + BitConverter.ToUInt32(end, 12) != file.Length - end.Length)
                problems.Add("the ZIP directory isn't where its end record says: the file has other data, or the record is damaged");
            else
                listed = BitConverter.ToUInt16(end, 10);
        }
        using var zip = ZipFile.OpenRead(asset);
        if (listed >= 0 && zip.Entries.Count != listed)
            problems.Add($"the ZIP file has {zip.Entries.Count} entries; its end record says {listed}");
        foreach (var entry in zip.Entries)
        {
            using var content = entry.Open();
            var (length, crc, start, hash) = ReadToEnd(content, CaptureLength(entry.FullName, payload), payload is not null);
            if (length != entry.Length)
                problems.Add($"{entry.FullName} is {length} bytes; the archive records {entry.Length}");
            else if (crc != entry.Crc32)
                problems.Add($"{entry.FullName} doesn't have the checksum the archive records");
            // A name that ends in a slash is a folder, and a Unix link is marked in the high bits of the attributes.
            var kind = (entry.ExternalAttributes >> 16) & 0xF000;
            var special = (entry.ExternalAttributes & (int)(FileAttributes.ReparsePoint | FileAttributes.Device)) != 0;
            var directory = !special && entry.FullName.EndsWith('/') && kind is 0 or 0x4000 && length == 0;
            var regular = !special && !entry.FullName.EndsWith('/') && kind is 0 or 0x8000 &&
                (entry.ExternalAttributes & (int)FileAttributes.Directory) == 0;
            entries.Add(new Entry(entry.FullName, regular, directory, length, start, default, hash));
        }
        return entries;
    }

    // One gzip member with the header the packager writes, then the CRC-32 and the length of what it holds, then the
    // end of the file. Some tar programs don't compare the two, and .NET reads a file that was cut short, or that has
    // more data after the member, without an error. So unpack the member alone and compare here, then check the tar.
    private static List<Entry> ReadTarGz(string asset, List<string> problems, string? payload)
    {
        var entries = new List<Entry>();
        var bytes = File.ReadAllBytes(asset);
        if (bytes.Length < 18 || bytes[0] != 0x1F || bytes[1] != 0x8B || bytes[2] != 8)
            throw new InvalidDataException("it isn't a gzip file");
        if (bytes[3] != 0)
            throw new InvalidDataException("its gzip header has fields the packager doesn't write");
        var tarBytes = new MemoryStream();
        // Handing over one byte at a time shows where the compressed data ends: nothing is read past it.
        var compressed = new OneByteAtATime(new MemoryStream(bytes, 10, bytes.Length - 10));
        using (var deflate = new DeflateStream(compressed, CompressionMode.Decompress))
        {
            // Read, not CopyTo: CopyTo hands the whole input over, also what follows the compressed data.
            var buffer = new byte[81920];
            int read;
            while ((read = deflate.Read(buffer, 0, buffer.Length)) > 0)
                tarBytes.Write(buffer, 0, read);
        }
        var trailer = 10 + compressed.Count;
        if (trailer + 8 != bytes.Length)
            problems.Add("the gzip file doesn't end after its one member: it is cut short or has more data");
        else
        {
            tarBytes.Position = 0;
            var (length, crc, _, _) = ReadToEnd(tarBytes);
            if (BitConverter.ToUInt32(bytes, (int)trailer + 4) != (uint)length || BitConverter.ToUInt32(bytes, (int)trailer) != crc)
                problems.Add("the content doesn't have the length and checksum the gzip file records");
        }
        CheckTarBlocks(tarBytes.GetBuffer().AsSpan(0, (int)tarBytes.Length), problems);
        tarBytes.Position = 0;
        using var tar = new TarReader(tarBytes);
        while (tar.GetNextEntry() is { } entry)
        {
            var regular = entry.EntryType is TarEntryType.RegularFile or TarEntryType.V7RegularFile;
            using var empty = entry.DataStream is null ? new MemoryStream() : null;
            var (length, _, start, hash) = ReadToEnd(entry.DataStream ?? empty!, CaptureLength(entry.Name, payload), payload is not null && regular);
            if (length != entry.Length)
                problems.Add($"{entry.Name} is {length} bytes; the archive records {entry.Length}");
            entries.Add(new Entry(entry.Name, regular, entry.EntryType == TarEntryType.Directory && length == 0, length, start, entry.Mode, hash));
        }
        return entries;
    }

    // Walks the 512-byte blocks of a tar file. Each header holds the sum of its own bytes, which .NET doesn't
    // compare and tar programs do. The archive ends with two blocks of zeros, and only zeros follow them.
    private static void CheckTarBlocks(ReadOnlySpan<byte> tar, List<string> problems)
    {
        const int block = 512;
        long at = 0;
        while (true)
        {
            if (at + block > tar.Length)
            {
                problems.Add("the tar file is cut short: it has no end marker");
                return;
            }
            var header = tar.Slice((int)at, block);
            if (header.IndexOfAnyExcept((byte)0) < 0)
                break;
            // The sum counts the eight bytes of the checksum field itself as spaces.
            var sum = 8 * ' ';
            for (var i = 0; i < block; i++)
                sum += i is >= 148 and < 156 ? 0 : header[i];
            if (Octal(header.Slice(148, 8)) != sum)
            {
                problems.Add($"the tar header at byte {at} doesn't have the checksum it records");
                return;
            }
            if (Octal(header.Slice(124, 12)) is not { } size)
            {
                problems.Add($"the tar header at byte {at} doesn't record a size");
                return;
            }
            at += block + (size + block - 1) / block * block;
        }
        if (tar.Length - at < 2 * block || tar[(int)at..].IndexOfAnyExcept((byte)0) >= 0)
            problems.Add("the tar file has data after its end marker, or the marker is incomplete");
    }

    // A tar number: octal digits, with spaces and zero bytes around them.
    private static long? Octal(ReadOnlySpan<byte> field)
    {
        var text = Encoding.ASCII.GetString(field).Trim(' ', '\0');
        try { return text.Length == 0 ? null : Convert.ToInt64(text, 8); }
        catch (FormatException) { return null; }
    }

    private sealed class OneByteAtATime(Stream inner) : Stream
    {
        public long Count { get; private set; }
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> buffer)
        {
            var read = buffer.Length == 0 ? 0 : inner.Read(buffer[..1]);
            Count += read;
            return read;
        }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private static readonly uint[] CrcTable = [.. Enumerable.Range(0, 256).Select(n =>
    {
        var value = (uint)n;
        for (var bit = 0; bit < 8; bit++)
            value = (value & 1) != 0 ? 0xEDB88320u ^ (value >> 1) : value >> 1;
        return value;
    })];

    private static (long Length, uint Crc, byte[] Start, string? Hash) ReadToEnd(Stream content, int captureLength = StartLength, bool hash = false)
    {
        var buffer = new byte[81920];
        using var start = new MemoryStream();
        using var sha = hash ? IncrementalHash.CreateHash(HashAlgorithmName.SHA256) : null;
        long length = 0;
        var crc = 0xFFFFFFFFu;
        int read;
        while ((read = content.Read(buffer, 0, buffer.Length)) > 0)
        {
            if (start.Length < captureLength)
                start.Write(buffer, 0, (int)Math.Min(read, captureLength - start.Length));
            sha?.AppendData(buffer, 0, read);
            for (var i = 0; i < read; i++)
                crc = CrcTable[(crc ^ buffer[i]) & 0xFF] ^ (crc >> 8);
            length += read;
        }
        return (length, ~crc, start.ToArray(), sha is null ? null : Convert.ToHexStringLower(sha.GetHashAndReset()));
    }

    // The RID an executable is built for, read from its header: PE on Windows, ELF on Linux, Mach-O on macOS.
    private static string? ExecutableRid(byte[] start)
    {
        if (start.Length < 64)
            return null;
        if (start[0] == 'M' && start[1] == 'Z')
        {
            var pe = BitConverter.ToInt32(start, 0x3C);
            if (pe < 0 || pe > start.Length - 6 || BitConverter.ToUInt32(start, pe) != 0x00004550)
                return null;
            return BitConverter.ToUInt16(start, pe + 4) switch { 0x8664 => "win-x64", 0xAA64 => "win-arm64", _ => null };
        }
        if (BitConverter.ToUInt32(start, 0) == 0x464C457F)
            return BitConverter.ToUInt16(start, 18) switch { 62 => "linux-x64", 183 => "linux-arm64", _ => null };
        if (BitConverter.ToUInt32(start, 0) == 0xFEEDFACF)
            return BitConverter.ToUInt32(start, 4) switch { 0x01000007 => "osx-x64", 0x0100000C => "osx-arm64", _ => null };
        return null;
    }

    // The source archive has its own checksum and isn't part of SHA256SUMS.
    public static void WriteSums(string dist)
    {
        var lines = Rids.SelectMany(rid => new[] { AssetName(rid), AssetName(rid, offline: true) })
            .Order(StringComparer.Ordinal).Select(name => Path.Combine(dist, name + ".sha256")).Where(File.Exists)
            .Select(f => File.ReadAllText(f).Trim()).Where(l => l.Length > 0);
        File.WriteAllText(Path.Combine(dist, "SHA256SUMS"), string.Join('\n', lines) + "\n");
    }

    private static void WriteZip(string target, List<ArchiveFile> files)
    {
        using var zip = ZipFile.Open(target, ZipArchiveMode.Create);
        foreach (var file in files)
        {
            if (file.Source is { } source)
                zip.CreateEntryFromFile(source, file.Name, CompressionLevel.Optimal);
            else
            {
                using var content = file.Open();
                using var writer = zip.CreateEntry(file.Name).Open();
                content.CopyTo(writer);
            }
        }
    }

    private static void WriteTarGz(string target, List<ArchiveFile> files)
    {
        using var stream = File.Create(target);
        using var gzip = new GZipStream(stream, CompressionLevel.Optimal);
        using var tar = new TarWriter(gzip, TarEntryFormat.Pax);
        foreach (var file in files)
        {
            using var content = file.Open();
            var entry = new PaxTarEntry(TarEntryType.RegularFile, file.Name)
            {
                Mode = file.Mode,
                ModificationTime = file.Source is { } source ? File.GetLastWriteTimeUtc(source) : DateTimeOffset.UtcNow,
                Uid = 0, Gid = 0, UserName = "", GroupName = "",
                DataStream = content
            };
            tar.WriteEntry(entry);
        }
    }

    private const UnixFileMode Normal = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
    private const UnixFileMode Exec = Normal | UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute;

    private static UnixFileMode Mode(string source, string name)
    {
        if (Executables.Contains(name))
            return Exec;
        if (OperatingSystem.IsWindows())
            return Normal;
        return (File.GetUnixFileMode(source) & UnixFileMode.UserExecute) != 0 ? Exec : Normal;
    }
}
