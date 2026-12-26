#:property PublishAot=false
// Package azops publish directories as release assets. A .NET 10 file-based app:
//   dotnet run --file scripts/package-azops.cs -- --rid <rid> --input <publish-dir> --output <dist-dir> [--version <x.y.z>]
//   dotnet run --file scripts/package-azops.cs -- --check <dist-dir>
// Writes azops-<rid>.tar.gz (macOS, Linux) or azops-<rid>.zip (Windows), <asset>.sha256, and refreshes
// <dist-dir>/SHA256SUMS from every azops-*.sha256 there. scripts/install.sh and scripts/install.ps1 expect
// azops or azops.exe at the archive root. --check is for a directory that collects the assets of every
// RID: it fails unless each one is there and matches its .sha256, then writes SHA256SUMS.
// tests/Release.Tests compiles this file with AZOPS_TESTS defined.
using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;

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
    private const string Usage = "Usage: package-azops.cs --rid <rid> --input <publish-dir> --output <dist-dir> [--version <x.y.z>] | --check <dist-dir>";
    // Unix builds start these from the archive, so they keep the execute bit even when packaged on Windows.
    private static readonly string[] Executables = ["azops", "createdump"];

    public static int Run(string[] args, TextWriter output)
    {
        string? rid = null, input = null, dist = null, version = null, check = null;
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
                case "-h" or "--help": output.WriteLine(Usage); return 0;
                default: throw new UsageError($"Unknown option {args[i]}. {Usage}");
            }
        }
        if (check is not null)
        {
            if (rid is not null || input is not null || dist is not null || version is not null)
                throw new UsageError(Usage);
            var problems = Check(check);
            foreach (var problem in problems)
                output.WriteLine(problem);
            if (problems.Count == 0)
                output.WriteLine(Path.Combine(Path.GetFullPath(check), "SHA256SUMS"));
            return problems.Count == 0 ? 0 : 1;
        }
        if (rid is null || input is null || dist is null)
            throw new UsageError(Usage);
        var path = Package(rid, input, dist, version);
        output.WriteLine(path);
        return 0;
    }

    public static string AssetName(string rid) => !Rids.Contains(rid)
        ? throw new UsageError($"Unsupported RID {rid}; use one of: {string.Join(' ', Rids)}")
        : rid.StartsWith("win-", StringComparison.Ordinal) ? $"azops-{rid}.zip" : $"azops-{rid}.tar.gz";

    public static string Package(string rid, string input, string dist, string? version = null)
    {
        var asset = AssetName(rid);
        var windows = asset.EndsWith(".zip", StringComparison.Ordinal);
        var exe = windows ? "azops.exe" : "azops";
        input = Path.GetFullPath(input);
        if (!File.Exists(Path.Combine(input, exe)))
            throw new UsageError($"{exe} not found in {input}; publish azops for {rid} first.");
        Directory.CreateDirectory(dist);
        var target = Path.Combine(Path.GetFullPath(dist), asset);

        // Sorted, relative entries without debug symbols. VERSION lets the installers report upgrades.
        var files = Directory.EnumerateFiles(input, "*", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(input, f).Replace('\\', '/'))
            .Where(f => !f.EndsWith(".pdb", StringComparison.OrdinalIgnoreCase) && f != "VERSION")
            .Order(StringComparer.Ordinal).ToList();
        var versionText = string.IsNullOrWhiteSpace(version) ? null : version.Trim().TrimStart('v') + "\n";

        File.Delete(target);
        if (windows)
            WriteZip(target, input, files, versionText);
        else
            WriteTarGz(target, input, files, versionText);

        File.WriteAllText(target + ".sha256", $"{Sha256(target)}  {asset}\n");
        WriteSums(Path.GetDirectoryName(target)!);
        return target;
    }

    public static string Sha256(string file)
    {
        using var stream = File.OpenRead(file);
        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }

    // Returns what's wrong with a directory that should hold the assets of every RID. Writes SHA256SUMS when nothing is.
    public static List<string> Check(string dist)
    {
        var problems = new List<string>();
        foreach (var rid in Rids)
        {
            var asset = Path.Combine(dist, AssetName(rid));
            if (!File.Exists(asset) || !File.Exists(asset + ".sha256"))
            {
                problems.Add($"{AssetName(rid)}: the asset or its .sha256 file is missing");
                continue;
            }
            var recorded = File.ReadAllText(asset + ".sha256");
            if (recorded != $"{Sha256(asset)}  {AssetName(rid)}\n")
                problems.Add($"{AssetName(rid)}: .sha256 doesn't match the asset");
        }
        if (problems.Count == 0)
            WriteSums(dist);
        return problems;
    }

    // SHA256SUMS lists every azops asset in the directory, so `sha256sum -c SHA256SUMS` checks them all.
    public static void WriteSums(string dist)
    {
        var lines = Directory.EnumerateFiles(dist, "azops-*.sha256").Order(StringComparer.Ordinal)
            .Select(f => File.ReadAllText(f).Trim()).Where(l => l.Length > 0);
        File.WriteAllText(Path.Combine(dist, "SHA256SUMS"), string.Join('\n', lines) + "\n");
    }

    private static void WriteZip(string target, string input, List<string> files, string? versionText)
    {
        using var zip = ZipFile.Open(target, ZipArchiveMode.Create);
        foreach (var file in files)
            zip.CreateEntryFromFile(Path.Combine(input, file), file, CompressionLevel.Optimal);
        if (versionText is not null)
        {
            using var writer = new StreamWriter(zip.CreateEntry("VERSION").Open());
            writer.Write(versionText);
        }
    }

    private static void WriteTarGz(string target, string input, List<string> files, string? versionText)
    {
        using var stream = File.Create(target);
        using var gzip = new GZipStream(stream, CompressionLevel.Optimal);
        using var tar = new TarWriter(gzip, TarEntryFormat.Pax);
        foreach (var file in files)
        {
            var source = Path.Combine(input, file);
            var entry = new PaxTarEntry(TarEntryType.RegularFile, file)
            {
                Mode = Mode(source, file),
                ModificationTime = File.GetLastWriteTimeUtc(source),
                Uid = 0, Gid = 0, UserName = "", GroupName = "",
                DataStream = File.OpenRead(source)
            };
            tar.WriteEntry(entry);
            entry.DataStream.Dispose();
        }
        if (versionText is not null)
        {
            var entry = new PaxTarEntry(TarEntryType.RegularFile, "VERSION")
            {
                Mode = Normal, ModificationTime = DateTimeOffset.UtcNow,
                DataStream = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(versionText))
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
