#:property PublishAot=false
// Package azops publish directories as release assets. A .NET 10 file-based app:
//   dotnet run --file scripts/package-azops.cs -- --rid <rid> --input <publish-dir> --output <dist-dir> [--version <x.y.z>]
//   dotnet run --file scripts/package-azops.cs -- --check <dist-dir> [--version <x.y.z>]
// Writes azops-<rid>.tar.gz (macOS, Linux) or azops-<rid>.zip (Windows), <asset>.sha256, and refreshes
// <dist-dir>/SHA256SUMS from every azops-*.sha256 there. scripts/install.sh and scripts/install.ps1 expect
// azops or azops.exe at the archive root. Packaging stops when a file names a folder of the build machine.
// --check is for a directory that collects the assets of every RID. It fails unless each one is there, matches
// its .sha256, and can be read to the end with nothing after it: every entry has the length and the checksum the
// archive records, a ZIP file ends with its directory, a gzip file is one member, every tar header has its checksum, the
// executable is built for the RID, VERSION is there (and is --version when that is given), all assets have one
// version, and no entry is a link, a duplicate, debug symbols, the installers' marker, or a path that leaves the
// install folder. Then it writes SHA256SUMS.
// tests/Release.Tests compiles this file with AZOPS_TESTS defined.
using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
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
    private const string Usage = "Usage: package-azops.cs --rid <rid> --input <publish-dir> --output <dist-dir> [--version <x.y.z>] | --check <dist-dir> [--version <x.y.z>]";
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
        if (version is not null && !IsReleaseVersion(version))
            throw new UsageError($"--version {version.ReplaceLineEndings(" ")} isn't a version such as 1.2.3, 1.2.3-rc.1 or 1.2.3+build.5. {Usage}");
        if (check is not null)
        {
            if (rid is not null || input is not null || dist is not null)
                throw new UsageError(Usage);
            var problems = Check(check, version);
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

    /// <summary>
    /// The version of a release, as scripts/install.sh and scripts/install.ps1 take it: x.y.z, then a prerelease part,
    /// then build metadata, with or without a leading v. The whole text is checked, and only ASCII counts.
    /// </summary>
    public static bool IsReleaseVersion(string version) =>
        Regex.IsMatch(version, @"\Av?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?\z");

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
        foreach (var file in files)
            if (BuildFolderIn(File.ReadAllBytes(Path.Combine(input, file)), input) is { } folder)
                throw new UsageError($"{file} names a folder of this machine ({folder}); not packaging. A Release build of AzOps.csproj maps such paths away.");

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

    // The folders a build of this repository could have recorded: the repository, the current folder, the publish
    // folder, and the CI workspace. The user's home folder isn't one of them: the .NET runtime's own files name
    // the folders of the machines that built the runtime, and on a hosted macOS runner those start with its home.
    private static string? BuildFolderIn(byte[] content, string input, [System.Runtime.CompilerServices.CallerFilePath] string script = "")
    {
        var folders = new[] { Path.GetDirectoryName(Path.GetDirectoryName(script)), Environment.CurrentDirectory, input, Environment.GetEnvironmentVariable("GITHUB_WORKSPACE") }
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
            foreach (var problem in Inspect(asset, rid, expected, versions))
                problems.Add($"{AssetName(rid)}: {problem}");
        }
        if (versions.Count > 1)
            problems.Add($"the assets have different versions: {string.Join(", ", versions)}");
        if (problems.Count == 0)
            WriteSums(dist);
        return problems;
    }

    private sealed record Entry(string Name, bool Regular, long Length, byte[] Start, UnixFileMode Mode);

    // Reads one archive to the end and returns what's wrong with it.
    private static List<string> Inspect(string asset, string rid, string? expected, SortedSet<string> versions)
    {
        var problems = new List<string>();
        var windows = asset.EndsWith(".zip", StringComparison.Ordinal);
        List<Entry> entries;
        try
        {
            entries = windows ? ReadZip(asset, problems) : ReadTarGz(asset, problems);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or FormatException or ArgumentException or NotSupportedException)
        {
            problems.Add($"the archive can't be read to the end ({ex.Message})");
            return problems;
        }

        foreach (var name in entries.GroupBy(e => e.Name, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).Select(g => g.Key))
            problems.Add($"{name} is there more than once");
        foreach (var entry in entries)
        {
            var parts = entry.Name.Split('/');
            if (!entry.Regular)
                problems.Add($"{entry.Name} isn't a regular file");
            if (entry.Name.Length == 0 || entry.Name.Contains('\\') || entry.Name.Contains(':') || parts.Any(p => p is "" or "." or ".."))
                problems.Add($"{entry.Name} isn't a path inside the install folder");
            if (entry.Name == ".azops-install")
                problems.Add(".azops-install is the installers' marker and can't be in an archive");
            if (entry.Name.EndsWith(".pdb", StringComparison.OrdinalIgnoreCase))
                problems.Add($"{entry.Name} is debug symbols");
        }

        var exe = entries.FirstOrDefault(e => e.Name == (windows ? "azops.exe" : "azops"));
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

    private const int StartLength = 4096;

    // Every entry is read to its end. The length and the CRC-32 of what was read must be the ones the archive records.
    private static List<Entry> ReadZip(string asset, List<string> problems)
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
            var (length, crc, start) = ReadToEnd(content);
            if (length != entry.Length)
                problems.Add($"{entry.FullName} is {length} bytes; the archive records {entry.Length}");
            else if (crc != entry.Crc32)
                problems.Add($"{entry.FullName} doesn't have the checksum the archive records");
            // A name that ends in a slash is a folder, and a Unix link is marked in the high bits of the attributes.
            var regular = !entry.FullName.EndsWith('/') && ((entry.ExternalAttributes >> 16) & 0xF000) is 0 or 0x8000;
            entries.Add(new Entry(entry.FullName, regular, length, start, default));
        }
        return entries;
    }

    // One gzip member with the header the packager writes, then the CRC-32 and the length of what it holds, then the
    // end of the file. Some tar programs don't compare the two, and .NET reads a file that was cut short, or that has
    // more data after the member, without an error. So unpack the member alone and compare here, then check the tar.
    private static List<Entry> ReadTarGz(string asset, List<string> problems)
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
            var (length, crc, _) = ReadToEnd(tarBytes);
            if (BitConverter.ToUInt32(bytes, (int)trailer + 4) != (uint)length || BitConverter.ToUInt32(bytes, (int)trailer) != crc)
                problems.Add("the content doesn't have the length and checksum the gzip file records");
        }
        CheckTarBlocks(tarBytes.GetBuffer().AsSpan(0, (int)tarBytes.Length), problems);
        tarBytes.Position = 0;
        using var tar = new TarReader(tarBytes);
        while (tar.GetNextEntry() is { } entry)
        {
            var (length, _, start) = entry.DataStream is null ? (0L, 0u, Array.Empty<byte>()) : ReadToEnd(entry.DataStream);
            if (length != entry.Length)
                problems.Add($"{entry.Name} is {length} bytes; the archive records {entry.Length}");
            var regular = entry.EntryType is TarEntryType.RegularFile or TarEntryType.V7RegularFile;
            entries.Add(new Entry(entry.Name, regular, length, start, entry.Mode));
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

    private static (long Length, uint Crc, byte[] Start) ReadToEnd(Stream content)
    {
        var buffer = new byte[81920];
        var start = new MemoryStream();
        long length = 0;
        var crc = 0xFFFFFFFFu;
        int read;
        while ((read = content.Read(buffer, 0, buffer.Length)) > 0)
        {
            if (start.Length < StartLength)
                start.Write(buffer, 0, (int)Math.Min(read, StartLength - start.Length));
            for (var i = 0; i < read; i++)
                crc = CrcTable[(crc ^ buffer[i]) & 0xFF] ^ (crc >> 8);
            length += read;
        }
        return (length, ~crc, start.ToArray());
    }

    // The RID an executable is built for, read from its header: PE on Windows, ELF on Linux, Mach-O on macOS.
    private static string? ExecutableRid(byte[] start)
    {
        if (start.Length < 64)
            return null;
        if (start[0] == 'M' && start[1] == 'Z')
        {
            var pe = BitConverter.ToInt32(start, 0x3C);
            if (pe < 0 || pe + 6 > start.Length || BitConverter.ToUInt32(start, pe) != 0x00004550)
                return null;
            return BitConverter.ToUInt16(start, pe + 4) switch { 0x8664 => "win-x64", 0xAA64 => "win-arm64", _ => null };
        }
        if (BitConverter.ToUInt32(start, 0) == 0x464C457F)
            return BitConverter.ToUInt16(start, 18) switch { 62 => "linux-x64", 183 => "linux-arm64", _ => null };
        if (BitConverter.ToUInt32(start, 0) == 0xFEEDFACF)
            return BitConverter.ToUInt32(start, 4) switch { 0x01000007 => "osx-x64", 0x0100000C => "osx-arm64", _ => null };
        return null;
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
