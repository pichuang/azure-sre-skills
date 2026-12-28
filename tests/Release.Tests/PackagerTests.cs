using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace Release.Tests;

public class PackagerTests : IDisposable
{
    private readonly string work = Directory.CreateTempSubdirectory("azops-packager-").FullName;

    // The first bytes of an executable for a RID: the header that names its OS and CPU, and nothing else.
    private static byte[] Executable(string rid)
    {
        var bytes = new byte[128];
        var arm = rid.EndsWith("arm64", StringComparison.Ordinal);
        if (rid.StartsWith("win-", StringComparison.Ordinal))
        {
            "MZ"u8.CopyTo(bytes);
            bytes[0x3C] = 0x40;
            "PE"u8.CopyTo(bytes.AsSpan(0x40));
            BitConverter.TryWriteBytes(bytes.AsSpan(0x44), (ushort)(arm ? 0xAA64 : 0x8664));
        }
        else if (rid.StartsWith("linux-", StringComparison.Ordinal))
        {
            new byte[] { 0x7F, (byte)'E', (byte)'L', (byte)'F' }.CopyTo(bytes, 0);
            BitConverter.TryWriteBytes(bytes.AsSpan(18), (ushort)(arm ? 183 : 62));
        }
        else
        {
            BitConverter.TryWriteBytes(bytes, 0xFEEDFACFu);
            BitConverter.TryWriteBytes(bytes.AsSpan(4), arm ? 0x0100000Cu : 0x01000007u);
        }
        return bytes;
    }

    private string Publish(string name, string rid)
    {
        var windows = rid.StartsWith("win-", StringComparison.Ordinal);
        var dir = Directory.CreateDirectory(Path.Combine(work, name)).FullName;
        File.WriteAllBytes(Path.Combine(dir, windows ? "azops.exe" : "azops"), Executable(rid));
        File.WriteAllText(Path.Combine(dir, "azops.dll"), "library");
        File.WriteAllText(Path.Combine(dir, "azops.pdb"), "symbols");
        File.WriteAllText(Path.Combine(dir, "createdump"), "tool");
        Directory.CreateDirectory(Path.Combine(dir, "sub"));
        File.WriteAllText(Path.Combine(dir, "sub", "data.json"), "{}");
        return dir;
    }

    [Fact]
    public void TarGzKeepsExecuteBitsDropsSymbolsAndRecordsTheVersion()
    {
        var dist = Path.Combine(work, "dist");
        var asset = AzOpsPackager.Package("linux-arm64", Publish("linux", "linux-arm64"), dist, "v1.2.3");
        Assert.Equal(Path.Combine(dist, "azops-linux-arm64.tar.gz"), asset);

        var entries = new Dictionary<string, (UnixFileMode Mode, string Text, int Uid)>();
        using (var gzip = new GZipStream(File.OpenRead(asset), CompressionMode.Decompress))
        using (var tar = new TarReader(gzip))
            while (tar.GetNextEntry() is { } e)
                entries[e.Name] = (e.Mode, new StreamReader(e.DataStream!).ReadToEnd(), ((PosixTarEntry)e).Uid);

        Assert.Equal(["VERSION", "azops", "azops.dll", "createdump", "sub/data.json"], entries.Keys.Order(StringComparer.Ordinal));
        Assert.Equal("1.2.3\n", entries["VERSION"].Text);
        Assert.Equal((UnixFileMode)0b111_101_101, entries["azops"].Mode);
        Assert.Equal((UnixFileMode)0b111_101_101, entries["createdump"].Mode);
        Assert.Equal((UnixFileMode)0b110_100_100, entries["azops.dll"].Mode);
        Assert.All(entries.Values, e => Assert.Equal(0, e.Uid));
    }

    [Fact]
    public void ZipHasAzopsExeAtTheRoot()
    {
        var dist = Path.Combine(work, "dist");
        var asset = AzOpsPackager.Package("win-arm64", Publish("win", "win-arm64"), dist);
        using var zip = ZipFile.OpenRead(asset);
        Assert.Equal(["azops.dll", "azops.exe", "createdump", "sub/data.json"], zip.Entries.Select(e => e.FullName).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void ChecksumFilesMatchTheAssets()
    {
        var dist = Path.Combine(work, "dist");
        var tar = AzOpsPackager.Package("osx-x64", Publish("osx", "osx-x64"), dist, "0.9.0");
        var zip = AzOpsPackager.Package("win-x64", Publish("win", "win-x64"), dist, "0.9.0");
        foreach (var asset in new[] { tar, zip })
            Assert.Equal($"{AzOpsPackager.Sha256(asset)}  {Path.GetFileName(asset)}\n", File.ReadAllText(asset + ".sha256"));
        Assert.Equal(
            $"{AzOpsPackager.Sha256(tar)}  azops-osx-x64.tar.gz\n{AzOpsPackager.Sha256(zip)}  azops-win-x64.zip\n",
            File.ReadAllText(Path.Combine(dist, "SHA256SUMS")));
    }

    [Fact]
    public void RejectsUnsupportedRidsAndMissingExecutables()
    {
        Assert.Contains("Unsupported RID linux-musl-x64", Assert.Throws<AzOpsPackager.UsageError>(() =>
            AzOpsPackager.Package("linux-musl-x64", work, work)).Message);
        Assert.Contains("azops.exe not found", Assert.Throws<AzOpsPackager.UsageError>(() =>
            AzOpsPackager.Package("win-x64", Publish("unix-only", "linux-x64"), work)).Message);
        Assert.Throws<AzOpsPackager.UsageError>(() => AzOpsPackager.Run(["--rid", "win-x64"], TextWriter.Null));
        Assert.Throws<AzOpsPackager.UsageError>(() => AzOpsPackager.Run(["--bogus"], TextWriter.Null));
    }

    [Fact]
    public void CheckNeedsEveryRidAndMatchingChecksums()
    {
        var dist = Path.Combine(work, "all");
        var repo = PluginRepo();
        foreach (var rid in AzOpsPackager.Rids)
        {
            var input = Publish(rid, rid);
            AzOpsPackager.PackageOffline(rid, input, repo, dist, "1.0.0");
            if (rid != AzOpsPackager.Rids[0])
                AzOpsPackager.Package(rid, input, dist, "1.0.0");
        }
        var output = new StringWriter();
        Assert.Equal(1, AzOpsPackager.Run(["--check", dist], output));
        Assert.Equal("azops-osx-arm64.tar.gz: the asset or its .sha256 file is missing", output.ToString().Trim());

        var first = AzOpsPackager.Package(AzOpsPackager.Rids[0], Publish("first", AzOpsPackager.Rids[0]), dist, "1.0.0");
        File.Delete(Path.Combine(dist, "SHA256SUMS"));
        output = new StringWriter();
        Assert.Equal(0, AzOpsPackager.Run(["--check", dist], output));
        Assert.Equal(Path.Combine(dist, "SHA256SUMS"), output.ToString().Trim());
        Assert.Equal(12, File.ReadAllLines(Path.Combine(dist, "SHA256SUMS")).Length);

        File.AppendAllText(first, "tampered");
        Assert.Equal(Lines("azops-osx-arm64.tar.gz: .sha256 doesn't match the asset", "azops-osx-arm64.tar.gz: the gzip file doesn't end after its one member: it is cut short or has more data"), AzOpsPackager.Check(dist));
        Assert.Throws<AzOpsPackager.UsageError>(() => AzOpsPackager.Run(["--check", dist, "--rid", "win-x64"], TextWriter.Null));
    }

    // Every RID packaged as version 1.0.0, ready for --check.
    private string Dist(string name)
    {
        var dist = Path.Combine(work, name);
        var repo = PluginRepo();
        foreach (var rid in AzOpsPackager.Rids)
        {
            var input = Publish(name + "-" + rid, rid);
            AzOpsPackager.Package(rid, input, dist, "1.0.0");
            AzOpsPackager.PackageOffline(rid, input, repo, dist, "1.0.0");
        }
        return dist;
    }

    // Replace one asset and write the .sha256 that matches the new file, as a packager with a fault would.
    private static void Replace(string dist, string rid, byte[] content, bool offline = false)
    {
        var asset = Path.Combine(dist, AzOpsPackager.AssetName(rid, offline));
        File.WriteAllBytes(asset, content);
        File.WriteAllText(asset + ".sha256", $"{AzOpsPackager.Sha256(asset)}  {Path.GetFileName(asset)}\n");
    }

    private static string[] Lines(params string[] lines) => lines;

    [Fact]
    public void CheckReadsEveryArchiveToTheEnd()
    {
        var dist = Dist("damaged");
        Assert.Empty(AzOpsPackager.Check(dist, "v1.0.0"));
        var sums = File.ReadAllText(Path.Combine(dist, "SHA256SUMS"));

        // The content changed after the archive recorded its checksum. The .sha256 file matches the damaged archive.
        var zip = TestArchives.Damaged(TestArchives.Zip(("azops.exe", Executable("win-x64")), ("notes.txt", "test-content"u8.ToArray()), ("VERSION", "1.0.0\n"u8.ToArray())));
        Replace(dist, "win-x64", zip);
        var tar = TestArchives.Damaged(TestArchives.TarGz(("azops", Executable("linux-x64")), ("notes.txt", "test-content"u8.ToArray()), ("VERSION", "1.0.0\n"u8.ToArray())));
        Replace(dist, "linux-x64", tar);
        File.Delete(Path.Combine(dist, "SHA256SUMS"));
        Assert.Equal(Lines(
            "azops-linux-x64.tar.gz: the content doesn't have the length and checksum the gzip file records",
            "azops-win-x64.zip: notes.txt doesn't have the checksum the archive records"), AzOpsPackager.Check(dist));
        Assert.Equal(1, AzOpsPackager.Run(["--check", dist], TextWriter.Null));
        Assert.False(File.Exists(Path.Combine(dist, "SHA256SUMS")), "SHA256SUMS is written only when every asset is sound");

        // The same archives, undamaged, pass.
        Replace(dist, "win-x64", TestArchives.Zip(("azops.exe", Executable("win-x64")), ("notes.txt", "test-content"u8.ToArray()), ("VERSION", "1.0.0\n"u8.ToArray())));
        Replace(dist, "linux-x64", TestArchives.TarGz(("azops", Executable("linux-x64")), ("notes.txt", "test-content"u8.ToArray()), ("VERSION", "1.0.0\n"u8.ToArray())));
        Assert.Empty(AzOpsPackager.Check(dist));
        Assert.Equal(sums.Split('\n').Length, File.ReadAllText(Path.Combine(dist, "SHA256SUMS")).Split('\n').Length);

        // A file cut short, and a file that isn't an archive.
        Replace(dist, "win-x64", zip[..^30]);
        Replace(dist, "linux-x64", tar[..^30]);
        Replace(dist, "osx-x64", "not an archive"u8.ToArray());
        var problems = AzOpsPackager.Check(dist);
        Assert.True(problems.Count == 5, string.Join(" | ", problems));
        Assert.Equal("azops-osx-x64.tar.gz: the archive can't be read to the end (it isn't a gzip file)", problems[0]);
        Assert.Equal("azops-linux-x64.tar.gz: the gzip file doesn't end after its one member: it is cut short or has more data", problems[1]);
        Assert.Equal("azops-linux-x64.tar.gz: the tar file has data after its end marker, or the marker is incomplete", problems[2]);
        Assert.Equal("azops-win-x64.zip: the ZIP file doesn't end with its directory: there is a comment or other data after it", problems[3]);
        Assert.StartsWith("azops-win-x64.zip: the archive can't be read to the end (", problems[4]);
    }

    // What a packaging tool with a fault could write: an archive that unpacks, with more after its end, or with a tar
    // header that a tar program refuses. The .sha256 file matches each of them.
    [Fact]
    public void CheckRefusesDataAfterTheEndAndTarHeadersWithoutTheirChecksum()
    {
        var dist = Dist("ends");
        byte[] version = "1.0.0\n"u8.ToArray();
        var zip = TestArchives.Zip(("azops.exe", Executable("win-x64")), ("VERSION", version));
        var entries = new[] { ("azops", Executable("linux-x64")), ("VERSION", version) };
        var tar = TestArchives.Tar(entries);
        var gzip = TestArchives.Gzip(tar);
        void Expect(string rid, byte[] archive, params string[] problems)
        {
            Replace(dist, rid, archive);
            Assert.Equal(problems.Select(p => $"{AzOpsPackager.AssetName(rid)}: {p}"), AzOpsPackager.Check(dist));
            Assert.Equal(1, AzOpsPackager.Run(["--check", dist], TextWriter.Null));
        }
        const string zipEnd = "the ZIP file doesn't end with its directory: there is a comment or other data after it";
        const string gzipEnd = "the gzip file doesn't end after its one member: it is cut short or has more data";
        const string tarEnd = "the tar file has data after its end marker, or the marker is incomplete";

        // More bytes after the ZIP directory, and an archive comment.
        Expect("win-x64", [.. zip, .. "JUNK"u8], zipEnd);
        var commented = (byte[])zip.Clone();
        commented[^2] = 4;
        Expect("win-x64", [.. commented, .. "note"u8], zipEnd);
        // The whole file written twice, one bit of the directory's length changed, and one bit of the entry count.
        // Each still ends with an end record, but the directory isn't right before it.
        const string zipDirectory = "the ZIP directory isn't where its end record says: the file has other data, or the record is damaged";
        Expect("win-x64", [.. zip, .. zip], zipDirectory);
        var length = (byte[])zip.Clone();
        length[^10] ^= 1;
        Replace(dist, "win-x64", length);
        Assert.Contains("azops-win-x64.zip: " + zipDirectory, AzOpsPackager.Check(dist));
        var count = (byte[])zip.Clone();
        count[^12] ^= 1;
        Replace(dist, "win-x64", count);
        Assert.Contains("azops-win-x64.zip: " + zipDirectory, AzOpsPackager.Check(dist));
        Replace(dist, "win-x64", zip);
        Assert.Empty(AzOpsPackager.Check(dist));

        // More bytes after the gzip member, a second member, and the same again with the first member's last bytes
        // repeated, which only a look at where the member ends can find.
        Expect("linux-x64", [.. gzip, .. "JUNK"u8], gzipEnd);
        byte[] emptyMember = [0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        Expect("linux-x64", [.. gzip, .. emptyMember], gzipEnd);
        Expect("linux-x64", [.. gzip, .. gzip], gzipEnd);
        Expect("linux-x64", [.. gzip, .. "JUNK"u8, .. gzip[^8..]], gzipEnd);
        // A gzip header with a file name in it isn't what the packager writes.
        var named = (byte[])gzip.Clone();
        named[3] = 8;
        Expect("linux-x64", named, "the archive can't be read to the end (its gzip header has fields the packager doesn't write)");

        // Data after the tar end marker, half an end marker, and no end marker.
        Expect("linux-x64", TestArchives.Gzip([.. tar, .. "JUNK"u8]), tarEnd);
        Expect("linux-x64", TestArchives.Gzip([.. tar, .. new byte[512], .. "JUNK"u8, .. new byte[508]]), tarEnd);
        var files = tar.AsSpan().LastIndexOfAnyExcept((byte)0) / 512 * 512 + 512;
        Expect("linux-x64", TestArchives.Gzip(tar[..(files + 512)]), tarEnd);
        Replace(dist, "linux-x64", TestArchives.Gzip(tar[..files]));
        Assert.Contains("azops-linux-x64.tar.gz: the tar file is cut short: it has no end marker", AzOpsPackager.Check(dist));

        // One byte of a header changed without its checksum: tar programs stop at such a header.
        var header = (byte[])tar.Clone();
        header[100] = (byte)'1';
        Replace(dist, "linux-x64", TestArchives.Gzip(header));
        Assert.Contains("azops-linux-x64.tar.gz: the tar header at byte 0 doesn't have the checksum it records", AzOpsPackager.Check(dist));
        var second = (byte[])tar.Clone();
        second[1024 + 100] ^= 1;
        Replace(dist, "linux-x64", TestArchives.Gzip(second));
        Assert.Contains("azops-linux-x64.tar.gz: the tar header at byte 1024 doesn't have the checksum it records", AzOpsPackager.Check(dist));

        Replace(dist, "linux-x64", gzip);
        Assert.Empty(AzOpsPackager.Check(dist));
    }

    [Fact]
    public void CheckNeedsTheRightFilesAndNothingElse()
    {
        var dist = Dist("content");
        byte[] version = "1.0.0\n"u8.ToArray();
        void Zip(params (string Name, byte[] Content)[] entries) => Replace(dist, "win-x64", TestArchives.Zip(entries));
        void Tar(params (string Name, byte[] Content)[] entries) => Replace(dist, "linux-arm64", TestArchives.TarGz(entries));

        // The executable is missing, or built for another OS or CPU.
        Zip(("VERSION", version));
        Tar(("azops", Executable("linux-x64")), ("VERSION", version));
        Assert.Equal(Lines("azops-linux-arm64.tar.gz: azops is built for linux-x64, not linux-arm64", "azops-win-x64.zip: azops.exe is missing"), AzOpsPackager.Check(dist));
        Zip(("azops.exe", Executable("osx-arm64")), ("VERSION", version));
        Tar(("azops", "#!/bin/sh\n"u8.ToArray()), ("VERSION", version));
        Assert.Equal(Lines("azops-linux-arm64.tar.gz: azops is built for an unknown platform, not linux-arm64", "azops-win-x64.zip: azops.exe is built for osx-arm64, not win-x64"), AzOpsPackager.Check(dist));

        // VERSION is missing, isn't a version, differs between assets, or isn't the version asked for.
        Zip(("azops.exe", Executable("win-x64")));
        Tar(("azops", Executable("linux-arm64")), ("VERSION", "1.0.0\nmore\n"u8.ToArray()));
        Assert.Equal(Lines("azops-linux-arm64.tar.gz: VERSION isn't one line with a version", "azops-win-x64.zip: VERSION is missing"), AzOpsPackager.Check(dist));
        Zip(("azops.exe", Executable("win-x64")), ("VERSION", "1.0.1\n"u8.ToArray()));
        Tar(("azops", Executable("linux-arm64")), ("VERSION", version));
        Assert.Equal(Lines("the assets have different versions: 1.0.0, 1.0.1"), AzOpsPackager.Check(dist));
        Assert.Equal(Lines("azops-win-x64.zip: VERSION is 1.0.1, not 1.0.0"), AzOpsPackager.Check(dist, "v1.0.0"));
        var output = new StringWriter();
        Assert.Equal(1, AzOpsPackager.Run(["--check", dist, "--version", "1.0.0"], output));
        Assert.Equal("azops-win-x64.zip: VERSION is 1.0.1, not 1.0.0", output.ToString().Trim());

        // Entries that the installers refuse, or that would leave the install folder.
        Zip(("azops.exe", Executable("win-x64")), ("VERSION", version), ("../escape.txt", version), ("C:/escape.txt", version), ("sub\\file.txt", version),
            ("AZOPS.EXE", version), (".azops-install", version), ("azops.pdb", version), ("folder/", []));
        Assert.Equal(Lines(
            "azops-win-x64.zip: azops.exe is there more than once",
            "azops-win-x64.zip: ../escape.txt isn't a path inside the install folder",
            "azops-win-x64.zip: C:/escape.txt isn't a path inside the install folder",
            "azops-win-x64.zip: sub\\file.txt isn't a path inside the install folder",
            "azops-win-x64.zip: .azops-install is the installers' marker and can't be in an archive",
            "azops-win-x64.zip: azops.pdb is debug symbols",
            "azops-win-x64.zip: folder/ isn't a regular file",
            "azops-win-x64.zip: folder/ isn't a path inside the install folder"), AzOpsPackager.Check(dist));
        Zip(("azops.exe", Executable("win-x64")), ("VERSION", version));

        // A link, an absolute path, and an executable without the execute bit.
        Replace(dist, "linux-arm64", TestArchives.TarGz(0, [("azops", Executable("linux-arm64"), null), ("VERSION", version, null), ("/etc/escape", version, null), ("link", null, "azops")], mode: (UnixFileMode)0b110_100_100));
        Assert.Equal(Lines(
            "azops-linux-arm64.tar.gz: /etc/escape isn't a path inside the install folder",
            "azops-linux-arm64.tar.gz: link isn't a regular file",
            "azops-linux-arm64.tar.gz: azops isn't executable"), AzOpsPackager.Check(dist));
    }

    // A build that names a folder of the machine it was built on isn't packaged, whether the name is UTF-8 or UTF-16.
    [Fact]
    public void RefusesABuildThatNamesAFolderOfTheBuildMachine()
    {
        foreach (var encoding in new[] { System.Text.Encoding.UTF8, System.Text.Encoding.Unicode })
        {
            var publish = Publish("paths-" + encoding.WebName, "osx-arm64");
            // The repository, and the publish folder itself.
            foreach (var folder in new[] { Repo.Root, publish })
            {
                File.WriteAllBytes(Path.Combine(publish, "azops.dll"), encoding.GetBytes("before " + Path.Combine(folder, "obj", "azops.pdb") + " after"));
                var error = Assert.Throws<AzOpsPackager.UsageError>(() => AzOpsPackager.Package("osx-arm64", publish, Path.Combine(work, "paths-dist")));
                Assert.Contains("azops.dll names a folder of this machine", error.Message);
                Assert.Empty(Directory.Exists(Path.Combine(work, "paths-dist")) ? Directory.GetFiles(Path.Combine(work, "paths-dist")) : []);
            }
            // A path of the machine that built the .NET runtime is in the runtime's own files and is left alone.
            File.WriteAllBytes(Path.Combine(publish, "azops.dll"), encoding.GetBytes("/Users/runner/work/1/s/src/runtime/file.cpp"));
            AzOpsPackager.Package("osx-arm64", publish, Path.Combine(work, "paths-ok-" + encoding.WebName));
        }
    }

    [Fact]
    public void CommandLineWritesTheAssetPath()
    {
        var output = new StringWriter();
        var dist = Path.Combine(work, "cli");
        Assert.Equal(0, AzOpsPackager.Run(["--rid", "osx-arm64", "--input", Publish("cli", "osx-arm64"), "--output", dist, "--version", "2.0.0"], output));
        Assert.Equal(Path.Combine(dist, "azops-osx-arm64.tar.gz"), output.ToString().Trim());
    }

    private string PluginRepo(string version = "1.0.0")
    {
        var repo = Directory.CreateDirectory(Path.Combine(work, "fixture-repo-" + version)).FullName;
        Write(repo, OfflinePackage.Marketplace, $$"""{"plugins":[{"name":"other","version":"0.0.1"},{"name":"azure-sre","version":"{{version}}"}]}""");
        Write(repo, OfflinePackage.Plugin, $$"""{"name":"azure-sre","version":"{{version}}"}""");
        Write(repo, ".github/plugins/azure-sre/skills/example/with space.txt", "tracked skill");
        // The installers of the checkout: --check compares what an archive carries with them.
        foreach (var name in new[] { "install.sh", "install.ps1" })
            Write(repo, "scripts/" + name, File.ReadAllText(Repo.Path("scripts", name)));
        Git(repo, "init", "-q");
        Git(repo, "add", "--", ".");
        foreach (var dir in new[] { "bin", "obj", "out", "TestResults" })
            Write(repo, $".github/plugins/azure-sre/tools/azops/{dir}/stale.txt", "untracked output");
        Write(repo, "unrelated.txt", "untracked");
        return repo;
    }

    private static void Git(string repo, params string[] args)
    {
        var r = Proc.Run(Tools.Find("git") ?? "git", ["-c", "core.autocrlf=false", .. args], workDir: repo);
        Assert.True(r.ExitCode == 0, r.ToString());
    }

    private static void Write(string root, string name, string text)
    {
        var path = Path.Combine(root, name);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
    }

    [Theory]
    [InlineData("osx-arm64")]
    [InlineData("win-arm64")]
    public void OfflineArchiveContainsOnlyTheTrackedPluginInstallersAndPublishOutput(string rid)
    {
        var repo = PluginRepo();
        var input = Publish("offline-publish", rid);
        var dist = Path.Combine(work, "offline-dist");
        var output = new StringWriter();
        Assert.Equal(0, AzOpsPackager.Run(["--offline", "--rid", rid, "--input", input, "--repo", repo, "--output", dist, "--version", "v1.0.0"], output));
        var asset = Path.Combine(dist, AzOpsPackager.AssetName(rid, offline: true));
        Assert.Equal(asset, output.ToString().Trim());
        Assert.Empty(AzOpsPackager.CheckAsset(asset, "1.0.0"));

        var contents = new Dictionary<string, byte[]>();
        var modes = new Dictionary<string, UnixFileMode>();
        static byte[] Read(Stream stream)
        {
            using var memory = new MemoryStream();
            stream.CopyTo(memory);
            return memory.ToArray();
        }

        if (asset.EndsWith(".zip", StringComparison.Ordinal))
        {
            using var zip = ZipFile.OpenRead(asset);
            foreach (var entry in zip.Entries)
            {
                Assert.True(((entry.ExternalAttributes >> 16) & 0xF000) is 0 or 0x8000);
                using var content = entry.Open();
                contents.Add(entry.FullName, Read(content));
            }
        }
        else
        {
            using var gzip = new GZipStream(File.OpenRead(asset), CompressionMode.Decompress);
            using var tar = new TarReader(gzip);
            while (tar.GetNextEntry() is { } entry)
            {
                Assert.Equal(TarEntryType.RegularFile, entry.EntryType);
                contents.Add(entry.Name, Read(entry.DataStream!));
                modes.Add(entry.Name, entry.Mode);
            }
        }

        var root = $"azure-sre-offline-{rid}/";
        var payload = root + "payload/";
        var exe = rid.StartsWith("win-", StringComparison.Ordinal) ? "azops.exe" : "azops";
        string[] names =
        [
            root + "install.sh", root + "install.ps1", root + "README.txt",
            payload + OfflinePackage.Marketplace, payload + OfflinePackage.Plugin, payload + OfflinePackage.Manifest,
            payload + "RID", payload + "VERSION", payload + ".github/plugins/azure-sre/skills/example/with space.txt",
            .. new[] { "VERSION", exe, "azops.dll", "createdump", "sub/data.json" }.Select(name => $"{payload}{OfflinePackage.Out}/{name}")
        ];
        Assert.Equal(names.Order(StringComparer.Ordinal), contents.Keys.Order(StringComparer.Ordinal));
        // Each installer is the repository's with one line changed, from online to offline.
        foreach (var (name, online, offline) in new[] { ("install.sh", "mode=online", "mode=offline"), ("install.ps1", "$script:AzOpsInstallMode = 'online'", "$script:AzOpsInstallMode = 'offline'") })
        {
            var source = File.ReadAllText(Repo.Path("scripts", name)).Split('\n');
            var packaged = Encoding.UTF8.GetString(contents[root + name]).Split('\n');
            Assert.Equal(source.Length, packaged.Length);
            var changed = Enumerable.Range(0, source.Length).Where(n => source[n] != packaged[n]).ToArray();
            var line = Assert.Single(changed);
            Assert.Equal((online, offline), (source[line], packaged[line]));
        }
        Assert.Equal("1.0.0\n", Encoding.UTF8.GetString(contents[payload + "VERSION"]));
        Assert.Equal(rid + "\n", Encoding.UTF8.GetString(contents[payload + "RID"]));
        var expected = contents.Where(f => f.Key.StartsWith(payload, StringComparison.Ordinal) && f.Key != payload + OfflinePackage.Manifest)
            .OrderBy(f => f.Key, StringComparer.Ordinal)
            .Select(f => $"{Convert.ToHexStringLower(SHA256.HashData(f.Value))}  {f.Key[payload.Length..]}\n");
        Assert.Equal(string.Concat(expected), Encoding.UTF8.GetString(contents[payload + OfflinePackage.Manifest]));
        if (modes.Count != 0)
        {
            foreach (var name in new[] { root + "install.sh", $"{payload}{OfflinePackage.Out}/{exe}", $"{payload}{OfflinePackage.Out}/createdump" })
                Assert.Equal((UnixFileMode)0b111_101_101, modes[name]);
            Assert.Equal((UnixFileMode)0b110_100_100, modes[root + "install.ps1"]);
        }
    }

    // The mode line must be there exactly once, or the archive would carry an installer that downloads.
    [Theory]
    [InlineData("install.sh", "mode=online\n", "")]
    [InlineData("install.sh", "mode=online\n", "mode=online\nmode=online\n")]
    [InlineData("install.sh", "mode=online\n", "mode=online\nmode=offline\n")]
    [InlineData("install.sh", "mode=online\n", "mode=online\r\n")]
    [InlineData("install.ps1", "$script:AzOpsInstallMode = 'online'\n", "")]
    [InlineData("install.ps1", "$script:AzOpsInstallMode = 'online'\n", "    $script:AzOpsInstallMode = 'online'\n")]
    public void OfflinePackagingStopsUnlessAnInstallerHasItsModeLineOnce(string name, string line, string replacement)
    {
        var repo = PluginRepo();
        var script = Path.Combine(repo, "scripts", name);
        var text = File.ReadAllText(script);
        Assert.Contains(line, text);
        File.WriteAllText(script, text.Replace(line, replacement));
        Assert.Contains($"scripts/{name} must have the line", Assert.Throws<AzOpsPackager.UsageError>(() =>
            AzOpsPackager.PackageOffline("linux-x64", Publish("mode-line", "linux-x64"), repo, Path.Combine(work, "mode-line-dist"), "1.0.0")).Message);
        Assert.False(File.Exists(Path.Combine(work, "mode-line-dist", "azure-sre-offline-linux-x64.tar.gz")));
    }

    // --check compares the installers of an archive with the ones next to the packager.
    [Theory]
    [InlineData("install.sh", "online")]
    [InlineData("install.ps1", "online")]
    [InlineData("install.sh", "edited")]
    [InlineData("install.ps1", "edited")]
    public void CheckRejectsAnOfflineArchiveWhoseInstallerIsNotTheOfflineCopy(string name, string change)
    {
        const string rid = "win-x64";
        var dist = Dist("installer-" + name + "-" + change);
        var asset = Path.Combine(dist, AzOpsPackager.AssetName(rid, offline: true));
        using var buffer = new MemoryStream();
        using (var source = ZipFile.OpenRead(asset))
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var entry in source.Entries)
            {
                using var from = entry.Open();
                using var to = zip.CreateEntry(entry.FullName).Open();
                if (entry.FullName != $"azure-sre-offline-{rid}/{name}")
                    from.CopyTo(to);
                else if (change == "online")
                    to.Write(File.ReadAllBytes(Repo.Path("scripts", name)));
                else
                {
                    from.CopyTo(to);
                    to.Write("# one more line\n"u8);
                }
            }
        Replace(dist, rid, buffer.ToArray(), offline: true);
        Assert.Equal(Lines($"azure-sre-offline-{rid}.zip: {name} isn't scripts/{name} with only its mode line changed to offline"), AzOpsPackager.Check(dist, "1.0.0"));
    }

    [Theory]
    [InlineData(OfflinePackage.Plugin)]
    [InlineData(OfflinePackage.Marketplace)]
    public void OfflinePackagingRejectsVersionDisagreement(string file)
    {
        var repo = PluginRepo();
        var path = Path.Combine(repo, file);
        File.WriteAllText(path, File.ReadAllText(path).Replace("1.0.0", "1.0.1", StringComparison.Ordinal));
        Assert.Contains(file + ": azure-sre version must match --version", Assert.Throws<AzOpsPackager.UsageError>(() =>
            AzOpsPackager.PackageOffline("linux-x64", Publish("version", "linux-x64"), repo, work, "1.0.0")).Message);
    }

    [NeedsFact("sh")]
    public void OfflinePackagingRejectsTrackedLinksAndPathsWithLineBreaks()
    {
        var repo = PluginRepo();
        var plugin = Path.Combine(repo, ".github/plugins/azure-sre");
        var input = Publish("unsafe", "osx-arm64");
        var link = Path.Combine(plugin, "link");
        File.CreateSymbolicLink(link, "plugin.json");
        Git(repo, "add", "--", link);
        Assert.Contains("no links", Assert.Throws<AzOpsPackager.UsageError>(() =>
            AzOpsPackager.PackageOffline("osx-arm64", input, repo, work, "1.0.0")).Message);
        File.Delete(link);
        Git(repo, "add", "--", link);
        var withLineBreak = Path.Combine(plugin, "two\nlines.txt");
        File.WriteAllText(withLineBreak, "tracked");
        Git(repo, "add", "--", withLineBreak);
        Assert.Contains("Unsupported tracked plugin path", Assert.Throws<AzOpsPackager.UsageError>(() =>
            AzOpsPackager.PackageOffline("osx-arm64", input, repo, work, "1.0.0")).Message);
    }

    [Fact]
    public void CheckRequiresAllSixOfflineAssetsAndListsTwelveArchives()
    {
        var dist = Path.Combine(work, "all-offline");
        var repo = PluginRepo();
        foreach (var rid in AzOpsPackager.Rids)
            AzOpsPackager.Package(rid, Publish(rid, rid), dist, "1.0.0");
        Assert.Equal(AzOpsPackager.Rids.Select(rid => $"{AzOpsPackager.AssetName(rid, offline: true)}: the asset or its .sha256 file is missing"), AzOpsPackager.Check(dist));
        var assets = AzOpsPackager.Rids.Select(rid => AzOpsPackager.PackageOffline(rid, Path.Combine(work, rid), repo, dist, "1.0.0")).ToArray();
        var sidecar = assets[0] + ".sha256";
        var checksum = File.ReadAllText(sidecar);
        File.Delete(sidecar);
        Assert.Contains($"{Path.GetFileName(assets[0])}: the asset or its .sha256 file is missing", AzOpsPackager.Check(dist));
        File.WriteAllText(sidecar, checksum);
        Assert.Empty(AzOpsPackager.Check(dist));
        Assert.Equal(Directory.GetFiles(dist, "*.sha256").Order(StringComparer.Ordinal).Select(f => File.ReadAllText(f).TrimEnd()),
            File.ReadAllLines(Path.Combine(dist, "SHA256SUMS")));

        File.AppendAllText(assets[0], "trailing data");
        Assert.Equal(Lines($"{Path.GetFileName(assets[0])}: .sha256 doesn't match the asset",
            $"{Path.GetFileName(assets[0])}: the gzip file doesn't end after its one member: it is cut short or has more data"), AzOpsPackager.Check(dist));
    }

    [Theory]
    [InlineData("root", "isn't a path inside the install folder")]
    [InlineData("install.sh", "install.sh is missing")]
    [InlineData("install.ps1", "install.ps1 is missing")]
    [InlineData("README.txt", "README.txt is missing")]
    [InlineData("VERSION", "payload/VERSION is 1.0.1, not 1.0.0")]
    [InlineData("RID", "payload/RID doesn't match win-x64")]
    [InlineData("manifest", "MANIFEST.sha256 is missing")]
    [InlineData("hash", "MANIFEST.sha256 doesn't match")]
    [InlineData("unlisted", "MANIFEST.sha256 doesn't match")]
    [InlineData("carriage return", "MANIFEST.sha256 doesn't match")]
    [InlineData("unsorted", "MANIFEST.sha256 doesn't match")]
    [InlineData("exe", "is built for win-arm64, not win-x64")]
    [InlineData("marker", "is the installers' marker")]
    [InlineData("link", "isn't a regular file")]
    [InlineData("duplicate", "is there more than once")]
    [InlineData("traversal", "isn't a path inside the install folder")]
    public void CheckRejectsDamagedOfflineAssetsEvenWithAMatchingArchiveChecksum(string damage, string error)
    {
        const string rid = "win-x64";
        const string root = "azure-sre-offline-win-x64/";
        const string payload = root + "payload/";
        const string manifest = payload + OfflinePackage.Manifest;
        const string exe = payload + OfflinePackage.Out + "/azops.exe";
        var dist = Dist("offline-damage");
        var asset = Path.Combine(dist, AzOpsPackager.AssetName(rid, offline: true));
        var files = new List<(string Name, byte[] Content)>();
        using (var zip = ZipFile.OpenRead(asset))
            foreach (var entry in zip.Entries)
            {
                using var stream = entry.Open();
                using var bytes = new MemoryStream();
                stream.CopyTo(bytes);
                files.Add((entry.FullName, bytes.ToArray()));
            }
        void Set(string name, byte[] bytes) => files[files.FindIndex(f => f.Name == name)] = (name, bytes);
        var lines = Encoding.UTF8.GetString(files.Single(f => f.Name == manifest).Content).Split('\n', StringSplitOptions.RemoveEmptyEntries);
        switch (damage)
        {
            case "root": files = files.Select(f => ("wrong-root/" + f.Name[root.Length..], f.Content)).ToList(); break;
            case "VERSION": Set(payload + "VERSION", "1.0.1\n"u8.ToArray()); break;
            case "RID": Set(payload + "RID", "win-arm64\n"u8.ToArray()); break;
            case "manifest": files.RemoveAll(f => f.Name == manifest); break;
            case "hash": Set(payload + OfflinePackage.Plugin, "{}"u8.ToArray()); break;
            case "unlisted": files.Add((payload + "extra", [])); break;
            case "carriage return": Set(manifest, Encoding.UTF8.GetBytes(string.Join("\r\n", lines) + "\r\n")); break;
            case "unsorted": Set(manifest, Encoding.UTF8.GetBytes(string.Join('\n', lines.Reverse()) + "\n")); break;
            case "exe": Set(exe, Executable("win-arm64")); break;
            case "marker": files.Add((payload + "sub/.azops-install", [])); break;
            case "link": files.Add((payload + "link", "VERSION"u8.ToArray())); break;
            case "duplicate": files.Add((payload + "version", [])); break;
            case "traversal": files.Add((payload + "../..\\outside", [])); break;
            default: files.RemoveAll(f => f.Name == root + damage); break;
        }
        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (name, content) in files)
            {
                var entry = zip.CreateEntry(name);
                if (name == payload + "link") entry.ExternalAttributes = 0xA000 << 16;
                using var stream = entry.Open();
                stream.Write(content);
            }
        Replace(dist, rid, buffer.ToArray(), offline: true);
        var result = AzOpsPackager.Check(dist, "1.0.0");
        Assert.Contains(result, p => p.StartsWith(Path.GetFileName(asset) + ": ", StringComparison.Ordinal) && p.Contains(error, StringComparison.Ordinal));
        Assert.DoesNotContain(result, p => p.Contains(".sha256 doesn't match the asset", StringComparison.Ordinal));
    }

    [Fact]
    public void CheckRequiresOnlineAndOfflineVersionsToAgree()
    {
        var dist = Dist("offline-version-agreement");
        var repo = PluginRepo("1.0.1");
        AzOpsPackager.PackageOffline("win-x64", Publish("offline-new-version", "win-x64"), repo, dist, "1.0.1");
        Assert.Equal(Lines("the assets have different versions: 1.0.0, 1.0.1"), AzOpsPackager.Check(dist));
    }

    public void Dispose()
    {
        try { Directory.Delete(work, true); }
        catch (IOException) { }
    }

    // The release workflow gives the version to the packager, so the packager takes the versions the installers take.
    [Fact]
    public void TheCommandLineTakesTheVersionsTheInstallersTake()
    {
        Assert.All(VersionCases.Accepted, v => Assert.True(AzOpsPackager.IsReleaseVersion(v), v));
        Assert.All(VersionCases.Refused, v => Assert.False(AzOpsPackager.IsReleaseVersion(v), v));
        Assert.False(AzOpsPackager.IsReleaseVersion("latest"));
        foreach (var args in new[] { new[] { "--check", "dist", "--version", "1.2.3\n" }, ["--rid", "linux-x64", "--input", "in", "--output", "out", "--version", "1.2"] })
            Assert.Contains("isn't a version", Assert.ThrowsAny<Exception>(() => AzOpsPackager.Run(args, TextWriter.Null)).Message);
    }
}
