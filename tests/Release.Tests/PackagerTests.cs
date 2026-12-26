using System.Formats.Tar;
using System.IO.Compression;

namespace Release.Tests;

public class PackagerTests : IDisposable
{
    private readonly string work = Directory.CreateTempSubdirectory("azops-packager-").FullName;

    private string Publish(string name, bool windows)
    {
        var dir = Directory.CreateDirectory(Path.Combine(work, name)).FullName;
        File.WriteAllText(Path.Combine(dir, windows ? "azops.exe" : "azops"), "binary");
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
        var asset = AzOpsPackager.Package("linux-arm64", Publish("linux", false), dist, "v1.2.3");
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
        var asset = AzOpsPackager.Package("win-arm64", Publish("win", true), dist);
        using var zip = ZipFile.OpenRead(asset);
        Assert.Equal(["azops.dll", "azops.exe", "createdump", "sub/data.json"], zip.Entries.Select(e => e.FullName).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void ChecksumFilesMatchTheAssets()
    {
        var dist = Path.Combine(work, "dist");
        var tar = AzOpsPackager.Package("osx-x64", Publish("osx", false), dist, "0.9.0");
        var zip = AzOpsPackager.Package("win-x64", Publish("win", true), dist, "0.9.0");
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
            AzOpsPackager.Package("win-x64", Publish("unix-only", false), work)).Message);
        Assert.Throws<AzOpsPackager.UsageError>(() => AzOpsPackager.Run(["--rid", "win-x64"], TextWriter.Null));
        Assert.Throws<AzOpsPackager.UsageError>(() => AzOpsPackager.Run(["--bogus"], TextWriter.Null));
    }

    [Fact]
    public void CheckNeedsEveryRidAndMatchingChecksums()
    {
        var dist = Path.Combine(work, "all");
        foreach (var rid in AzOpsPackager.Rids.Skip(1))
            AzOpsPackager.Package(rid, Publish(rid, rid.StartsWith("win-", StringComparison.Ordinal)), dist, "1.0.0");
        var output = new StringWriter();
        Assert.Equal(1, AzOpsPackager.Run(["--check", dist], output));
        Assert.Equal("azops-osx-arm64.tar.gz: the asset or its .sha256 file is missing", output.ToString().Trim());

        var first = AzOpsPackager.Package(AzOpsPackager.Rids[0], Publish("first", false), dist, "1.0.0");
        File.Delete(Path.Combine(dist, "SHA256SUMS"));
        output = new StringWriter();
        Assert.Equal(0, AzOpsPackager.Run(["--check", dist], output));
        Assert.Equal(Path.Combine(dist, "SHA256SUMS"), output.ToString().Trim());
        Assert.Equal(6, File.ReadAllLines(Path.Combine(dist, "SHA256SUMS")).Length);

        File.AppendAllText(first, "tampered");
        Assert.Equal(["azops-osx-arm64.tar.gz: .sha256 doesn't match the asset"], AzOpsPackager.Check(dist));
        Assert.Throws<AzOpsPackager.UsageError>(() => AzOpsPackager.Run(["--check", dist, "--rid", "win-x64"], TextWriter.Null));
    }

    [Fact]
    public void CommandLineWritesTheAssetPath()
    {
        var output = new StringWriter();
        var dist = Path.Combine(work, "cli");
        Assert.Equal(0, AzOpsPackager.Run(["--rid", "osx-arm64", "--input", Publish("cli", false), "--output", dist, "--version", "2.0.0"], output));
        Assert.Equal(Path.Combine(dist, "azops-osx-arm64.tar.gz"), output.ToString().Trim());
    }

    public void Dispose()
    {
        try { Directory.Delete(work, true); }
        catch (IOException) { }
    }
}
