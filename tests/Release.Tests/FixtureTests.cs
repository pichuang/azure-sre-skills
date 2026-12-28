namespace Release.Tests;

// The helpers the other tests stand on. Each of these failed on one CI system only, so they are checked here
// where every system runs them.
public class FixtureTests
{
    [Fact]
    public void PhysicalPathOfARootIsTheRoot()
    {
        var roots = new[] { Path.GetPathRoot(Path.GetTempPath())!, Path.GetPathRoot(Repo.Root)! }.Distinct();
        foreach (var root in roots)
            Assert.Equal(root, ReleaseFixture.PhysicalPath(new DirectoryInfo(root)));
        var temp = Directory.CreateTempSubdirectory("azops-fixture-");
        try { Assert.True(Directory.Exists(ReleaseFixture.PhysicalPath(temp))); }
        finally { temp.Delete(); }
    }

    [NeedsFact("sh")]
    public void PhysicalPathFollowsALinkAboveTheFolder()
    {
        var work = ReleaseFixture.Shared.NewCaseDir("fixture-link");
        var real = Directory.CreateDirectory(Path.Combine(work, "real", "inner")).FullName;
        Directory.CreateSymbolicLink(Path.Combine(work, "alias"), Path.Combine(work, "real"));
        Assert.Equal(real, ReleaseFixture.PhysicalPath(new DirectoryInfo(Path.Combine(work, "alias", "inner"))));
    }

    // Git writes its objects read-only and, on Windows, hides .git.
    [Fact]
    public void DeleteRemovesReadOnlyAndHiddenFiles()
    {
        var work = Directory.CreateTempSubdirectory("azops-fixture-").FullName;
        var objects = Directory.CreateDirectory(Path.Combine(work, ".git", "objects", "6c")).FullName;
        var file = Path.Combine(objects, "195af0");
        File.WriteAllText(file, "object");
        File.SetAttributes(file, FileAttributes.ReadOnly);
        if (OperatingSystem.IsWindows())
            File.SetAttributes(Path.Combine(work, ".git"), FileAttributes.Directory | FileAttributes.Hidden);
        TestFolders.Delete(work);
        Assert.False(Directory.Exists(work));
    }

    // A link, as a root or below it, is removed at most itself: what it points to keeps its files and their
    // read-only mark. On Windows the link is a junction, which needs no special rights.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void DeleteNeverChangesWhatALinkPointsTo(bool rootIsLink)
    {
        var work = Directory.CreateTempSubdirectory("azops-fixture-").FullName;
        var target = Directory.CreateDirectory(Path.Combine(work, "elsewhere")).FullName;
        var kept = Path.Combine(target, "kept.txt");
        File.WriteAllText(kept, "mine");
        File.SetAttributes(kept, FileAttributes.ReadOnly);
        var root = rootIsLink ? Path.Combine(work, "root") : Directory.CreateDirectory(Path.Combine(work, "root")).FullName;
        var link = rootIsLink ? root : Path.Combine(root, "link");
        try
        {
            if (OperatingSystem.IsWindows())
            {
                var made = Proc.Run(Tools.WindowsPowerShell ?? Tools.Pwsh!, ["-NoProfile", "-Command", "New-Item -ItemType Junction -Path $env:AZOPS_TEST_LINK -Target $env:AZOPS_TEST_TARGET | Out-Null"],
                    new Dictionary<string, string?> { ["AZOPS_TEST_LINK"] = link, ["AZOPS_TEST_TARGET"] = target });
                Assert.True(made.ExitCode == 0, made.ToString());
            }
            else
                Directory.CreateSymbolicLink(link, target);

            if (rootIsLink)
            {
                Assert.Contains("is a link", Assert.Throws<InvalidOperationException>(() => TestFolders.Delete(root)).Message);
                Assert.Contains("is a link", Assert.Throws<InvalidOperationException>(() => TestFolders.Delete(root + Path.DirectorySeparatorChar)).Message);
                Assert.True(Directory.Exists(root));
            }
            else
            {
                TestFolders.Delete(root);
                Assert.False(Directory.Exists(root));
            }
            Assert.Equal("mine", File.ReadAllText(kept));
            Assert.True(File.GetAttributes(kept).HasFlag(FileAttributes.ReadOnly));
        }
        finally
        {
            if (rootIsLink && Directory.Exists(root))
                Directory.Delete(root);
            TestFolders.Delete(work);
        }
    }

    // A cleanup that fails is reported next to the failure of the test, never in its place.
    [Fact]
    public void ACleanupFailureDoesNotHideTheFailureOfTheTest()
    {
        var missing = Path.Combine(Path.GetTempPath(), "azops-fixture-missing-" + Guid.NewGuid().ToString("N"));
        var failure = new InvalidOperationException("the test failed");
        var both = Assert.Throws<AggregateException>(() => TestFolders.DeleteAfter(failure, missing));
        Assert.Contains("the test failed", both.Message);
        Assert.Contains(missing, both.Message);
        Assert.Equal(2, both.InnerExceptions.Count);
        Assert.Same(failure, both.InnerExceptions[0]);

        // The cleanup alone fails the test, and so does the test alone.
        Assert.ThrowsAny<IOException>(() => TestFolders.DeleteAfter(null, missing));
        var work = Directory.CreateTempSubdirectory("azops-fixture-").FullName;
        Assert.Same(failure, Assert.Throws<InvalidOperationException>(() => TestFolders.DeleteAfter(failure, work)));
        Assert.False(Directory.Exists(work));
        TestFolders.DeleteAfter(null, Directory.CreateTempSubdirectory("azops-fixture-").FullName);
    }

    // A stalled download holds no thread of the server: with many of them open, other requests are answered.
    [Fact]
    public async Task StalledDownloadsDoNotKeepOtherRequestsWaiting()
    {
        var release = ReleaseFixture.Shared;
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        var stalled = Enumerable.Range(0, 200).Select(n => http.GetAsync($"{release.SilentReleases}/fixture-{n}", HttpCompletionOption.ResponseHeadersRead)).ToArray();
        var clock = System.Diagnostics.Stopwatch.StartNew();
        while (release.Server.RequestsFor("/silent/fixture-") < stalled.Length && clock.Elapsed < TimeSpan.FromSeconds(30))
            await Task.Delay(50);
        Assert.Equal(stalled.Length, release.Server.RequestsFor("/silent/fixture-"));
        clock.Restart();
        using var missing = await http.GetAsync($"{release.Releases}/fixture-missing");
        Assert.Equal(System.Net.HttpStatusCode.NotFound, missing.StatusCode);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"A request took {clock.Elapsed} while downloads were stalled.");
        http.CancelPendingRequests();
        await Task.WhenAll(stalled.Select(t => t.ContinueWith(_ => { })));
    }

    // A CI runner has az in /usr/bin. A case decides whether az and copilot exist, so the machine's own are
    // taken off the folders install.sh runs with, and everything else in those folders still runs.
    [NeedsFact("sh")]
    public void HideToolsLeavesOutOnlyTheNamedTools()
    {
        var i = (ShInstaller)Installer.Need("sh");
        var c = i.NewCase(ReleaseFixture.Shared, "fixture-hide");
        var system = Directory.CreateDirectory(Path.Combine(c.Dir, "system")).FullName;
        var other = Directory.CreateDirectory(Path.Combine(c.Dir, "other")).FullName;
        foreach (var name in new[] { "az", "copilot", "kept" })
            OfflinePackage.WriteShell(Path.Combine(system, name), $"echo real-{name}");
        File.CreateSymbolicLink(Path.Combine(other, "az"), Path.Combine(c.Dir, "nowhere"));
        var plain = Directory.CreateDirectory(Path.Combine(c.Dir, "plain")).FullName;
        OfflinePackage.WriteShell(Path.Combine(plain, "also-kept"), "echo also");

        var path = ShInstaller.HideTools([system, other, plain], ["az", "copilot"], Path.Combine(c.Dir, "shadow")).Split(':');
        Assert.Equal(3, path.Length);
        Assert.DoesNotContain(system, path);
        Assert.DoesNotContain(other, path);
        Assert.Equal(plain, path[2]);
        Assert.Equal(["kept"], Directory.GetFileSystemEntries(path[0]).Select(Path.GetFileName));
        Assert.Empty(Directory.GetFileSystemEntries(path[1]));

        c.Env["PATH"] = string.Join(':', path) + ":" + ShInstaller.SystemPath;
        var r = i.Shell(c, "kept && also-kept && ! command -v az && ! command -v copilot");
        Assert.True(r.ExitCode == 0, r.ToString());
        Assert.Equal(["real-kept", "also"], r.Lines.Where(l => l.Length != 0));
    }

    // What the machine has installed doesn't reach a case: with no stand-in, install.sh finds neither tool.
    [NeedsFact("sh")]
    public void ACaseDoesNotSeeTheMachinesAzOrCopilot()
    {
        var i = (ShInstaller)Installer.Need("sh");
        var plain = i.NewCase(ReleaseFixture.Shared, "fixture-path");
        var offline = i.NewCase(ReleaseFixture.Shared, "fixture-path-offline");
        _ = new OfflineTools(i, offline, copilot: false, az: false);
        foreach (var c in new[] { plain, offline })
        {
            var r = i.Shell(c, "command -v az || command -v copilot");
            Assert.True(r.ExitCode != 0, r.ToString());
            // The tools install.sh itself needs are still there.
            var tools = i.Shell(c, "command -v curl && command -v tar && command -v mv && command -v ln");
            Assert.True(tools.ExitCode == 0, tools.ToString());
        }
    }
}
