using System.Net;

namespace AzOps.Tests;

// MF item 7: help and routing keep read-only commands apart from commands that run inside a VM.
public class HelpAndRoutingTests
{
    private const string ReadOnly = "Read-only commands:";
    private const string Guest = "Commands that run inside a VM:";

    [Fact]
    public async Task HelpListsReadOnlyAndGuestCommandsUnderSeparateHeadings()
    {
        var run = await Azops.RunAsync(["--help"], new RecordingHandler(_ => RecordingHandler.Error(HttpStatusCode.NotFound, "UnexpectedTestRequest")));
        Assert.Equal(0, run.Exit);
        var groups = new Dictionary<string, List<string>>();
        string? heading = null;
        foreach (var line in run.Lines)
        {
            if (line.Trim() is ReadOnly or Guest)
                groups[heading = line.Trim()] = [];
            else if (line.Trim().Length == 0)
                heading = null;
            else if (heading is not null && line.Length - line.TrimStart().Length == 2)
                groups[heading].Add(line.Trim().Split(' ')[0]);
        }
        Assert.Equal([ReadOnly, Guest], groups.Keys);
        Assert.Equal(["whoami", "arg", "kql", "vm-status", "fw-deny", "changes"], groups[ReadOnly]);
        Assert.Equal(["runcmd", "net-path"], groups[Guest]);
        var note = run.Lines[Array.FindIndex(run.Lines, l => l.Trim() == Guest) + 1];
        Assert.Contains("change guest state", note);
        Assert.Contains("VM Run Command permission", note);
    }

    [Fact]
    public void RoutingStartsNetworkQuestionsWithFwDenyAndKeepsNetPathBehindApproval()
    {
        var folder = AppContext.BaseDirectory;
        while (folder is not null && !File.Exists(Path.Combine(folder, "instructions", "azure-sre.instructions.md")))
            folder = Path.GetDirectoryName(folder);
        Assert.NotNull(folder);
        var rows = File.ReadAllLines(Path.Combine(folder, "instructions", "azure-sre.instructions.md"));
        var network = Assert.Single(rows, r => r.StartsWith("| A machine can't reach", StringComparison.Ordinal));
        var start = network.IndexOf("start with", StringComparison.OrdinalIgnoreCase);
        Assert.True(start > 0 && network[start..].StartsWith("start with `azops fw-deny", StringComparison.OrdinalIgnoreCase), network);
        Assert.DoesNotContain("start with `azops net-path", network);
        var netPath = network.IndexOf("net-path", StringComparison.Ordinal);
        Assert.True(netPath > start && network[netPath..].Contains("approv"), network);
        foreach (var row in rows.Where(r => r.Contains("azops fw-deny")))
            foreach (var example in row.Split('`').Where(part => part.StartsWith("azops fw-deny", StringComparison.Ordinal)))
                Assert.Contains("--subscription", example);
    }
}
