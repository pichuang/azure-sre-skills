using System.Text.Json;

namespace AzOps.Tests;

public class OutputTests
{
    [Fact]
    public void TableIsCompactAndDoesNotExecuteTerminalControlCharacters()
    {
        using var writer = new StringWriter();
        Output.Table(writer, ["VM", "OUTPUT"], [ ["vm1", "one\n\u001b[31m" + new string('x', 100)] ]);
        var text = writer.ToString();
        Assert.Contains("one\\n\\u001b[31m", text);
        Assert.Contains("...", text);
        Assert.DoesNotContain('\u001b', text);
        Assert.Equal(2, text.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);
    }

    [Fact]
    public void RunJsonPreservesStreamsAndUnknownExitCode()
    {
        using var writer = new StringWriter();
        Output.Json(writer, new RunResult("vm1", null, "output-incomplete", null, 1.25,
            "one\ntwo", "error", "unverified", "missing markers"));
        using var doc = JsonDocument.Parse(writer.ToString());
        Assert.Equal("one\ntwo", doc.RootElement.GetProperty("stdout").GetString());
        Assert.Equal("error", doc.RootElement.GetProperty("stderr").GetString());
        Assert.Equal(JsonValueKind.Null, doc.RootElement.GetProperty("exitCode").ValueKind);
    }

    [Fact]
    public void TimeZoneConversionPreservesInstantAndOnlyChangesTypedDates()
    {
        var zone = TimeZoneInfo.FindSystemTimeZoneById("Asia/Taipei");
        var utc = new DateTimeOffset(2026, 12, 6, 18, 30, 0, TimeSpan.Zero);
        var taipei = Assert.IsType<DateTimeOffset>(Output.LogValue(utc, zone));
        Assert.Equal(utc, taipei);
        Assert.Equal(TimeSpan.FromHours(8), taipei.Offset);
        Assert.Equal(7, taipei.Day);
        Assert.Equal(2, taipei.Hour);
        Assert.Equal("2026-12-06T18:30:00Z", Output.LogValue("2026-12-06T18:30:00Z", zone));
    }
}
