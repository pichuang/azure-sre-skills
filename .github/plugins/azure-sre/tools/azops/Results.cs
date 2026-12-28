using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AzOps;

internal sealed record Subscription(string Id, string Name, string? TenantId);
internal sealed record WhoAmIResult(Identity Identity, IReadOnlyList<Subscription> Subscriptions);
internal sealed record QueryTable(string Name, string[] Columns, IReadOnlyList<Dictionary<string, object?>> Rows);
internal sealed record GraphResult(IReadOnlyList<Dictionary<string, JsonElement>> Rows, bool Truncated, string? Warning)
{
    // The subscription IDs that were queried, or the text "all readable subscriptions".
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public object? Scope { get; init; }
}
internal sealed record LogsResult(IReadOnlyList<QueryTable> Tables, bool Partial, string? Error);
internal sealed record Vm(string Id, string Name, string Os, string Power, string Agent, string[] PrivateIps);
internal sealed record VmStatusResult(string Target, Vm? Vm, string? Error);
internal sealed record RunResult(string Target, string? Id, string Status, int? ExitCode, double ElapsedSeconds,
    string Stdout, string Stderr, string OutputState, string? Error,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DateTimeOffset? ExecutionStartTime = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DateTimeOffset? ExecutionEndTime = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Warning = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? Chunks = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? CleanupWarning = null);
internal sealed record ErrorResult(string Error, int ExitCode);

internal static class Output
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web) { WriteIndented = false };
    public static void Json<T>(TextWriter writer, T result) => writer.WriteLine(JsonSerializer.Serialize(result, Options));

    public static void Table(TextWriter writer, string[] headers, IEnumerable<object?[]> rows, int width = 72)
    {
        var cells = rows.Select(r => r.Select(c => Short(Display(c), width)).ToArray()).ToArray();
        if (cells.Length == 0)
        {
            writer.WriteLine("(no rows)");
            return;
        }
        headers = headers.Select(h => SafeText(h)).ToArray();
        var widths = headers.Select((h, i) => Math.Max(h.Length, cells.Max(r => r[i].Length))).ToArray();
        string Line(string[] items) => string.Join("  ", items.Select((c, i) =>
            i == items.Length - 1 ? c : c.PadRight(widths[i]))).TrimEnd();
        writer.WriteLine(Line(headers));
        foreach (var row in cells)
            writer.WriteLine(Line(row));
    }

    public static void Runs(TextWriter writer, IEnumerable<RunResult> results, bool managed, bool full = false)
    {
        var rows = results.ToArray();
        string[] headers = ["VM", "STATUS", "EXIT", "SECONDS", "OUTPUT", "ERROR"];
        if (full)
            headers = [.. headers, "CHUNKS"];
        if (managed)
            headers = [.. headers, "START (UTC)", "END (UTC)"];
        Table(writer, headers, rows.Select(r =>
        {
            object?[] cells = [r.Target, r.Status, r.ExitCode, r.ElapsedSeconds, r.OutputState, r.Error];
            if (full)
                cells = [.. cells, r.Chunks];
            return managed ? [.. cells, r.ExecutionStartTime, r.ExecutionEndTime] : cells;
        }));
        foreach (var r in rows)
        {
            if (r.Warning is not null)
                writer.WriteLine($"\n[{SafeText(r.Target)}] Warning: {SafeText(r.Warning)}");
            if (r.CleanupWarning is not null)
                writer.WriteLine($"\n[{SafeText(r.Target)}] Warning: {SafeText(r.CleanupWarning)}");
            if (full && r.Error is { Length: > 72 })
                writer.WriteLine($"\n[{SafeText(r.Target)}] Error: {SafeText(r.Error)}");
        }
        foreach (var r in rows.Where(r => r.Stdout.Length > 0 || r.Stderr.Length > 0))
        {
            if (r.Stdout.Length > 0)
                writer.WriteLine($"\n[{SafeText(r.Target)} stdout]\n{SafeText(r.Stdout, multiline: true)}");
            if (r.Stderr.Length > 0)
                writer.WriteLine($"\n[{SafeText(r.Target)} stderr]\n{SafeText(r.Stderr, multiline: true)}");
        }
    }

    public static object? LogValue(object? value, TimeZoneInfo? zone) => value switch
    {
        DateTimeOffset t => zone is null ? t.ToUniversalTime() : TimeZoneInfo.ConvertTime(t, zone),
        BinaryData data => ParseDynamic(data),
        _ => value
    };

    private static JsonElement ParseDynamic(BinaryData data)
    {
        using var json = JsonDocument.Parse(data.ToMemory());
        return json.RootElement.Clone();
    }

    private static string Display(object? value) => SafeText(value switch
    {
        null or JsonElement { ValueKind: JsonValueKind.Null } => "-",
        JsonElement { ValueKind: JsonValueKind.String } json => json.GetString()!,
        JsonElement json => json.GetRawText(),
        DateTimeOffset time => time.ToString("O", CultureInfo.InvariantCulture),
        IFormattable formatted => formatted.ToString(null, CultureInfo.InvariantCulture),
        _ => value.ToString() ?? ""
    });

    // Quotes a value in a printed command so the command can be pasted into a shell as it is: PowerShell on Windows,
    // a POSIX shell elsewhere. PowerShell reads a backslash inside single quotes as itself, and ends the quotes at a
    // single quote or at one of the curly ones U+2018 to U+201B, so each of those five is written twice. A POSIX shell
    // closes the quotes at a single quote only, escapes it, and opens them again.
    internal static string ShellArg(string value) => ShellArg(value, OperatingSystem.IsWindows());

    internal static string ShellArg(string value, bool powerShell) =>
        powerShell ? "'" + string.Concat(value.Select(c => c is '\'' or (>= '\u2018' and <= '\u201B') ? $"{c}{c}" : c.ToString())) + "'" :
        !value.Contains('\'') ? $"'{value}'" :
        value.IndexOfAny(['"', '$', '`', '\\', '!']) < 0 ? $"\"{value}\"" :
        "'" + value.Replace("'", "'\\''", StringComparison.Ordinal) + "'";

    internal static string SafeText(string value, bool multiline = false) =>
        string.Concat(value.Replace("\r\n", "\n", StringComparison.Ordinal).Select(c => c switch
        {
            '\n' => multiline ? "\n" : "\\n",
            '\r' => "\\r",
            '\t' => multiline ? "\t" : "\\t",
            _ when (char.IsControl(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format) => $"\\u{(int)c:x4}",
            _ => c.ToString()
        }));

    private static string Short(string value, int width) => value.Length <= width ? value :
        value[..(char.IsHighSurrogate(value[width - 4]) ? width - 4 : width - 3)] + "...";
}
