using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace AzOps;

// What the security part of "azops check" may print. A value that came from Azure reaches the text report, the JSON
// output or an error line in one of two forms only: a member of a closed set (an enum whose unknown values all become
// Unrecognized), or a SafeText, which is free text after cleaning, masking and a length limit. No output function of
// the security part takes a plain string.

/// <summary>Free text from Azure after <see cref="TextSafety.Clean"/>. Nothing else makes one.</summary>
[JsonConverter(typeof(SafeTextJson))]
internal sealed class SafeText : IEquatable<SafeText>
{
    public string Value { get; }
    private SafeText(string value) => Value = value;
    public static SafeText From(string? raw) => new(TextSafety.Clean(raw));
    public bool Equals(SafeText? other) => other is not null && Value == other.Value;
    public override bool Equals(object? obj) => Equals(obj as SafeText);
    public override int GetHashCode() => Value.GetHashCode(StringComparison.Ordinal);
    public override string ToString() => Value;
}

internal sealed class SafeTextJson : JsonConverter<SafeText>
{
    public override SafeText Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        SafeText.From(reader.GetString());
    public override void Write(Utf8JsonWriter writer, SafeText value, JsonSerializerOptions options) => writer.WriteStringValue(value.Value);
}

/// <summary>Text that is written in the program, such as the name of a rule. The analyzer rule CA1857 refuses a value that is not a constant.</summary>
internal readonly struct Fixed
{
    public string Text { get; }
    private Fixed(string text) => Text = text;
    public static Fixed Of([ConstantExpected] string text) => new(text);
}

/// <summary>A part of a line that a SafeLine built. It holds only what a SafeLine takes, so it can go into another one.</summary>
internal readonly struct Piece
{
    public string Text { get; }
    private Piece(string text) => Text = text;
    public static Piece Of(SafeLine line) => new(line.Build());
}

internal static partial class TextSafety
{
    public const string Masked = "[masked]";
    public const string Unrecognized = "Unrecognized";
    public const int MaxLength = 120;

    // A value after a name that ends in one of these words and an equals sign, quoted or not.
    [GeneratedRegex("""(?i)([A-Za-z0-9_.-]*(?:key|sig|signature|secret|password|pwd|token))\s*=\s*(?:"[^"]*"?|'[^']*'?|[^\s;&,]+)""")]
    private static partial Regex NamedSecret();
    [GeneratedRegex(@"(?i)\bbearer\s+(?:""[^""]*""?|'[^']*'?|[^\s""']+)")]
    private static partial Regex Bearer();
    // Three base64url parts joined by dots: a JSON Web Token starts with eyJ; any other needs long parts.
    [GeneratedRegex(@"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*|[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}")]
    private static partial Regex Jwt();
    [GeneratedRegex(@"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")]
    private static partial Regex Email();
    [GeneratedRegex(@"(?<![0-9A-Fa-f])[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}(?![0-9A-Fa-f])")]
    private static partial Regex GuidText();
    [GeneratedRegex(@"(?<![0-9A-Za-z:.])[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?:%[0-9A-Za-z]+)?(?:/[0-9]{1,3})?")]
    private static partial Regex Ipv6Candidate();
    [GeneratedRegex(@"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?(?![0-9])")]
    private static partial Regex Ipv4();
    // 32 characters or more, padding counted: Base64 of 22 or 23 bytes is 30 or 31 characters and "==" or "=".
    [GeneratedRegex(@"[A-Za-z0-9+/_-]{32,}={0,2}|[A-Za-z0-9+/_-]{31}=|[A-Za-z0-9+/_-]{30}==")]
    private static partial Regex LongRun();
    [GeneratedRegex(@"\x1B\[[0-9;?]*[ -/]*[@-~]")]
    private static partial Regex Ansi();

    /// <summary>
    /// Cleans one name from Azure: control and direction characters go, white space becomes one space, anything that
    /// looks like an address, an ID, an email address, a key or a token becomes [masked], and what is left is cut at 120
    /// characters. Masking is done before the cut, so no part of a masked value is left at the end. It matches forms
    /// only: a secret in another form is not found.
    /// </summary>
    public static string Clean(string? raw)
    {
        if (string.IsNullOrEmpty(raw))
            return "";
        // A limit before any matching, so a very long value costs a bounded amount of work.
        var text = raw.Length > 8192 ? raw[..8192] : raw;
        text = Ansi().Replace(text, " ");
        var plain = new StringBuilder(text.Length);
        var space = false;
        foreach (var c in text)
        {
            var category = char.GetUnicodeCategory(c);
            if (char.IsWhiteSpace(c) || category is UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
            {
                space = plain.Length > 0;
                continue;
            }
            if (char.IsControl(c) || category is UnicodeCategory.Format or UnicodeCategory.Surrogate or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned)
                continue;
            if (space)
                plain.Append(' ');
            space = false;
            plain.Append(c);
        }
        text = plain.ToString();
        text = NamedSecret().Replace(text, m => m.Groups[1].Value + "=" + Masked);
        text = Bearer().Replace(text, Masked);
        text = Jwt().Replace(text, Masked);
        text = Email().Replace(text, Masked);
        text = GuidText().Replace(text, Masked);
        text = Ipv6Candidate().Replace(text, m => IsIpv6(m.Value) ? Masked : m.Value);
        text = Ipv4().Replace(text, Masked);
        var beforeRuns = text;
        text = LongRun().Replace(beforeRuns, m => LooksLikeKey(beforeRuns, m) ? Masked : m.Value);
        if (text.Length > MaxLength)
            text = text[..(char.IsHighSurrogate(text[MaxLength - 1]) ? MaxLength - 1 : MaxLength)] + "...";
        return text;
    }

    private static bool IsIpv6(string value)
    {
        var address = value.Split('/')[0];
        return address.Count(c => c == ':') >= 2 && IPAddress.TryParse(address, out var ip) &&
            ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
    }

    // One piece of an Azure type or path: a word in the casing Azure uses (managedClusters, publicIPAddresses,
    // storageAccounts, stexample001), a short prefix with a number (rg, vm, kv01), a word in capitals, or a number.
    [GeneratedRegex(@"^(?:(?:[A-Z]{1,4})?[a-z]{2,}(?:[A-Z]{1,4}[a-z]{2,})*[A-Z]{0,4}[0-9]{0,6}|[a-z]{1,3}[0-9]{0,6}|[A-Z]{1,16}[0-9]{0,6}|[0-9]{1,6})$")]
    private static partial Regex PathWord();

    private static readonly string[] PathMarkers = ["subscriptions", "resourceGroups", "providers"];

    // A long run is taken as a key when one of these holds, tried in this order:
    // 1. It is all hexadecimal.
    // 2. It holds a "+", which is in Base64 and in no ordinary name.
    // 3. It ends in "=": padding. This is before any rule about paths, so pieces that look like words do not save it.
    //    (A run that is 32 characters only with its padding is always a whole Base64 length.)
    // 4. It holds a "/" and is not an Azure type or path (see IsAzurePath). Base64 needs no digit and no padding, so
    //    a "/" between letters proves nothing; the run stays only when there is a positive sign of Azure.
    // 5. It has a piece of 32 characters or more between "/", "-" and "_".
    // A long name of words such as allow-inbound-from-the-office-network stays as it is. The line is on the careful
    // side: a path of words that is not Azure's (a URL path, a type of another publisher) is masked.
    private static bool LooksLikeKey(string text, Match run)
    {
        var value = run.Value;
        var body = value.TrimEnd('=');
        if (body.All(Uri.IsHexDigit))
            return true;
        if (body.Contains('+'))
            return true;
        if (body.Length != value.Length)
            return true;
        if (body.Contains('/') && !IsAzurePath(text, run.Index, body))
            return true;
        return body.Split('-', '_', '/').Any(p => p.Length >= 32);
    }

    // A run with "/" is an Azure type or path when both hold:
    // - the text just before it is "Microsoft." (Microsoft.Network/networkSecurityGroups/securityRules), or one of its
    //   segments is subscriptions, resourceGroups or providers;
    // - every piece between "/", "-" and "_" is a word, a short prefix or a number (PathWord).
    private static bool IsAzurePath(string text, int index, string body)
    {
        const string publisher = "Microsoft.";
        var afterPublisher = index >= publisher.Length &&
            string.Compare(text, index - publisher.Length, publisher, 0, publisher.Length, StringComparison.OrdinalIgnoreCase) == 0;
        var segments = body.Split('/');
        if (!afterPublisher && !segments.Any(s => PathMarkers.Contains(s, StringComparer.OrdinalIgnoreCase)))
            return false;
        return body.Split('/', '-', '_').All(p => p.Length == 0 || PathWord().IsMatch(p));
    }

    /// <summary>
    /// A value of a closed set. Anything else, a missing value included, is Unrecognized: the text is never kept.
    /// The comparison ignores case, and a number is not a name.
    /// </summary>
    public static T Closed<T>(string? value) where T : struct, Enum =>
        value is { Length: > 0 and <= 64 } && value.All(char.IsAsciiLetter) &&
        Enum.TryParse<T>(value, ignoreCase: true, out var parsed) && Enum.IsDefined(parsed)
            ? parsed : Enum.Parse<T>(Unrecognized);

    public static T Closed<T>(JsonElement row, string field) where T : struct, Enum => Closed<T>(Text(row, field));

    /// <summary>The text of a field, or null when the field is missing or is not text.</summary>
    public static string? Text(JsonElement row, string field) =>
        row.ValueKind == JsonValueKind.Object && row.TryGetProperty(field, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() : null;

    public static SafeText Name(JsonElement row, string field) => SafeText.From(Text(row, field));

    /// <summary>A time, or null when it is missing or can't be read. The text is never kept.</summary>
    public static DateTimeOffset? Time(string? value) =>
        value is { Length: > 0 and <= 64 } && DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time) ? time : null;
}

/// <summary>
/// Builds one line of the security report. A hole takes a SafeText, a member of a closed set, a number, a time, a
/// period or a Fixed text. There is no overload for a plain string, so a value from Azure that skipped
/// cleaning does not compile.
/// </summary>
[InterpolatedStringHandler]
internal ref struct SafeLine
{
    private readonly StringBuilder text;
    public SafeLine(int literalLength, int formattedCount) => text = new(literalLength + formattedCount * 16);
    public void AppendLiteral(string value) => text.Append(value);
    public void AppendFormatted(SafeText? value) => text.Append(value is null ? TextSafety.Unrecognized : value.Value);
    public void AppendFormatted(Fixed value) => text.Append(value.Text);
    public void AppendFormatted(Piece value) => text.Append(value.Text);
    public void AppendFormatted(int value) => text.Append(value.ToString(CultureInfo.InvariantCulture));
    public void AppendFormatted(long value) => text.Append(value.ToString(CultureInfo.InvariantCulture));
    public void AppendFormatted<T>(T value) where T : struct, Enum => text.Append(Enum.IsDefined(value) ? value.ToString() : TextSafety.Unrecognized);
    public void AppendFormatted(DateTimeOffset value) => text.Append(Triage.Tw(value));
    public void AppendFormatted(DateTimeOffset? value) => text.Append(value is { } time ? Triage.Tw(time) : TextSafety.Unrecognized);
    public void AppendFormatted(TimeSpan value) => text.Append(Triage.Span(value));
    public string Build() => text.ToString();
}

/// <summary>
/// Copies an object and keeps only the named fields. A path is the names from the top, joined by dots; "name[]"
/// goes into each object of an array. A field is kept only when it is a text, a number, a boolean or null: an
/// object or an array at the end of a path is dropped. So a reply can't bring anything that was not asked for.
/// </summary>
internal static class FieldAllowList
{
    private sealed class Node
    {
        public Dictionary<string, Node> Children { get; } = new(StringComparer.Ordinal);
        public bool Array { get; set; }
    }

    public static JsonElement Keep(JsonElement value, IReadOnlyList<string> paths)
    {
        var root = new Node();
        foreach (var path in paths)
        {
            var node = root;
            foreach (var part in path.Split('.'))
            {
                var array = part.EndsWith("[]", StringComparison.Ordinal);
                var name = array ? part[..^2] : part;
                if (!node.Children.TryGetValue(name, out var next))
                    node.Children[name] = next = new Node();
                next.Array |= array;
                node = next;
            }
        }
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
            Write(writer, value, root);
        using var document = JsonDocument.Parse(stream.ToArray());
        return document.RootElement.Clone();
    }

    private static void Write(Utf8JsonWriter writer, JsonElement value, Node node)
    {
        writer.WriteStartObject();
        if (value.ValueKind == JsonValueKind.Object)
            foreach (var (name, child) in node.Children)
            {
                if (!value.TryGetProperty(name, out var field))
                    continue;
                if (child.Children.Count == 0)
                {
                    if (field.ValueKind is JsonValueKind.String or JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False or JsonValueKind.Null)
                    {
                        writer.WritePropertyName(name);
                        field.WriteTo(writer);
                    }
                }
                else if (child.Array && field.ValueKind == JsonValueKind.Array)
                {
                    writer.WriteStartArray(name);
                    foreach (var item in field.EnumerateArray())
                        Write(writer, item, child);
                    writer.WriteEndArray();
                }
                else if (!child.Array && field.ValueKind == JsonValueKind.Object)
                {
                    writer.WritePropertyName(name);
                    Write(writer, field, child);
                }
            }
        writer.WriteEndObject();
    }
}

internal static class Safe
{
    public static string L(SafeLine line) => line.Build();
}
