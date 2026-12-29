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

    // A value after a name that ends in one of these words and an equals sign, quoted or not. What stands right
    // behind the closing quote, up to white space or a separator, is taken with it. The first form of the
    // value is what this function printed itself at the end of a text it cut: "name=[masked]..." or "name=...". It is
    // not taken as a new value, so cleaning a cleaned text keeps the three full stops.
    [GeneratedRegex("""(?i)([A-Za-z0-9_.-]*(?:key|sig|signature|secret|password|pwd|token))(\s*=\s*)((?-i:\[masked\])?(?=\.\.\.\z)|"[^"]*"?[^\s;&,]*|'[^']*'?[^\s;&,]*|[^\s;&,]+)""")]
    private static partial Regex NamedSecret();
    // The word is found wherever it stands, also right after a number ("...:5Bearer <token>"). Right after a letter
    // it is the end of another word ("JwtBearer authentication failed") and is left, unless that letter is masked.
    [GeneratedRegex(@"(?i)bearer\s+(?:""[^""]*""?|'[^']*'?|[^\s""']+)")]
    private static partial Regex Bearer();
    // Three base64url parts joined by dots: a JSON Web Token starts with eyJ; any other needs long parts.
    [GeneratedRegex(@"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*|[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}")]
    private static partial Regex Jwt();
    [GeneratedRegex(@"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")]
    private static partial Regex Email();
    [GeneratedRegex(@"[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}")]
    private static partial Regex GuidText();
    // Tried at one position at a time (see MarkAddresses): four numbers joined by full stops, with a prefix length when one follows.
    [GeneratedRegex(@"\G(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?")]
    private static partial Regex Ipv4Here();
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
        for (var index = 0; index < text.Length;)
        {
            // A character outside the first plane is two code units: it is kept whole or left out whole. Half of a pair on its own goes.
            if (!Rune.TryGetRuneAt(text, index, out var rune))
            {
                index++;
                continue;
            }
            var at = index;
            index += rune.Utf16SequenceLength;
            var category = Rune.GetUnicodeCategory(rune);
            if (Rune.IsWhiteSpace(rune) || category is UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
            {
                space = plain.Length > 0;
                continue;
            }
            if (Rune.IsControl(rune) || category is UnicodeCategory.Format or UnicodeCategory.Surrogate or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned)
                continue;
            if (space)
                plain.Append(' ');
            space = false;
            plain.Append(text, at, rune.Utf16SequenceLength);
        }
        text = plain.ToString();

        // Find first, mask once. Every pattern is matched against this same text and only marks what it found: no
        // pattern sees what another one masked, so the order of the patterns changes nothing and no mask can cut a
        // value in two. Marks that touch or overlap are printed as one [masked].
        var masked = new bool[text.Length];
        // White space around the "=" of a named secret: left out, so the name and "=" are printed as "name=".
        var dropped = new bool[text.Length];
        // After a match, the search goes on inside it, not behind it: behind the name of a secret, the word "bearer",
        // the first full stop of a token, the "@" of an email address, the first character of a GUID. So a value
        // never hides a second name or word that stands in it and whose own value reaches further.
        var secrets = new List<Match>();
        for (var secret = NamedSecret().Match(text); secret.Success; secret = NamedSecret().Match(text, secret.Groups[3].Index))
        {
            Mark(masked, secret.Groups[3].Index, secret.Groups[3].Length);
            secrets.Add(secret);
        }
        // Decided after the addresses are marked: a "bearer" right after a letter, and a long run that is an Azure path.
        var bearersAfterLetter = new List<Match>();
        var paths = new List<(int Start, int End, int GuardStart, int GuardEnd)>();
        for (var match = Bearer().Match(text); match.Success; match = Bearer().Match(text, match.Index + "bearer".Length))
            if (match.Index > 0 && char.IsLetter(text[match.Index - 1]))
                bearersAfterLetter.Add(match);
            else
                Mark(masked, match.Index, match.Length);
        for (var match = Jwt().Match(text); match.Success; match = Jwt().Match(text, text.IndexOf('.', match.Index) + 1))
            Mark(masked, match.Index, match.Length);
        for (var match = Email().Match(text); match.Success; match = Email().Match(text, text.IndexOf('@', match.Index) + 1))
            Mark(masked, match.Index, match.Length);
        var guids = new List<Match>();
        for (var match = GuidText().Match(text); match.Success; match = GuidText().Match(text, match.Index + 1))
        {
            Mark(masked, match.Index, match.Length);
            guids.Add(match);
        }
        foreach (Match run in LongRun().Matches(text))
        {
            // A GUID is not part of a long run: the pieces before and after it are looked at each on its own, so a
            // resource ID keeps its words when the subscription ID in it is masked. A GUID with a hexadecimal digit
            // right next to it may be a piece of something longer, so the run is not cut there.
            var (from, body) = (run.Index, run.Index + run.Value.TrimEnd('=').Length);
            foreach (var guid in guids)
            {
                var after = guid.Index + guid.Length;
                if (guid.Index < from || guid.Index >= body ||
                    (guid.Index > 0 && char.IsAsciiHexDigit(text[guid.Index - 1])) || (after < text.Length && char.IsAsciiHexDigit(text[after])))
                    continue;
                MarkRun(text, masked, paths, from, guid.Index, guid.Index, afterGuid: from != run.Index, beforeGuid: true);
                from = guid.Index + guid.Length;
            }
            MarkRun(text, masked, paths, from, body, run.Index + run.Length, afterGuid: from != run.Index, beforeGuid: false);
        }
        // Last, because of the one exception of the addresses: it asks whether the character before a piece is masked.
        MarkAddresses(text, masked);
        // A long run stays readable as an Azure path only when nothing is marked in it, in the "Microsoft." that
        // vouches for it, or directly next to either (a GUID that cut the run is not counted). Otherwise it is
        // masked, as a run with "/" that is no Azure path is. A "bearer" after a letter is masked when that letter is.
        // Each of these marks can change what the addresses and the others see, so it is done again until nothing
        // changes; after three times, whatever is still open is masked.
        for (var round = 0; bearersAfterLetter.Count + paths.Count > 0; round++)
        {
            var bearers = bearersAfterLetter.Where(b => round >= 3 || masked[b.Index - 1]).ToList();
            var runs = paths.Where(r => round >= 3 || masked.AsSpan(r.GuardStart, r.GuardEnd - r.GuardStart).Contains(true)).ToList();
            if (bearers.Count + runs.Count == 0)
                break;
            foreach (var bearer in bearers)
                Mark(masked, bearer.Index, bearer.Length);
            foreach (var run in runs)
                Mark(masked, run.Start, run.End - run.Start);
            bearersAfterLetter.RemoveAll(bearers.Contains);
            paths.RemoveAll(runs.Contains);
            MarkAddresses(text, masked);
        }
        // The name of a secret and "=" are printed as "name=", without the white space around the "=". When the end
        // of the name is masked by something else, the "=" goes with it.
        foreach (var secret in secrets)
        {
            var (from, to) = (secret.Groups[2].Index, secret.Groups[3].Index);
            if (masked[from - 1])
                Mark(masked, from, to - from);
            else
                for (var at = from; at < to; at++)
                    dropped[at] = text[at] == ' ';
        }

        // What is printed is cut at 120 characters, and three full stops say so. A [masked] is put in whole or not at
        // all. A text that ends in three full stops and is no longer than a cut text is not cut: it is what this
        // function printed, or it is as short as that.
        var result = new StringBuilder(Math.Min(text.Length, MaxLength) + 16);
        var (fits, whole) = (0, true);
        for (var at = 0; at < text.Length && whole; at++)
        {
            if (masked[at] ? at > 0 && masked[at - 1] : dropped[at])
                continue;
            if (masked[at])
                result.Append(Masked);
            else if (char.IsHighSurrogate(text[at]))
                result.Append(text, at++, 2);
            else
                result.Append(text[at]);
            if (result.Length <= MaxLength)
                fits = result.Length;
            whole = result.Length <= MaxLength + 3;
        }
        if (whole && (result.Length <= MaxLength || result.ToString().EndsWith("...", StringComparison.Ordinal)))
            return result.ToString();
        result.Length = fits;
        return result.Append("...").ToString();
    }

    private static void Mark(bool[] masked, int index, int length) => masked.AsSpan(index, length).Fill(true);

    // The piece of a run from start to end, with its padding: body is where the padding starts. A piece that is not a
    // key only because it is an Azure path is put on the list, with the range in which nothing may be marked.
    private static void MarkRun(string text, bool[] masked, List<(int, int, int, int)> paths, int start, int body, int end, bool afterGuid, bool beforeGuid)
    {
        // The lengths of LongRun, for a piece that a GUID cut off.
        var isLong = body - start >= 32 || (body - start == 31 && end - body >= 1) || (body - start == 30 && end - body == 2);
        if (!isLong)
            return;
        var kind = KindOfRun(text, start, text[start..end], out var byPublisher);
        if (kind == RunKind.Key)
            Mark(masked, start, end - start);
        else if (kind == RunKind.AzurePath)
        {
            // "Microsoft." and the character before it, or the character before the run; and the character after it.
            var guardStart = byPublisher ? start - "Microsoft.".Length - 1 : start - (afterGuid ? 0 : 1);
            paths.Add((start, end, Math.Max(guardStart, 0), Math.Min(end + (beforeGuid ? 0 : 1), text.Length)));
        }
    }

    // The longest text of an IPv6 address, with an IPv4 part at the end.
    private const int Ipv6Length = 45;

    // Addresses are found by trying at every position, not by one pattern over the text: an address can have a name
    // and a colon before it, more hexadecimal letters or digits before or after it, a full stop after it, or another
    // address right behind it or in it.
    //
    // The rule: every position of the text is tried as the start of an address, also a position inside or right
    // after something that is already marked. From a position, the characters of an address that follow (hexadecimal
    // digits, ":" and "."; 45 at most, the longest text of an address) are tried as an address, the longest piece
    // first, and the first piece that is an IPv6 address is marked. Four numbers joined by full stops that start at
    // the position are marked as an IPv4 address. So a long text costs a bounded amount of work for each position.
    //
    // A zone ("%eth0") and a prefix length ("/64") are marked in addition, after an address that was marked and that
    // ends where the "%" or the "/" stands. They hide nothing: the positions in them are tried like all others.
    //
    // One exception, and only this one: directly after a letter or a digit that is printed, a piece without a digit
    // is left as it is. Ordinary text has "::" between two names ("Type::Member", "std::cout"), and the letters a to f
    // next to it are the end of a word there. What decides is the character directly before the piece: "dead::beef"
    // is masked in "peer:dead::beef" and at the start of a name, and left in "xdead::beef". When the character before
    // the piece is masked itself, the piece is masked too. Positions are tried from the left and a mark never reaches
    // to the left of its position, so what is before a position is settled when the position is tried.
    private static void MarkAddresses(string text, bool[] masked)
    {
        if (text.AsSpan().Count(':') < 2 && text.AsSpan().Count('.') < 3)
            return;
        for (var at = 0; at < text.Length; at++)
        {
            if (!IsOfAddress(text[at]))
                continue;
            var (limit, colons) = (at, 0);
            for (; limit < text.Length && limit - at < Ipv6Length && IsOfAddress(text[limit]); limit++)
                colons += text[limit] == ':' ? 1 : 0;
            var end = 0;
            if (colons >= 2)
            {
                var afterWord = at > 0 && char.IsAsciiLetterOrDigit(text[at - 1]) && !masked[at - 1];
                for (var to = limit; to > at + 1 && end == 0; to--)
                {
                    var piece = text.AsSpan(at, to - at);
                    if ((!afterWord || piece.ContainsAnyInRange('0', '9')) && IsIpv6(piece))
                        end = to;
                }
            }
            if (end != 0)
            {
                if (end < text.Length && text[end] == '%')
                {
                    var zone = end + 1;
                    while (zone < text.Length && char.IsAsciiLetterOrDigit(text[zone]))
                        zone++;
                    end = zone > end + 1 ? zone : end;
                }
                if (end < text.Length && text[end] == '/')
                {
                    var length = end + 1;
                    while (length < text.Length && length - end <= 3 && char.IsAsciiDigit(text[length]))
                        length++;
                    end = length > end + 1 ? length : end;
                }
                Mark(masked, at, end - at);
            }
            if (char.IsAsciiDigit(text[at]) && Ipv4Here().Match(text, at) is { Success: true } ipv4)
                Mark(masked, at, ipv4.Length);
        }
    }

    private static bool IsOfAddress(char c) => char.IsAsciiHexDigit(c) || c is ':' or '.';

    private static bool IsIpv6(ReadOnlySpan<char> value)
    {
        return value.Count(':') >= 2 && IPAddress.TryParse(value, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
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
    // A run that is left only by rule 4, as an Azure path, is AzurePath: Clean masks it after all when something in
    // it or next to it is marked.
    private enum RunKind { Words, AzurePath, Key }

    private static RunKind KindOfRun(string text, int index, string value, out bool byPublisher)
    {
        byPublisher = false;
        var body = value.TrimEnd('=');
        if (body.All(Uri.IsHexDigit))
            return RunKind.Key;
        if (body.Contains('+'))
            return RunKind.Key;
        if (body.Length != value.Length)
            return RunKind.Key;
        if (body.Contains('/') && !IsAzurePath(text, index, body, out byPublisher))
            return RunKind.Key;
        if (body.Split('-', '_', '/').Any(p => p.Length >= 32))
            return RunKind.Key;
        return body.Contains('/') ? RunKind.AzurePath : RunKind.Words;
    }

    // A run with "/" is an Azure type or path when both hold:
    // - the text just before it is "Microsoft." (Microsoft.Network/networkSecurityGroups/securityRules), or one of its
    //   segments is subscriptions, resourceGroups or providers;
    // - every piece between "/", "-" and "_" is a word, a short prefix or a number (PathWord).
    // byPublisher: only "Microsoft." before the run says so, and no segment of the run.
    private static bool IsAzurePath(string text, int index, string body, out bool byPublisher)
    {
        const string publisher = "Microsoft.";
        var afterPublisher = index >= publisher.Length &&
            string.Compare(text, index - publisher.Length, publisher, 0, publisher.Length, StringComparison.OrdinalIgnoreCase) == 0;
        var segments = body.Split('/');
        var hasMarker = segments.Any(s => PathMarkers.Contains(s, StringComparer.OrdinalIgnoreCase));
        byPublisher = afterPublisher && !hasMarker;
        if (!afterPublisher && !hasMarker)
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
