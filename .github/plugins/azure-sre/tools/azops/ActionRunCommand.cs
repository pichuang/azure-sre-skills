using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace AzOps;

internal sealed record ActionOutput(int? ExitCode, string Stdout, string Stderr, string State);
internal sealed record ActionMessage(string? Code, string? Message);

internal static class ActionRunCommand
{
    private const int OutputLimit = 4096;
    internal static string PowerShellChild(string script) =>
        "$ErrorActionPreference = 'Stop'\n$global:LASTEXITCODE = 0\n& {\n" +
        script + "\n}\nif (-not $? -and $LASTEXITCODE -eq 0) { exit 1 }; exit $LASTEXITCODE";

    public static void ValidatePowerShellLength(string script)
    {
        if (Encoding.Unicode.GetByteCount(PowerShellChild(script)) > 22500)
            throw new UsageException("PowerShell script is too long for the Windows process command line. Use a smaller diagnostic script.");
    }

    public static string[] Wrap(string script, ScriptKind kind, string marker)
    {
        if (kind == ScriptKind.Shell)
        {
            return
            [
                $"printf '%s\\n' '{marker}:O:BEGIN'",
                $"printf '%s\\n' '{marker}:E:BEGIN' >&2",
                $"sh -s <<'{marker}'",
                .. Lines(script),
                marker,
                "code=$?",
                $"printf '\\n%s:%s\\n' '{marker}:O:END' \"$code\"",
                $"printf '\\n%s\\n' '{marker}:E:END' >&2"
            ];
        }

        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(PowerShellChild(script)));

        return
        [
            $"[Console]::Out.WriteLine('{marker}:O:BEGIN')",
            $"[Console]::Error.WriteLine('{marker}:E:BEGIN')",
            $"& \"$PSHOME\\powershell.exe\" -NoLogo -NoProfile -NonInteractive -EncodedCommand '{encoded}'",
            $"[Console]::Out.WriteLine(\"`n{marker}:O:END:$LASTEXITCODE\")",
            $"[Console]::Error.WriteLine(\"`n{marker}:E:END\")"
        ];
    }

    private static string[] Lines(string script) => script.ReplaceLineEndings("\n").Split('\n');

    public static ActionOutput Parse(IEnumerable<ActionMessage> messages, string marker)
    {
        var entries = messages.Where(m => !string.IsNullOrEmpty(m.Message)).ToArray();
        var (output, error) = ReadStreams(entries, marker);
        var (outText, outBegin, outEnd, exit) = ReadChannel(output, marker, "O");
        var (errText, errBegin, errEnd, _) = ReadChannel(error, marker, "E");
        var state = outBegin && outEnd && errBegin && errEnd && exit.HasValue ? "complete" :
            (outEnd && !outBegin) || (errEnd && !errBegin) ? "truncated" :
            entries.Sum(m => (long)Encoding.UTF8.GetByteCount(m.Message!)) >= OutputLimit - 96
                ? "possibly-truncated" : "unverified";
        return new(exit, outText, errText, state);
    }

    internal static (string Stdout, string Stderr) ReadStreams(IEnumerable<ActionMessage> messages, string? marker = null)
    {
        var stdout = new List<string>();
        var stderr = new List<string>();
        foreach (var message in messages)
        {
            if (string.IsNullOrEmpty(message.Message))
                continue;
            var text = message.Message.ReplaceLineEndings("\n");
            if (message.Code?.StartsWith("ComponentStatus/StdOut/", StringComparison.OrdinalIgnoreCase) == true)
                stdout.Add(text);
            else if (message.Code?.StartsWith("ComponentStatus/StdErr/", StringComparison.OrdinalIgnoreCase) == true)
                stderr.Add(text);
            else
            {
                var separator = Regex.Match(text, @"(?m)^\[stderr\][ \t]*\n");
                if (separator.Success)
                {
                    stdout.Add(Regex.Replace(text[..separator.Index], @"(?s)\A.*?^\[stdout\][ \t]*\n", "", RegexOptions.Multiline));
                    stderr.Add(text[(separator.Index + separator.Length)..]);
                }
                else if (marker is not null && text.Contains($"{marker}:E:", StringComparison.Ordinal) &&
                    !text.Contains($"{marker}:O:", StringComparison.Ordinal))
                    stderr.Add(text);
                else
                    stdout.Add(text);
            }
        }

        return (string.Join('\n', stdout), string.Join('\n', stderr));
    }

    private static (string Text, bool Begin, bool End, int? Exit) ReadChannel(string text, string marker, string channel)
    {
        var start = Regex.Match(text, $@"(?m)^{marker}:{channel}:BEGIN[ \t]*(?:\n|$)");
        var ending = channel == "O" ? @":(-?[0-9]+)" : "";
        var end = Regex.Match(text, $@"(?m)^{marker}:{channel}:END{ending}[ \t]*(?:\n|$)");
        var first = start.Success ? start.Index + start.Length : 0;
        var last = end.Success ? end.Index : text.Length;
        string content = last >= first ? text[first..last] : text;
        if (end.Success && content.EndsWith('\n'))
            content = content[..^1];
        int? exit = end.Success && channel == "O" &&
            int.TryParse(end.Groups[1].Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var code) ? code : null;
        return (content, start.Success && first <= last, end.Success, exit);
    }
}
