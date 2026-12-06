using System.Globalization;
using System.Text.RegularExpressions;

namespace DnsCryptControl.Core.Rules;

/// <summary>The last startup recovery is recorded in the same atomic TOML write as the
/// disabled wiring. Only fixed filenames and line numbers are persisted or displayed.</summary>
public static partial class NameListRecoveryNotice
{
    private const string Prefix = "# DnsCryptControl startup recovery: ";

    public static string ReplaceLatest(string config, IReadOnlyList<(string FileName, int? Line)> rejected)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(rejected);
        ReadHeader(config, out var consumed);
        var ending = config.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var notices = new List<string>(2);
        foreach (var (name, number) in rejected)
        {
            if (name is not ("blocked-names.txt" or "allowed-names.txt"))
                throw new ArgumentException("Unexpected managed name list.", nameof(rejected));
            var location = number is > 0 ? " on line " + number.Value.ToString(CultureInfo.InvariantCulture) : "";
            notices.Add($"{Prefix}{name} was disabled after the engine rejected a regex{location}. The file was preserved.");
        }
        return string.Join(ending, notices) + ending + config[consumed..];
    }

    public static string? ReadMessage(string config)
    {
        ArgumentNullException.ThrowIfNull(config);
        var notices = ReadHeader(config, out _);
        return notices.Count == 0 ? null : string.Join(" ", notices);
    }

    private static List<string> ReadHeader(string config, out int consumed)
    {
        consumed = 0;
        var messages = new List<string>(2);
        while (messages.Count < 2 && config.AsSpan(consumed).StartsWith(Prefix, StringComparison.Ordinal))
        {
            var remaining = config.AsSpan(consumed);
            var limit = Math.Min(remaining.Length, 200);
            var newline = remaining[..limit].IndexOf('\n');
            if (newline < 0 && remaining.Length > limit) break;
            var length = newline >= 0 ? newline : remaining.Length;
            var line = remaining[Prefix.Length..length].TrimEnd('\r');
            if (!NoticeText().IsMatch(line)) break;
            messages.Add(line.ToString());
            consumed += length + (newline >= 0 ? 1 : 0);
        }
        return messages;
    }

    [GeneratedRegex(@"\A(?:blocked|allowed)-names\.txt was disabled after the engine rejected a regex(?: on line [1-9][0-9]{0,9})?\. The file was preserved\.\z", RegexOptions.CultureInvariant)]
    private static partial Regex NoticeText();
}
