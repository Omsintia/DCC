using System.Text;

namespace DnsCryptControl.Core.Rules;

/// <summary>The static grammar of dnscrypt-proxy 2.1.20's name_list.go. The engine compiles
/// expressions and measures their combined Revera cost against its 250,000,000-step budget.</summary>
internal static class NameRuleRegex
{
    private const string Keyword = "regex:";
    private const int MaxExpressionBytes = 1024;
    internal const int MaxRules = 1000;

    internal static bool IsCandidate(ReadOnlySpan<char> line) =>
        line.TrimStart().StartsWith(Keyword, StringComparison.OrdinalIgnoreCase);

    /// <summary>Returns a diagnostic for an invalid directive, or the parsed rule in <paramref name="rule"/>.</summary>
    internal static string? Parse(string raw, out NameRule? rule)
    {
        rule = null;
        var line = raw.AsSpan().TrimStart(" \t");
        if (char.IsWhiteSpace(line[0]))
            return "Only spaces and tabs may precede regex:.";
        if (!line.StartsWith(Keyword, StringComparison.Ordinal))
            return "Write the regex: keyword in lowercase.";
        if (line[^1] == '\r')
            line = line[..^1]; // Upstream removes exactly one trailing CR.

        var rest = line[Keyword.Length..].TrimStart(" \t");
        if (rest.IsEmpty || rest[0] != '`')
            return "Enclose the regex expression in backticks.";
        var end = rest[1..].IndexOf('`');
        if (end < 0)
            return "The regex expression is missing its closing backtick.";
        if (end == 0)
            return "The regex expression is empty.";

        var expression = rest.Slice(1, end);
        var byteCount = Encoding.UTF8.GetByteCount(expression);
        if (byteCount > MaxExpressionBytes)
            return $"The regex expression is {byteCount} bytes long. The limit is {MaxExpressionBytes}.";
        foreach (var c in expression)
            if (c is < ' ' or > '~')
                return "Use printable ASCII characters in regex expressions and the xn-- form for internationalized domains.";

        var tail = rest[(end + 2)..];
        var directive = line[..(line.Length - tail.Length)];
        if (!tail.IsEmpty && tail[0] is not (' ' or '\t'))
            return "Separate the closing backtick from a schedule or comment with a space or tab.";
        tail = tail.TrimStart(" \t");

        string? schedule = null;
        if (!tail.IsEmpty && tail[0] == '@')
        {
            var nameAndComment = tail[1..];
            var split = nameAndComment.IndexOfAny(' ', '\t');
            var name = split >= 0 ? nameAndComment[..split] : nameAndComment;
            if (name.IsEmpty)
                return "Enter a schedule name after @.";
            foreach (var c in name)
                if (c is '@' or '#' || char.IsWhiteSpace(c))
                    return "Use a single schedule name and separate its comment with a space or tab.";
            schedule = name.ToString();
            tail = split >= 0 ? nameAndComment[split..].TrimStart(" \t") : default;
        }
        if (!tail.IsEmpty && tail[0] != '#')
            return "Only one optional @schedule and a # comment may follow a regex expression.";

        rule = new NameRule(directive.ToString(), NamePatternKind.Regex, schedule, raw,
            tail.IsEmpty ? null : tail.ToString());
        return null;
    }
}
