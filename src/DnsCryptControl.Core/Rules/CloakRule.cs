using System.Net;

namespace DnsCryptControl.Core.Rules;

/// <summary>
/// One parsed cloaking rule from a cloaking_rules file: a <see cref="NamePattern"/> (the shared
/// name-pattern taxonomy, reusing <see cref="NameRule.Classify"/>) mapped to a single
/// <see cref="Target"/> that is either an IP literal (<see cref="IsIp"/> true, decided by an
/// IP literal check matching the proxy's
/// <c>net.ParseIP</c>) or a CNAME domain
/// (<see cref="IsIp"/> false). The grammar is EXACTLY TWO whitespace-separated tokens per
/// meaningful line — multiple IPs for one name are expressed as REPEATED single-target lines
/// (never a comma list or two targets on one line), mirroring dnscrypt-proxy 2.1.20's
/// <c>plugin_cloak.go</c> <c>loadRules</c> (a comma-bearing token fails <c>net.ParseIP</c> and is
/// stored as a bogus CNAME, so our serializer never emits commas).
/// <para>
/// <see cref="NamePattern"/> and <see cref="Target"/> are preserved verbatim (RAW case) for
/// display/round-trip; equality/recursion checks lowercase them (the proxy is fully
/// case-insensitive). <see cref="RawLine"/> and <see cref="TrailingComment"/> carry round-trip
/// provenance.
/// </para>
/// </summary>
/// <param name="NamePattern">The raw name pattern (preserved for display/round-trip, NOT lowercased).</param>
/// <param name="Target">The raw target token (an IP literal or a CNAME domain), preserved verbatim.</param>
/// <param name="IsIp"><see langword="true"/> when <see cref="Target"/> parses as an IP literal.</param>
/// <param name="RawLine">The original raw line (pre comment-strip), for provenance.</param>
/// <param name="TrailingComment">The preserved <c>'#'…</c> inline comment, or <see langword="null"/>.</param>
public sealed record CloakRule(
    string NamePattern,
    string Target,
    bool IsIp,
    string RawLine,
    string? TrailingComment)
{
    /// <summary>
    /// Classifies a comment-stripped, trimmed cloaking line's already-tokenized
    /// <paramref name="name"/> and <paramref name="target"/> (callers do the exactly-two-token
    /// split). Validates the NAME through the shared <see cref="NameRule.Classify"/> — a degenerate
    /// pattern (<c>*</c>, <c>=</c>, <c>.</c>, <c>**</c>, empty-after-strip, a glob
    /// <c>filepath.Match</c> rejects) is a FATAL start-blocker (the proxy's <c>Add</c> propagates
    /// the error → <c>Init</c> aborts) so it becomes an <see cref="RuleLintSeverity.Error"/>. Also
    /// rejects an <c>'@'</c> anywhere (cloaking has NO schedule support; <c>'@'</c> would be a bogus
    /// 3rd token or an invalid target and the line is silently dropped). The target's IP-ness is
    /// decided by <see cref="IsGoParseableIp"/>; Go accepts expanded IPv6 but treats zone IDs
    /// and noncanonical IPv4 forms as CNAME targets.
    /// </summary>
    /// <param name="name">The first token (the name pattern).</param>
    /// <param name="target">The second token (the IP or CNAME target).</param>
    /// <param name="isIp">On success, whether <paramref name="target"/> is an IP literal.</param>
    /// <param name="error">On failure, a human-actionable reason; otherwise <see langword="null"/>.</param>
    /// <returns><see langword="true"/> when the rule is a valid, non-degenerate cloak rule.</returns>
    public static bool Classify(string name, string target, out bool isIp, out string? error)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(target);

        isIp = false;
        error = null;

        // Cloaking has NO '@schedule' support. A blocklist-style 'name @sched' would make '@sched' a
        // bogus 3rd token OR (as here) an invalid target; the proxy silently drops the line. Reject
        // it explicitly rather than let it be silently discarded.
        if (name.Contains('@', StringComparison.Ordinal) || target.Contains('@', StringComparison.Ordinal))
        {
            error = $"cloaking does not support '@schedule' (in '{name} {target}') — schedules are only valid in blocked_names/allowed_names";
            return false;
        }

        // The NAME is classified through the SHARED taxonomy. A degenerate pattern is FATAL for
        // cloaking (Add's error propagates through Init and the proxy won't start), so Classify's
        // failure is an Error-level blocker, not a warn.
        if (!NameRule.Classify(name, out _, out var nameError))
        {
            error = $"cloak name pattern is invalid and would prevent the proxy from starting: {nameError}";
            return false;
        }

        // IP vs CNAME target: exactly the proxy's net.ParseIP test. A comma-list or any non-IP token
        // is a CNAME (never split — the serializer emits one target per line).
        isIp = IsGoParseableIp(target);
        return true;
    }

    private static bool IsGoParseableIp(string target) =>
        IPAddress.TryParse(target, out var ip) &&
        (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
            ? target.All(c => char.IsAsciiHexDigit(c) || c is ':' or '.')
            : string.Equals(target, ip.ToString(), StringComparison.Ordinal));

    /// <summary>Tests an individual cloak pattern against a candidate name using PatternMatcher.Eval semantics.</summary>
    public static bool PatternMatches(string pattern, string candidateName)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        ArgumentNullException.ThrowIfNull(candidateName);
        return CloakPattern.Parse(pattern) is { } parsed && parsed.Matches(candidateName.ToLowerInvariant());
    }
}

internal readonly record struct CloakPattern(NamePatternKind Kind, string Key)
{
    public static CloakPattern? Parse(string pattern)
    {
        if (!NameRule.Classify(pattern, out var kind, out _))
            return null;

        string lower = pattern.ToLowerInvariant();
        string key = kind switch
        {
            NamePatternKind.Exact => lower[1..],
            NamePatternKind.Prefix => lower[..^1],
            NamePatternKind.Substring => lower[1..^1],
            NamePatternKind.Suffix => SuffixKey(lower),
            _ => lower,
        };
        return new CloakPattern(kind, key);
    }

    private static string SuffixKey(string pattern)
    {
        if (pattern.StartsWith('*'))
            pattern = pattern[1..];
        return pattern.StartsWith('.') ? pattern[1..] : pattern;
    }

    // Upstream tests the UTF-8 byte length of the name.
    public static bool IsMatchable(string name) => name.Length > 1 || (name.Length == 1 && !char.IsAscii(name[0]));

    public bool Matches(string name) => IsMatchable(name) && Kind switch
    {
        NamePatternKind.Exact => name == Key,
        NamePatternKind.Suffix => name == Key || name.EndsWith("." + Key, StringComparison.Ordinal),
        NamePatternKind.Prefix => name.StartsWith(Key, StringComparison.Ordinal),
        NamePatternKind.Substring => name.Contains(Key, StringComparison.Ordinal),
        NamePatternKind.Glob => NameRule.MatchesGlob(Key, name),
        _ => false,
    };
}
