using System.Net;

namespace DnsCryptControl.Core.Rules;

/// <summary>Mirrors plugin_cloak.go's grouping and cycle detection, including its matcher precedence.</summary>
internal static class CloakRuleLoops
{
    private sealed record Entry(int Line, CloakPattern Pattern, string? Target);

    public static RuleLintFinding? Check(List<(int lineNumber, CloakRule rule)> rules, bool createPtr)
    {
        if (rules.All(row => row.rule.IsIp))
            return null;

        var ptrNames = createPtr ? GeneratedPtrNames(rules) : null;
        var entries = rules.GroupBy(row => row.rule.NamePattern.ToLowerInvariant(), StringComparer.Ordinal)
            .Select(group =>
            {
                var last = group.Last();
                // IPs accumulate; any address on the same pattern takes precedence over all names.
                var pattern = CloakPattern.Parse(group.Key)!.Value;
                bool isTerminal = group.Any(row => row.rule.IsIp)
                    || (pattern.Kind == NamePatternKind.Exact && ptrNames?.Contains(pattern.Key) == true);
                return new Entry(last.lineNumber, pattern, isTerminal ? null : last.rule.Target.ToLowerInvariant());
            })
            .OrderBy(entry => entry.Line)
            .ToArray();
        var matcher = new Matcher(entries);
        // Many aliases can point to the same name. Resolve each distinct name once, and share
        // its outgoing edges instead of duplicating every matching pattern under each alias.
        var targets = Enumerable.Range(0, entries.Length)
            .Where(i => entries[i].Target is { } name && ptrNames?.Contains(name) != true)
            .GroupBy(i => entries[i].Target!, StringComparer.Ordinal).ToArray();
        var predecessors = new List<int>?[entries.Length + targets.Length];
        var remaining = new int[predecessors.Length];
        for (int i = 0; i < targets.Length; i++)
        {
            int targetNode = entries.Length + i;
            predecessors[targetNode] = targets[i].ToList();
            foreach (int alias in targets[i])
                remaining[alias] = 1;
            foreach (int next in matcher.Matches(targets[i].Key))
            {
                (predecessors[next] ??= []).Add(targetNode);
                remaining[targetNode]++;
            }
        }

        // Repeatedly remove rules whose targets all terminate. The surviving rules lead to a loop.
        // This visits each edge once and never recurses on the program stack.
        var terminals = Enumerable.Range(0, remaining.Length).Where(i => remaining[i] == 0).ToArray();
        var queue = new Queue<int>(terminals);
        while (queue.TryDequeue(out int done))
        {
            if (predecessors[done] is not { } parents)
                continue;
            foreach (int parent in parents)
                if (--remaining[parent] == 0)
                    queue.Enqueue(parent);
        }
        if (remaining.All(count => count == 0))
            return null;

        // Equal-precedence patterns are added from an unordered upstream map. Distinguish an
        // unavoidable cycle from an overlap that can also select a terminating target.
        var canExit = new bool[remaining.Length];
        foreach (int terminal in terminals)
        {
            canExit[terminal] = true;
            queue.Enqueue(terminal);
        }
        while (queue.TryDequeue(out int done))
        {
            if (predecessors[done] is not { } parents)
                continue;
            foreach (int parent in parents)
            {
                if (canExit[parent])
                    continue;
                canExit[parent] = true;
                queue.Enqueue(parent);
            }
        }

        int offender = Array.FindIndex(canExit, 0, entries.Length, exits => !exits);
        if (offender >= 0)
        {
            var entry = entries[offender];
            return new RuleLintFinding(RuleLintSeverity.Error, entry.Line,
                $"Recursive cloaking rule: following '{entry.Target}' returns to a previously matched rule. The proxy would refuse to start.");
        }

        var overlap = entries[Array.FindIndex(remaining, 0, entries.Length, count => count > 0)];
        return new RuleLintFinding(RuleLintSeverity.Warning, overlap.Line,
            $"Overlapping cloak patterns can route '{overlap.Target}' into a loop. Make the intended match more specific to ensure the proxy can start.");
    }

    private static HashSet<string> GeneratedPtrNames(List<(int lineNumber, CloakRule rule)> rules)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (_, rule) in rules)
        {
            if (!rule.IsIp || rule.NamePattern.Contains('*'))
                continue;

            var ip = IPAddress.Parse(rule.Target);
            if (ip.IsIPv4MappedToIPv6)
                ip = ip.MapToIPv4();
            var bytes = ip.GetAddressBytes();
            if (bytes.Length == 4)
            {
                Array.Reverse(bytes);
                names.Add(string.Join(".", bytes) + ".in-addr.arpa");
            }
            else
            {
                var nibbles = Convert.ToHexString(bytes).ToLowerInvariant().Reverse();
                names.Add(string.Join(".", nibbles) + ".ip6.arpa");
            }
        }
        return names;
    }

    private sealed class Matcher
    {
        private readonly Entry[] _entries;
        private readonly ILookup<string, int> _exact;
        private readonly ILookup<string, int> _suffix;
        private readonly int[] _prefix;
        private readonly int[] _substring;
        private readonly int[] _glob;

        public Matcher(Entry[] entries)
        {
            _entries = entries;
            var byKind = Enumerable.Range(0, entries.Length).ToLookup(i => entries[i].Pattern.Kind);
            _exact = byKind[NamePatternKind.Exact].ToLookup(i => entries[i].Pattern.Key, StringComparer.Ordinal);
            _suffix = byKind[NamePatternKind.Suffix].ToLookup(i => entries[i].Pattern.Key, StringComparer.Ordinal);
            _prefix = byKind[NamePatternKind.Prefix].OrderByDescending(i => entries[i].Pattern.Key.Length).ToArray();
            _substring = byKind[NamePatternKind.Substring].ToArray();
            _glob = byKind[NamePatternKind.Glob].ToArray();
        }

        public IEnumerable<int> Matches(string name)
        {
            if (!CloakPattern.IsMatchable(name))
                return [];
            if (_exact.Contains(name))
                return _exact[name];

            // Check exact label suffixes from longest to shortest, as in PatternMatcher.Eval.
            for (string suffix = name; suffix.Length > 0;)
            {
                if (_suffix.Contains(suffix))
                    return _suffix[suffix];
                int dot = suffix.IndexOf('.');
                if (dot < 0)
                    break;
                suffix = suffix[(dot + 1)..];
            }
            foreach (int i in _prefix)
                if (_entries[i].Pattern.Matches(name))
                    return [i];

            var substrings = _substring.Where(i => _entries[i].Pattern.Matches(name)).ToArray();
            return substrings.Length > 0 ? substrings : _glob.Where(i => _entries[i].Pattern.Matches(name));
        }
    }
}
