using System;
using System.Collections.Generic;
using DnsCryptControl.Platform;

namespace DnsCryptControl.UI.Services;

/// <summary>In-memory certificate evidence shared by Resolvers and Dashboard for this UI session.</summary>
public sealed class PostQuantumEvidenceStore(TimeProvider? clock = null)
{
    private sealed record Evidence(PostQuantumServerResult Result, DateTimeOffset Observed);
    private readonly Dictionary<string, Evidence> _byName = new(StringComparer.OrdinalIgnoreCase);
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private readonly object _gate = new();

    public void Record(IEnumerable<PostQuantumServerResult> results)
    {
        var now = _clock.GetUtcNow();
        lock (_gate)
        {
            foreach (var result in results)
            {
                if (result is null || string.IsNullOrEmpty(result.Name)) continue;
                if (result.State is PostQuantumState.UsesPostQuantum or PostQuantumState.OffersButNotSelected or PostQuantumState.ClassicOnly &&
                    !string.IsNullOrEmpty(result.Stamp) && result.ValidUntilUtc > now)
                    _byName[result.Name] = new(result, now);
                else
                    _byName.Remove(result.Name);
            }
            if (_byName.Count > 512)
                foreach (var old in _byName.OrderBy(pair => pair.Value.Result.ValidUntilUtc).Take(_byName.Count - 512).ToArray())
                    _byName.Remove(old.Key);
        }
    }

    public PostQuantumServerResult? Lookup(string name, string? stamp, DateTimeOffset now)
    {
        lock (_gate)
        {
            if (!_byName.TryGetValue(name, out var evidence)) return null;
            var result = evidence.Result;
            if (result.ValidUntilUtc <= now || evidence.Observed > now)
            {
                _byName.Remove(name);
                return null;
            }
            return stamp is not null && string.Equals(stamp, result.Stamp, StringComparison.Ordinal) ? result : null;
        }
    }
}
