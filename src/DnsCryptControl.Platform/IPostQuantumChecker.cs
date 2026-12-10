namespace DnsCryptControl.Platform;

/// <summary>Certificate evidence describes what a resolver offers. Runtime confirmation comes from the proxy log.</summary>
public enum PostQuantumState
{
    NotChecked, UsesPostQuantum, OffersButNotSelected, ClassicOnly, NotApplicable,
    BehindRelay, Unreachable, BlockedByKillSwitch, Disabled,
}

public sealed record PostQuantumServerResult(string Name, PostQuantumState State, string? Stamp = null,
    DateTimeOffset? ValidUntilUtc = null);

public interface IPostQuantumChecker
{
    const int MaxServers = 40;
    PlatformResult<PostQuantumServerResult[]> Check(string[] serverNames);
}
