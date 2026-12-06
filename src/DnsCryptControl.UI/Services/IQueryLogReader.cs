using System.Collections.Generic;
using DnsCryptControl.Core.QueryLog;

namespace DnsCryptControl.UI.Services;

/// <summary>Reads and clears the fixed app-owned query log and its proxy rotations.</summary>
public interface IQueryLogReader
{
    /// <summary>
    /// Returns newly consumed complete rows. The active file's byte position is tracked by verified
    /// file identity, and consumed bytes are cleared without shortening the file. An unfinished
    /// final row is left for a subsequent append. Rotations can supply unread rows after rollover.
    /// </summary>
    DrainedQueries Drain();

    /// <summary>
    /// Resets the reader's capture state and removes the app's current query log, optionally
    /// including its timestamped rotations. Returns false if removal is incomplete.
    /// </summary>
    bool Purge(bool includeRotations = true);
}

/// <summary>
/// A batch of newly consumed rows plus whether a read, redaction or rotation could have left the
/// capture incomplete. A failed operation may still leave rows to recover in a later drain.
/// </summary>
public readonly record struct DrainedQueries(IReadOnlyList<QueryLogLine> Lines, bool HadReadError)
{
    public static DrainedQueries Empty { get; } =
        new(System.Array.Empty<QueryLogLine>(), HadReadError: false);
}
