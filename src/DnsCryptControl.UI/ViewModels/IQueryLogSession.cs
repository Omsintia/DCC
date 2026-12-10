using System;
using System.Collections.Generic;

namespace DnsCryptControl.UI.ViewModels;

/// <summary>
/// The per-session query-log source shared by the Query Monitor tab (which OWNS it — see
/// <see cref="QueryMonitorViewModel"/>) and the Dashboard (Phase 5i), which reads live counts + recent
/// queries from it. One reader owns the file cursor so the Dashboard can use the same data while the
/// Query Monitor tab is inactive. Detailed rows live in a bounded buffer, while counts cover the full
/// capture and are discarded together with the detail rows.
///
/// <para>All the per-session, read-and-shred OPSEC invariants (IC-QM1..6: off by default, consent-gated
/// enable, read-and-shred, purge + clear on disable, hard-reset at launch, no exfil) live on the
/// implementer; consumers of this interface only READ. When logging is turned off the buffer is cleared,
/// so every reader (Dashboard included) reverts to its off-state — browsing data is shown ONLY while
/// logging is explicitly on, and never survives a stop or the app closing.</para>
/// </summary>
public interface IQueryLogSession
{
    /// <summary>True while query logging is on (<c>query_log.file</c> is set and the shredder is running).
    /// When false, consumers show their off-state and ignore <see cref="Stats"/> / <see cref="RecentRows"/>.</summary>
    bool LoggingActive { get; }

    /// <summary>A stop, cleanup or logging-state check could not confirm the recorder is off and clean.</summary>
    bool CaptureNeedsAttention { get; }

    /// <summary>A read or rotation error may have made the current capture incomplete.</summary>
    bool HadReadError { get; }

    /// <summary>Counts for all queries captured since enable or clear, excluding the app's own
    /// diagnostics lookup. All zero when logging is off.</summary>
    QueryLogStats Stats { get; }

    /// <summary>Up to five exact queried DNS names from this capture, highest count first,
    /// then ordinal name order for ties. Empty after clearing or stopping capture.</summary>
    IReadOnlyList<DomainQueryCount> TopDomains { get; }

    /// <summary>The most recent <paramref name="max"/> buffered rows, NEWEST FIRST (empty when off/empty).
    /// The LIST is a snapshot copy — safe to enumerate on the UI thread without racing the poller — but
    /// the rows in it are the live, shared instances: a row's <see cref="QueryRowViewModel.App"/> may
    /// still be late-bound in place after the snapshot is taken (it raises <c>PropertyChanged</c> on
    /// the UI thread, so a binding to it updates by itself).</summary>
    IReadOnlyList<QueryRowViewModel> RecentRows(int max);

    /// <summary>Raised (on the UI dispatcher, so handlers are UI-affine) whenever the buffer changes or
    /// <see cref="LoggingActive"/> or <see cref="HadReadError"/> changes. Consumers re-read <see cref="LoggingActive"/> /
    /// <see cref="Stats"/> / <see cref="RecentRows"/> in response. A late-bound App is NOT signalled
    /// here (it changes no aggregate and no membership); the row itself notifies.</summary>
    event EventHandler? Changed;
}

/// <summary>
/// Content-only aggregates over all captured queries since enable or clear.
/// <see cref="AnsweredLocally"/> is the log's literal
/// "<c>server = "-"</c>" marker: answered without contacting an upstream — blocks + cloaks + synth +
/// cache hits. (The proxy's TSV has no dedicated cache field, so a "cache hit rate" cannot be shown
/// honestly; "answered locally" is exactly what the data supports.)
/// </summary>
/// <param name="Queries">Total eligible queries captured this session.</param>
/// <param name="Blocked">REJECT + SYNTH (matches the Query Monitor's blocked taxonomy).</param>
/// <param name="Cloaked">CLOAK.</param>
/// <param name="AnsweredLocally">Rows whose <c>server</c> is "-" (never left this machine).</param>
/// <param name="UpstreamCount">Rows that went to an upstream server (server != "-").</param>
/// <param name="AvgUpstreamLatencyMs">Mean duration over upstream rows (0 when there are none).</param>
public readonly record struct QueryLogStats(
    long Queries,
    long Blocked,
    long Cloaked,
    long AnsweredLocally,
    long UpstreamCount,
    int AvgUpstreamLatencyMs)
{
    /// <summary>The empty session — every count zero.</summary>
    public static QueryLogStats Empty { get; } = new(0, 0, 0, 0, 0, 0);

    /// <summary>Percent of queries answered locally (server = "-"), 0 when there are no queries yet.
    /// Rounded to the nearest whole percent.</summary>
    public int AnsweredLocallyPercent =>
        Queries == 0 ? 0 : (int)Math.Round(100.0 * AnsweredLocally / Queries, MidpointRounding.AwayFromZero);
}

/// <summary>The exact number of captured lookups for a normalized DNS name.</summary>
public sealed record DomainQueryCount(string Name, long Count);
