using DnsCryptControl.Core.Sources;
using DnsCryptControl.Core.Stamps;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.State;
using DnsCryptControl.Service.Windows;

namespace DnsCryptControl.Service.PostQuantum;

internal sealed class PostQuantumChecker : IPostQuantumChecker
{
    private const int Concurrency = 8;
    private const int MaxCachedStamps = 512;
    private readonly Func<PostQuantumCatalogLease> _open;
    private readonly Func<ServerStamp, CancellationToken, Task<CertificateProbeResult>> _probe;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _budget;
    private readonly Dictionary<string, Evidence> _cache = new(StringComparer.Ordinal);
    private int _running;

    internal PostQuantumChecker(ProtectedPaths paths, ProtectionStateStore intent, IFirewallRuleStore firewall)
        : this(new PostQuantumCatalog(paths, intent, firewall).Open, new DnsCryptCertificateProbe().CheckAsync, TimeProvider.System) { }

    internal PostQuantumChecker(Func<PostQuantumCatalogLease> open,
        Func<ServerStamp, CancellationToken, Task<CertificateProbeResult>> probe, TimeProvider clock, TimeSpan? budget = null)
    {
        _open = open;
        _probe = probe;
        _clock = clock;
        _budget = budget ?? TimeSpan.FromSeconds(22);
    }

    public PlatformResult<PostQuantumServerResult[]> Check(string[] serverNames)
    {
        if (serverNames is not { Length: > 0 and <= IPostQuantumChecker.MaxServers })
            return PlatformResult<PostQuantumServerResult[]>.Fail(PlatformErrorKind.InvalidArgument, "Select between 1 and 40 named resolvers.");
        var names = (string[])serverNames.Clone();
        if (names.Any(n => n is null || !ServerNamePolicy.IsAllowedName(n) || System.Net.IPAddress.TryParse(n, out _)) ||
            names.Distinct(StringComparer.OrdinalIgnoreCase).Count() != names.Length)
            return PlatformResult<PostQuantumServerResult[]>.Fail(PlatformErrorKind.InvalidArgument, "Select distinct, valid resolver names.");
        if (Interlocked.CompareExchange(ref _running, 1, 0) != 0)
            return PlatformResult<PostQuantumServerResult[]>.Fail(PlatformErrorKind.Conflict, "A certificate check is already in progress.");

        var deadline = new CancellationTokenSource(_budget);
        var ct = deadline.Token;
        var worker = Task.Run(async () =>
        {
            try { return await CheckBatch(names, ct).ConfigureAwait(false); }
            finally { Volatile.Write(ref _running, 0); }
        });
        Task? cancellation = null;
        try
        {
            // The IPC handler is synchronous. Its deadline must still expire when the worker
            // pool is busy and the cancellation timer's callback cannot run promptly.
            if (!((IAsyncResult)worker).AsyncWaitHandle.WaitOne(_budget))
            {
                cancellation = deadline.CancelAsync();
                return TimedOut();
            }
            return PlatformResult<PostQuantumServerResult[]>.Ok(worker.GetAwaiter().GetResult());
        }
        catch (OperationCanceledException)
        {
            return TimedOut();
        }
        catch (IOException ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return PlatformResult<PostQuantumServerResult[]>.Fail(PlatformErrorKind.NotFound,
                "Required local resolver data is missing. Check the installed configuration and each configured resolver list and its .minisig file.");
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or
            InvalidOperationException or System.Runtime.InteropServices.COMException or System.Security.SecurityException or
            Microsoft.CSharp.RuntimeBinder.RuntimeBinderException)
        {
            return PlatformResult<PostQuantumServerResult[]>.Fail(PlatformErrorKind.OperationFailed,
                "The helper could not verify the current resolver settings, firewall state, or signed cache.");
        }
        finally
        {
            // A stalled OS policy read must not hold the IPC request. The worker keeps its slot
            // until it exits, and rechecks cancellation before it can initiate another connection.
            Task finished = cancellation is null ? worker : Task.WhenAll(worker, cancellation);
            if (finished.IsCompleted) Release(finished);
            else _ = finished.ContinueWith(Release,
                CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

            void Release(Task completed)
            {
                _ = completed.Exception;
                worker.Dispose(); // releases the wait handle after the worker actually exits
                deadline.Dispose();
            }
        }
    }

    private static PlatformResult<PostQuantumServerResult[]> TimedOut() =>
        PlatformResult<PostQuantumServerResult[]>.Fail(PlatformErrorKind.Timeout, "The certificate check reached its time limit.");

    private async Task<PostQuantumServerResult[]> CheckBatch(string[] names, CancellationToken deadline)
    {
        using var networkTime = CancellationTokenSource.CreateLinkedTokenSource(deadline);
        networkTime.CancelAfter(_budget - TimeSpan.FromTicks(Math.Min(TimeSpan.FromSeconds(2).Ticks, _budget.Ticks / 6)));
        var initial = new ProbeDecision[names.Length];
        var attempted = new Dictionary<string, Evidence?>(StringComparer.Ordinal);
        for (int offset = 0; offset < names.Length && !networkTime.IsCancellationRequested; offset += Concurrency)
        {
            var pending = new Dictionary<string, Task<CertificateProbeResult>>(StringComparer.Ordinal);
            using (var lease = _open())
            {
                deadline.ThrowIfCancellationRequested();
                if (offset == 0)
                    for (int i = 0; i < names.Length; i++) initial[i] = lease.Policy.Decide(names[i], lease.KillSwitch);
                for (int i = offset; i < Math.Min(offset + Concurrency, names.Length); i++)
                {
                    var current = lease.Policy.Decide(names[i], lease.KillSwitch);
                    if (current.DirectTarget is not { } stamp || initial[i].DirectTarget is null || current.Stamp != initial[i].Stamp)
                        continue;
                    var id = current.Stamp!;
                    if (attempted.ContainsKey(id) || pending.ContainsKey(id) || Cached(id) is not null) continue;
                    if (deadline.IsCancellationRequested || networkTime.IsCancellationRequested) break;
                    // CheckAsync starts the numeric TCP connection before its first await. Release
                    // the config/cache pins as soon as this wave's connects have been initiated.
                    pending.Add(id, Observe(stamp, networkTime.Token));
                }
            }
            await Task.WhenAll(pending.Values).ConfigureAwait(false);
            foreach (var (id, task) in pending)
            {
                var answer = await task.ConfigureAwait(false);
                var now = _clock.GetUtcNow();
                attempted[id] = answer.State is PostQuantumState.UsesPostQuantum or PostQuantumState.ClassicOnly or PostQuantumState.OffersButNotSelected
                    && answer.ValidUntil is { } end && end > now
                    ? new(answer.State, now, end < now.AddDays(1) ? end : now.AddDays(1)) : null;
            }
        }
        deadline.ThrowIfCancellationRequested();
        using var final = _open();
        deadline.ThrowIfCancellationRequested();
        var results = new PostQuantumServerResult[names.Length];
        for (int i = 0; i < names.Length; i++)
        {
            var current = final.Policy.Decide(names[i], final.KillSwitch);
            results[i] = new(names[i], current.State, current.Stamp);
            if (current.DirectTarget is null || initial[i]?.DirectTarget is null || current.Stamp != initial[i].Stamp) continue;
            string id = current.Stamp!;
            var evidence = attempted.TryGetValue(id, out var observed) ? observed : Cached(id);
            if (evidence is not null && evidence.IsCurrent(_clock.GetUtcNow()))
            {
                _cache[id] = evidence;
                results[i] = new(names[i], evidence.State, id, evidence.Until);
            }
            else if (attempted.ContainsKey(id))
                results[i] = new(names[i], PostQuantumState.Unreachable, id);
        }
        if (_cache.Count > MaxCachedStamps)
            foreach (var id in _cache.OrderBy(kv => kv.Value.Until).Take(_cache.Count - MaxCachedStamps).Select(kv => kv.Key).ToArray()) _cache.Remove(id);
        return results;
    }

    private async Task<CertificateProbeResult> Observe(ServerStamp stamp, CancellationToken token)
    {
        try { return await _probe(stamp, token).ConfigureAwait(false); }
        catch (Exception ex) when (ex is IOException or System.Net.Sockets.SocketException or OperationCanceledException or TimeoutException)
        { return new(PostQuantumState.Unreachable); }
    }

    private Evidence? Cached(string identity) =>
        _cache.TryGetValue(identity, out var entry) && entry.IsCurrent(_clock.GetUtcNow()) ? entry : null;
    private sealed record Evidence(PostQuantumState State, DateTimeOffset Since, DateTimeOffset Until)
    {
        public bool IsCurrent(DateTimeOffset now) => now >= Since && now < Until;
    }
}

internal sealed class PostQuantumCatalogLease(PostQuantumProbePolicy policy, bool killSwitch, IReadOnlyList<IDisposable>? pins = null) : IDisposable
{
    public PostQuantumProbePolicy Policy { get; } = policy;
    public bool KillSwitch { get; } = killSwitch;
    public void Dispose()
    {
        if (pins is not null)
            foreach (var pin in pins) pin.Dispose();
    }
}

