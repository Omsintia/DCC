using System.Security.Cryptography;
using System.IO;
using System.Net;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using DnsCryptControl.Core.AnonymizedDns;
using DnsCryptControl.Core.Sources;
using DnsCryptControl.Core.Stamps;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Ipc;
using DnsCryptControl.Ipc.Commands;
using DnsCryptControl.Platform;
using DnsCryptControl.UI.Services;

namespace DnsCryptControl.UI.ViewModels;

public enum PostQuantumCheckScope { Visible, Pool, Discovery }
internal sealed record PqTarget(string Name, string Stamp, string Provider, int? Latency);

public sealed class PostQuantumCheckRequest
{
    internal PostQuantumCheckRequest(PostQuantumCheckScope scope, PqTarget[] targets, bool remembered)
        => (Scope, Targets, Remembered) = (scope, targets, remembered);
    public PostQuantumCheckScope Scope { get; }
    internal PqTarget[] Targets { get; }
    public int Count => Targets.Length;
    public bool IsPool => Scope == PostQuantumCheckScope.Pool;
    public bool Remembered { get; }
    public bool RememberPoolRecheck { get; set; }
    internal bool Started { get; set; }
    public string Disclosure => $"The helper may contact up to {Count} DNSCrypt servers directly to check their certificates. Those servers can see your IP address.";
}

public sealed partial class ResolversViewModel
{
    private sealed record PqSelection(string BaseSha, PqTarget[] Picks, ServerSelectionConfig OriginalSelection);
    private readonly PostQuantumEvidenceStore _pqEvidence;
    private readonly Dictionary<string, PostQuantumState> _pqTransient = new(StringComparer.Ordinal);
    private TomlConfigDocument? _pqDocument;
    private sealed record DirtyPqContext(TomlConfigDocument? Document, ResolverListEntry[] Entries, string Notice);
    private DirtyPqContext? _dirtyPqContext;
    private int _pqActivationVersion;
    private PostQuantumCheckRequest? _pqRequest;
    private PqSelection? _pqProposal;
    private CancellationTokenSource? _pqCheckCts;
    private CancellationTokenSource? _pqExpiryCts;
    [ObservableProperty] private bool _filterPostQuantum;
    [ObservableProperty] private string? _postQuantumStatus;
    [ObservableProperty] private string? _postQuantumSetupExplanation;
    [ObservableProperty] private string? _postQuantumProposalSummary;
    [ObservableProperty] private IReadOnlyList<string> _postQuantumPicks = [];
    [ObservableProperty] private bool _canCheckPostQuantum;
    public bool CanDiscoverPostQuantum => _dirtyPqContext is null && _pqDocument is not null && PostQuantumSetupExplanation is null;
    public bool CanCheckPostQuantumPool => _dirtyPqContext is null && _loadedSelection?.IsManual == true &&
        EffectiveServerNames().SequenceEqual(_loadedSelection.ServerNames, StringComparer.OrdinalIgnoreCase);
    public bool CanAddPostQuantumPicks => EffectiveServerNames().Count > 0;
    partial void OnFilterPostQuantumChanged(bool value) => ApplySearch();

    // A full reload would discard staged edits. Independently verify the saved configuration and
    // the identities displayed by this editor, without replacing its rows, picks or save baseline.
    private async Task RefreshDirtyPqContextAsync()
    {
        var version = Interlocked.Increment(ref _pqActivationVersion);
        var basis = BaseSha256;
        var lists = _loadedLists;
        _dirtyPqContext = new(null, [], "Refreshing post-quantum status from disk…");
        ResetPqInteraction();
        ApplySearch(preservePqInteraction: true);
        var snapshot = await Task.Run(() => ReadDirtyPqContext(basis, lists)).ConfigureAwait(false);
        await PublishPqAsync(() =>
        {
            if (version != Volatile.Read(ref _pqActivationVersion) || !ReferenceEquals(lists, _loadedLists)) return;
            _dirtyPqContext = snapshot;
            if (snapshot is not null) _pqTransient.Clear();
            ApplySearch(preservePqInteraction: true);
        }).ConfigureAwait(false);
    }

    private DirtyPqContext? ReadDirtyPqContext(string? basis, IReadOnlyList<ResolverListSnapshot> baseline)
    {
        try
        {
            var fresh = _configFile.Load();
            if (fresh.Success && fresh.Text is not null)
            {
                var doc = TomlConfigDocument.Parse(fresh.Text);
                if (!doc.HasErrors)
                {
                    var lists = _listReader.ReadAll(doc);
                    if (fresh.Sha256 == basis && SamePqSources(baseline, lists)) return null;
                    return new(doc, lists.SelectMany(l => l.Entries).ToArray(),
                        "The saved configuration or resolver identities changed. Review your staged edits and reload before checking servers.");
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException) { }
        return new(null, [], "The current post-quantum settings could not be read. Your resolver edits are still staged.");
    }

    private static bool SamePqSources(IReadOnlyList<ResolverListSnapshot> before, IReadOnlyList<ResolverListSnapshot> after)
    {
        if (before.Count != after.Count) return false;
        for (var i = 0; i < before.Count; i++)
        {
            var a = before[i];
            var b = after[i];
            if (ReferenceEquals(a, b)) continue;
            if (a.SourceName != b.SourceName || a.Prefix != b.Prefix || a.State != b.State || a.Entries.Count != b.Entries.Count)
                return false;
            for (var j = 0; j < a.Entries.Count; j++)
            {
                var left = a.Entries[j];
                var right = b.Entries[j];
                if (left.Name != right.Name || left.IsSelectable != right.IsSelectable || left.AfterSourceError != right.AfterSourceError ||
                    left.StampErrors.Count != right.StampErrors.Count || !left.StampStrings.SequenceEqual(right.StampStrings, StringComparer.Ordinal)) return false;
            }
        }
        return true;
    }

    private static string? ExactStamp(ResolverListEntry e) =>
        e.IsSelectable && e.Stamps.Count == 1 && e.StampStrings.Count == 1 && !e.AfterSourceError ? e.StampStrings[0] : null;

    private static bool PqEnabled(TomlConfigDocument doc) =>
        doc.GetRaw("pqdnscrypt") is null || (doc.TryGetBool("pqdnscrypt", out var enabled) && enabled);

    private static string? DirectCheckRestriction(TomlConfigDocument doc)
    {
        if (doc.HasErrors) return "Direct checks are unavailable until the configuration can be read.";
        if (!PqEnabled(doc)) return "Post-quantum DNSCrypt is off in Configuration.";
        if (doc.TryGetBool("offline_mode", out var offline) && offline) return "Direct checks are unavailable in offline mode.";
        if (doc.TryGetBool("dnscrypt_servers", out var dnscrypt) && !dnscrypt) return "DNSCrypt servers are disabled in Configuration.";
        if (doc.TryGetBool("cert_ignore_timestamp", out var ignoreTime) && ignoreTime) return "Enable certificate timestamp checks before checking post-quantum support.";
        if ((doc.TryGetString("proxy", out var proxy) && !string.IsNullOrEmpty(proxy)) ||
            (doc.TryGetString("http_proxy", out var httpProxy) && !string.IsNullOrEmpty(httpProxy)))
            return "Direct certificate checks would bypass your configured proxy.";
        return null;
    }

    private static bool HasOdohPool(TomlConfigDocument doc, IReadOnlyList<ResolverListEntry> entries, ServerSelectionConfig selection)
    {
        var pins = selection.ServerNames.ToHashSet(StringComparer.OrdinalIgnoreCase);
        bool Relevant(string name) => selection.IsManual ? pins.Contains(name) : selection.ODoHServers;
        if (entries.Any(e => Relevant(e.Name) && e.Stamps.Any(s => s.Protocol == StampProtocol.ODoHTarget))) return true;
        var known = entries.Select(e => e.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (doc.TryGetSubTables("static", out var statics))
            foreach (var s in statics)
            {
                known.Add(s.Name);
                if (Relevant(s.Name) && s.TryGetString("stamp", out var raw) &&
                    ServerStampParser.TryParse(raw, out var stamp, out _) && stamp?.Protocol == StampProtocol.ODoHTarget) return true;
            }
        return selection.IsManual && selection.ODoHServers && pins.Any(p => !known.Contains(p));
    }

    private void RefreshPqRows()
    {
        var context = _dirtyPqContext;
        var doc = context is null ? _pqDocument : context.Document;
        if (doc is null)
        {
            CanCheckPostQuantum = false;
            PostQuantumSetupExplanation = context?.Notice;
            foreach (var row in _allRows) row.PqState = row.Facets.HasDnsCryptFamily && !row.IsRelay
                ? PostQuantumState.NotChecked : PostQuantumState.NotApplicable;
            CancelPqExpiry();
            NotifyPqActions();
            return;
        }
        var entries = context?.Entries ?? _loadedLists.SelectMany(list => list.Entries).ToArray();
        var selection = context is null ? EffectiveStagedSelection() : ServerSelectionConfig.FromDocument(doc);
        var routed = RoutedNames(doc, entries);
        var allRouted = routed.Contains("*");
        var ambiguous = AmbiguousNames(doc, entries);
        var restriction = DirectCheckRestriction(doc);
        var odoh = HasOdohPool(doc, entries, selection);
        if (!selection.DnsCryptServers) restriction ??= "DNSCrypt servers are disabled by the current selection settings.";
        CanCheckPostQuantum = context is null && restriction is null && !odoh && !allRouted;
        PostQuantumSetupExplanation = restriction ??
            (routed.Count > 0 ? "Relay-routed servers are never checked directly. To confirm their key exchange, turn on proxy log capture in Logs & Diagnostics."
             : odoh ? "Oblivious DoH uses a different protocol. Post-quantum DNSCrypt applies only to DNSCrypt servers."
             : context?.Notice);
        var now = DateTimeOffset.UtcNow;
        DateTimeOffset? firstExpiry = null;
        foreach (var row in _allRows)
        {
            if (!row.Facets.HasDnsCryptFamily || row.IsRelay) { row.PqState = PostQuantumState.NotApplicable; continue; }
            if (allRouted || routed.Contains(row.Name)) { row.PqState = PostQuantumState.BehindRelay; continue; }
            if (!PqEnabled(doc) || !selection.DnsCryptServers || selection.DisabledServerNames.Contains(row.Name, StringComparer.OrdinalIgnoreCase))
            { row.PqState = PostQuantumState.Disabled; continue; }
            if (row.SelectedStamp is { } active && !FamilyEnabled(active, selection))
            { row.PqState = PostQuantumState.Disabled; continue; }
            if (context is not null || ambiguous.Contains(row.Name) || row.ExactPqStamp is null || restriction is not null || odoh)
            { row.PqState = PostQuantumState.NotChecked; continue; }
            var evidence = _pqEvidence.Lookup(row.Name, row.ExactPqStamp, now);
            row.PqState = evidence?.State ?? _pqTransient.GetValueOrDefault(row.Name);
            if (evidence?.ValidUntilUtc is { } expiry && (firstExpiry is null || expiry < firstExpiry)) firstExpiry = expiry;
        }
        SchedulePqExpiry(firstExpiry);
        NotifyPqActions();
    }

    private void NotifyPqActions()
    {
        OnPropertyChanged(nameof(CanDiscoverPostQuantum));
        OnPropertyChanged(nameof(CanCheckPostQuantumPool));
        OnPropertyChanged(nameof(CanAddPostQuantumPicks));
    }

    public PostQuantumCheckRequest? RequestPostQuantum(PostQuantumCheckScope scope)
    {
        ResetPqInteraction();
        PostQuantumStatus = null;
        if (_dirtyPqContext is not null || _pqDocument is not { } doc || _loadedSelection is null || IsBusy || !_probeGate.IsProbingAllowed ||
            DirectCheckRestriction(doc) is not null || (scope == PostQuantumCheckScope.Discovery && !CanDiscoverPostQuantum) ||
            (scope == PostQuantumCheckScope.Pool && !CanCheckPostQuantumPool)) return null;
        var entries = _loadedLists.SelectMany(l => l.Entries).ToArray();
        var selection = EffectiveStagedSelection();
        var eligible = EligibleTargets(doc, entries, selection, scope == PostQuantumCheckScope.Discovery);
        var rows = scope == PostQuantumCheckScope.Pool
            ? _allRows.Where(r => selection.ServerNames.Contains(r.Name, StringComparer.OrdinalIgnoreCase)) : Rows;
        var targets = rows.Where(r => eligible.ContainsKey(r.Name)).Select(r =>
            new PqTarget(r.Name, eligible[r.Name].StampStrings[0], ProviderGroup(eligible[r.Name]), r.LatencyMs)).ToArray();
        targets = DiverseOrder(targets).Take(IPostQuantumChecker.MaxServers).ToArray();
        if (targets.Length == 0)
        {
            if (FilterPostQuantum && scope != PostQuantumCheckScope.Pool)
                PostQuantumStatus = "No eligible servers match. Clear Post-quantum only to check servers without certificate results.";
            else if (rows.Any(r => r.HasMultiplePqStamps && r.PqState == PostQuantumState.NotChecked))
                PostQuantumStatus = "This check requires a DNSCrypt entry with one endpoint stamp. Entries that list multiple stamps are skipped.";
            else
                PostQuantumStatus = "No eligible DNSCrypt servers in this selection.";
            return null;
        }
        var remembered = scope == PostQuantumCheckScope.Pool && _stateStore.Load().PostQuantumPoolConsent == Fingerprint(targets);
        return _pqRequest = new(scope, targets, remembered);
    }

    private static Dictionary<string, ResolverListEntry> EligibleTargets(TomlConfigDocument doc, ResolverListEntry[] entries,
        ServerSelectionConfig selection, bool requireFilters)
    {
        if (DirectCheckRestriction(doc) is not null || HasOdohPool(doc, entries, selection)) return new();
        var routed = RoutedNames(doc, entries);
        if (routed.Contains("*") || !selection.DnsCryptServers) return new();
        var excluded = AmbiguousNames(doc, entries);
        excluded.UnionWith(routed);
        excluded.UnionWith(selection.DisabledServerNames);
        var candidates = entries.Where(e => !excluded.Contains(e.Name) && ExactStamp(e) is not null &&
            e.PrimaryProtocol == StampProtocol.DnsCrypt && FamilyEnabled(e.Stamps[0], selection));
        if (requireFilters)
        {
            // Both sides are catalog rows here. Registry identity is exact; configured pin membership folds case.
            var admitted = ServerSelection.Evaluate(entries, selection with { ServerNames = [] }).Evaluations
                .Where(e => e.IsIncludedServer).Select(e => e.Entry.Name).ToHashSet(StringComparer.Ordinal);
            candidates = candidates.Where(e => admitted.Contains(e.Name));
        }
        return candidates.ToDictionary(e => e.Name, StringComparer.Ordinal);
    }

    private static bool FamilyEnabled(ServerStamp stamp, ServerSelectionConfig selection)
    {
        if (!IPAddress.TryParse(stamp.AddressIp, out var ip)) return false;
        return ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork || ip.IsIPv4MappedToIPv6
            ? selection.Ipv4Servers : selection.Ipv6Servers;
    }

    // A label can refer to the same resolver through another source or a static definition.
    // Unknown targets mask cached claims until the current routing identity can be resolved.
    private static HashSet<string> RoutedNames(TomlConfigDocument doc, ResolverListEntry[] entries)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!AnonymizedDnsRoutes.TryRead(doc, out var routes, out _)) { names.Add("*"); return names; }
        if (routes.Count == 0) return names;
        var identities = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        doc.TryGetSubTables("static", out var statics);
        var byName = entries.ToLookup(e => e.Name, StringComparer.OrdinalIgnoreCase);
        foreach (var route in routes)
        {
            names.Add(route.ServerName);
            if (route.ServerName == "*") return names;
            var matches = byName[route.ServerName].ToArray();
            if (matches.Any(e => e.StampErrors.Count > 0)) { names.Add("*"); return names; }
            var stamps = matches.SelectMany(e => e.Stamps).ToList();
            foreach (var s in statics.Where(s => string.Equals(s.Name, route.ServerName, StringComparison.OrdinalIgnoreCase)))
            {
                if (!s.TryGetString("stamp", out var raw) || !ServerStampParser.TryParse(raw, out var stamp, out _) || stamp is null)
                { names.Add("*"); return names; }
                stamps.Add(stamp);
            }
            if (stamps.Count == 0) { names.Add("*"); return names; }
            foreach (var stamp in stamps) identities.UnionWith(RouteIdentities(stamp));
        }
        foreach (var entry in entries)
            if (entry.Stamps.Any(s => RouteIdentities(s).Any(identities.Contains))) names.Add(entry.Name);
        return names;
    }

    private static IEnumerable<string> RouteIdentities(ServerStamp stamp)
    {
        if (IPAddress.TryParse(stamp.AddressIp, out var address)) yield return "ip:" + (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address);
        if (stamp.PublicKey is { } key) yield return "key:" + Convert.ToHexString(key);
        if (stamp.ProviderName is { } name) yield return "provider:" + name.TrimEnd('.');
    }

    private static HashSet<string> AmbiguousNames(TomlConfigDocument doc, ResolverListEntry[] entries)
    {
        var excluded = entries.GroupBy(e => e.Name, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1)
            .Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (doc.TryGetSubTables("static", out var statics)) excluded.UnionWith(statics.Select(s => s.Name));
        return excluded;
    }

    private static string ProviderGroup(ResolverListEntry e)
    {
        if (e.RawName.StartsWith("dnscry.pt-", StringComparison.OrdinalIgnoreCase)) return "dnscry.pt";
        if (e.RawName.StartsWith("scaleway-", StringComparison.OrdinalIgnoreCase) || e.RawName.StartsWith("sfw.scaleway-", StringComparison.OrdinalIgnoreCase))
            return "Scaleway";
        var name = e.Stamps[0].ProviderName ?? "";
        const string prefix = "2.dnscrypt-cert.";
        return name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ? name[prefix.Length..].TrimEnd('.') : name;
    }

    private static IEnumerable<PqTarget> DiverseOrder(IEnumerable<PqTarget> targets) => targets
        .GroupBy(t => t.Provider, StringComparer.OrdinalIgnoreCase)
        .SelectMany(g => g.OrderBy(t => t.Latency ?? int.MaxValue).ThenBy(t => t.Name, StringComparer.Ordinal)
            .Select((target, round) => (target, round)))
        .OrderBy(x => x.round).ThenBy(x => x.target.Latency ?? int.MaxValue).ThenBy(x => x.target.Name, StringComparer.Ordinal)
        .Select(x => x.target);

    private static string Fingerprint(IEnumerable<PqTarget> targets) => Convert.ToHexString(SHA256.HashData(
        Encoding.UTF8.GetBytes(string.Join("\n", targets.OrderBy(t => t.Name, StringComparer.Ordinal).Select(t => t.Name + "\n" + t.Stamp)))));

    public async Task ConfirmPostQuantumAsync(PostQuantumCheckRequest request, bool rememberPool = false)
    {
        if (!ReferenceEquals(request, _pqRequest) || request.Started || _pqCheckCts is not null || !_probeGate.IsProbingAllowed) return;
        request.Started = true;
        var baseline = BaseSha256;
        using var cancel = new CancellationTokenSource();
        _pqCheckCts = cancel;
        PostQuantumStatus = "Checking resolver certificates…";
        try
        {
            var fresh = await Task.Run(() => MatchesCurrentFiles(request.Targets, baseline), cancel.Token).ConfigureAwait(false);
            if (!fresh) { PublishPqProblem(request, "The configuration or resolver stamp changed. Reload before checking."); return; }
            var status = await _helper.GetStatusAsync(cancel.Token).ConfigureAwait(false);
            if (status is not { Success: true, Value: not null } || status.Value.ProtocolVersion != IpcProtocol.Version)
            { PublishPqProblem(request, "A matching, reachable helper is required for certificate checks."); return; }
            cancel.Token.ThrowIfCancellationRequested();
            if (request.Remembered && _stateStore.Load().PostQuantumPoolConsent != Fingerprint(request.Targets))
            { PublishPqProblem(request, "Pool consent was revoked. Start a new check to approve these servers."); return; }
            if (request.IsPool && rememberPool) _stateStore.SetPostQuantumPoolConsent(Fingerprint(request.Targets));
            var reply = await _helper.CheckPostQuantumAsync(request.Targets.Select(t => t.Name).ToArray(), cancel.Token).ConfigureAwait(false);
            if (reply is not { Success: true, Value: not null })
            {
                PublishPqProblem(request, reply?.Code == IpcErrorCode.NotFound
                    ? "The saved configuration or a signed resolver list is missing. Check Configuration and the resolver sources before requesting another certificate check."
                    : "The helper could not complete the certificate check.");
                return;
            }
            if (!await Task.Run(() => MatchesCurrentFiles(request.Targets, baseline), cancel.Token).ConfigureAwait(false))
            { PublishPqProblem(request, "The configuration or resolver stamp changed during the check. Reload and check again."); return; }
            await PublishPqAsync(() =>
            {
                if (!ReferenceEquals(request, _pqRequest)) return;
                var results = reply.Value.Where(r => r is not null).ToLookup(r => r.Name, StringComparer.Ordinal);
                foreach (var t in request.Targets)
                {
                    var matches = results[t.Name].ToArray();
                    var result = matches.Length == 1 && (matches[0].Stamp is null || matches[0].Stamp == t.Stamp)
                        ? matches[0] : new PostQuantumServerResult(t.Name, PostQuantumState.NotChecked);
                    _pqEvidence.Record([result]);
                    _pqTransient[t.Name] = result.State is PostQuantumState.UsesPostQuantum or PostQuantumState.ClassicOnly or PostQuantumState.OffersButNotSelected
                        ? PostQuantumState.NotChecked : result.State;
                }
                ApplySearch(preservePqInteraction: true);
                var winners = request.Targets.Where(IsCurrentPq).ToArray();
                PostQuantumStatus = $"Checked {request.Count} resolver(s). {winners.Length} select a post-quantum certificate.";
                if (request.Scope != PostQuantumCheckScope.Discovery || winners.Length == 0) return;
                var picks = DiverseOrder(winners).Take(3).ToArray();
                _pqProposal = new(baseline!, picks, EffectiveStagedSelection());
                PostQuantumPicks = picks.Select(t => t.Name).ToArray();
                var largest = winners.GroupBy(t => t.Provider, StringComparer.OrdinalIgnoreCase).MaxBy(g => g.Count())!;
                var concentration = largest.Count() * 2 > winners.Length
                    ? $" {largest.Count()} of {winners.Length} eligible results share the provider identity {largest.Key}." : "";
                PostQuantumProposalSummary = string.Join(", ", PostQuantumPicks) + "." + concentration +
                    (CanAddPostQuantumPicks ? " Adding keeps existing resolvers. Queries sent to classic servers use classic encryption."
                        : " Using these servers switches from automatic choice to a manual list.") + " Review the pool and press Save & apply.";
            }).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { /* Revoked or superseded request. */ }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or TimeoutException)
        { PublishPqProblem(request, "The resolver configuration or helper could not be read. Reload and try again."); }
        finally
        {
            _ui.Post(() => { if (ReferenceEquals(_pqCheckCts, cancel)) _pqCheckCts = null; });
        }
    }

    private void PublishPqProblem(PostQuantumCheckRequest request, string message) =>
        _ui.Post(() =>
        {
            if (!ReferenceEquals(request, _pqRequest)) return;
            _pqEvidence.Record(request.Targets.Select(t => new PostQuantumServerResult(t.Name, PostQuantumState.NotChecked)));
            foreach (var t in request.Targets) _pqTransient.Remove(t.Name);
            ApplySearch(preservePqInteraction: true);
            PostQuantumStatus = message;
        });

    private Task PublishPqAsync(Action action)
    {
        var completed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _ui.Post(() => { try { action(); completed.SetResult(); } catch (Exception ex) { completed.SetException(ex); } });
        return completed.Task;
    }

    private bool IsCurrentPq(PqTarget target) =>
        _pqEvidence.Lookup(target.Name, target.Stamp, DateTimeOffset.UtcNow)?.State == PostQuantumState.UsesPostQuantum;

    public async Task StagePostQuantumAsync(bool replace)
    {
        var proposal = _pqProposal;
        if (proposal is null || !CanDiscoverPostQuantum || (!replace && !CanAddPostQuantumPicks)) return;
        var selection = EffectiveStagedSelection();
        var fresh = await Task.Run(() => MatchesCurrentFiles(proposal.Picks, proposal.BaseSha, selection)).ConfigureAwait(false);
        await PublishPqAsync(() =>
        {
            if (!ReferenceEquals(proposal, _pqProposal)) return;
            if (!fresh || !proposal.Picks.All(IsCurrentPq))
            {
                ResetPqInteraction();
                PostQuantumStatus = "The configuration, certificate or resolver stamp changed. Reload and check again.";
                return;
            }
            var final = replace ? new List<string>() : EffectiveServerNames().ToList();
            var pinned = final.ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var pick in proposal.Picks)
                if (pinned.Add(pick.Name)) final.Add(pick.Name);
            StageServerNames(final, proposal);
            PostQuantumStatus = (replace ? "Staged a manual pool" : "Staged additions to your pool") + " with " +
                string.Join(", ", proposal.Picks.Select(t => t.Name)) + ". Press Save & apply to use it.";
        }).ConfigureAwait(false);
    }

    private bool MatchesCurrentFiles(PqTarget[] targets, string? baseline, ServerSelectionConfig? selection = null)
    {
        try { return MatchFiles(targets, baseline, selection); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        { return false; }
    }

    private bool MatchFiles(PqTarget[] targets, string? baseline, ServerSelectionConfig? selection)
    {
        var fresh = _configFile.Load();
        if (!fresh.Success || fresh.Sha256 != baseline || fresh.Text is null) return false;
        var doc = TomlConfigDocument.Parse(fresh.Text);
        var entries = _listReader.ReadAll(doc).SelectMany(l => l.Entries).ToArray();
        if (selection is not null && (!AnonymizedDnsRoutes.TryRead(doc, out var routes, out _) || routes.Count > 0 ||
            HasOdohPool(doc, entries, selection))) return false;
        var eligible = EligibleTargets(doc, entries, selection ?? ServerSelectionConfig.FromDocument(doc), selection is not null);
        return targets.All(t => eligible.TryGetValue(t.Name, out var e) && ExactStamp(e) == t.Stamp);
    }

    private bool PqSelectionStillValid(PqSelection proposal, string? sha, TomlConfigDocument candidate)
    {
        if (sha != proposal.BaseSha || !proposal.Picks.All(IsCurrentPq)) return false;
        ResolverListEntry[] entries;
        try { entries = _listReader.ReadAll(candidate).SelectMany(l => l.Entries).ToArray(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException) { return false; }
        var selection = ServerSelectionConfig.FromDocument(candidate);
        if (!AnonymizedDnsRoutes.TryRead(candidate, out var routes, out _) || routes.Count > 0 ||
            HasOdohPool(candidate, entries, selection) || HasOdohPool(candidate, entries, proposal.OriginalSelection)) return false;
        var eligible = EligibleTargets(candidate, entries, selection, true);
        return proposal.Picks.All(t => eligible.TryGetValue(t.Name, out var e) && ExactStamp(e) == t.Stamp);
    }

    public void CancelPostQuantum() => ResetPqInteraction();
    private void ResetPqInteraction()
    {
        _pqRequest = null;
        _pqProposal = null;
        PostQuantumStatus = null;
        PostQuantumPicks = [];
        PostQuantumProposalSummary = null;
        var session = _pqCheckCts;
        _pqCheckCts = null;
        try { session?.Cancel(); } catch (ObjectDisposedException) { }
    }

    private void CancelPqExpiry()
    {
        try { _pqExpiryCts?.Cancel(); } catch (ObjectDisposedException) { }
        _pqExpiryCts = null;
    }

    private void SchedulePqExpiry(DateTimeOffset? expiry)
    {
        CancelPqExpiry();
        if (expiry is null) return;
        var session = new CancellationTokenSource();
        _pqExpiryCts = session;
        _ = RefreshAtExpiryAsync(session, expiry.Value);
    }

    private async Task RefreshAtExpiryAsync(CancellationTokenSource session, DateTimeOffset expiry)
    {
        try
        {
            var delay = Math.Clamp((expiry - DateTimeOffset.UtcNow).TotalMilliseconds + 1, 1, int.MaxValue);
            await Task.Delay(TimeSpan.FromMilliseconds(delay), session.Token).ConfigureAwait(false);
            _ui.Post(() => { if (ReferenceEquals(_pqExpiryCts, session)) { _pqExpiryCts = null; ApplySearch(); } });
        }
        catch (OperationCanceledException) { }
        finally { session.Dispose(); }
    }
}
