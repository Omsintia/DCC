using DnsCryptControl.Core.AnonymizedDns;
using DnsCryptControl.Core.Sources;
using DnsCryptControl.Core.Stamps;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Core.Validation;
using DnsCryptControl.Platform;

namespace DnsCryptControl.UI.Services;

public sealed record PostQuantumSummary(string Text, bool ShowResolverLink = false);

/// <summary>Summarizes current config, local certificate evidence and the opted-in operational log.
/// Refreshing the dashboard never contacts a resolver.</summary>
public sealed class DashboardPostQuantumReader(IConfigFileService config, IResolverListReader lists, PostQuantumEvidenceStore evidence,
    string? logDirectory = null)
{
    private readonly ProxyPostQuantumLog _log = new(logDirectory ?? UiPaths.ProgramDataDir);
    private static readonly PostQuantumSummary Unknown = new("Post-quantum DNSCrypt: configuration unavailable.");
    private TomlConfigDocument? _parsed;
    private string? _configHash;
    private bool _validConfig;

    public PostQuantumSummary Read(bool running, DateTimeOffset? started, DateTimeOffset now, ProxyLogStart? anchor = null)
    {
        var load = config.Load();
        if (!load.Success || load.Text is null)
        {
            _log.Read(null, null, now);
            return Unknown;
        }
        if (_parsed is null || load.Sha256 is null || _configHash != load.Sha256)
        {
            _parsed = TomlConfigDocument.Parse(load.Text);
            _configHash = load.Sha256;
            _validConfig = !_parsed.HasErrors && ConfigValidator.Validate(_parsed).IsValid;
        }
        var doc = _parsed;
        if (!_validConfig) { _log.Read(null, null, now); return Unknown; }
        if (doc.GetRaw("pqdnscrypt") is not null)
        {
            if (!doc.TryGetBool("pqdnscrypt", out var enabled)) return Unknown;
            if (!enabled) { _log.Read(null, null, now); return new("Post-quantum DNSCrypt: off in Configuration."); }
        }
        if (!running) { _log.Read(null, null, now); return new("Post-quantum DNSCrypt: proxy stopped."); }
        if (doc.TryGetBool("offline_mode", out var offline) && offline)
            return new("Post-quantum DNSCrypt: the proxy is in offline mode.");
        doc.TryGetString("log_file", out var capture);
        if (doc.GetRaw("use_syslog") is not (null or false)) capture = null;
        var confirmed = _log.Read(capture, started, now, anchor);
        if (!AnonymizedDnsRoutes.TryRead(doc, out var routes, out _) ||
            doc.GetRaw("server_names") is not null && !doc.TryGetStringArray("server_names", out _)) return Unknown;
        var settings = ServerSelectionConfig.FromDocument(doc);
        var sources = lists.ReadAll(doc);
        if (sources.Any(source => source.Parsed is null or { Truncated: true } or { WholeFileInvalid: true } ||
                                  source.Parsed.ProxyWouldStopAtEntryIndex.HasValue))
            return new("Post-quantum DNSCrypt: the current resolver lists are incomplete.");
        var entries = sources.SelectMany(source => source.Entries).ToArray();
        if (routes.Count == 0 && (HasProxy(doc, "proxy") || HasProxy(doc, "http_proxy") ||
            doc.TryGetBool("cert_ignore_timestamp", out var ignoreDates) && ignoreDates))
            return new("Post-quantum DNSCrypt: direct certificate checks are unavailable with these proxy settings." + Confirmation(confirmed.Count));
        return Summarize(settings, doc, entries, routes.Count != 0, confirmed, now);
    }

    private static bool HasProxy(TomlConfigDocument doc, string key) =>
        doc.GetRaw(key) is not null && (!doc.TryGetString(key, out var value) || !string.IsNullOrWhiteSpace(value));

    private PostQuantumSummary Summarize(ServerSelectionConfig settings, TomlConfigDocument doc,
        ResolverListEntry[] entries, bool routed, IReadOnlySet<string> confirmed, DateTimeOffset now)
    {
        if (!settings.IsManual)
        {
            if (!settings.DnsCryptServers)
                return new("Post-quantum DNSCrypt: DNSCrypt servers are disabled in Configuration.");
            if (routed)
                return new("Post-quantum DNSCrypt: automatic server choice with relay routes. Only the proxy log can confirm X-Wing." + Confirmation(confirmed.Count));
            if (settings.ODoHServers && ServerSelection.Evaluate(entries, settings).Evaluations.Any(e =>
                    e.IsIncludedServer && e.Entry.Stamps.All(stamp => stamp.Protocol == StampProtocol.ODoHTarget)))
                return new("Automatic server choice includes Oblivious DoH. Post-quantum DNSCrypt does not apply to ODoH connections." + Confirmation(confirmed.Count));
            var text = "Post-quantum DNSCrypt: automatic server choice. The active pool can change.";
            return new(text + Confirmation(confirmed.Count));
        }

        if (!doc.TryGetSubTables("static", out var staticTables)) return Unknown;
        var pins = settings.ServerNames.Except(settings.DisabledServerNames, StringComparer.OrdinalIgnoreCase)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var relevant = entries.Where(e => pins.Contains(e.Name) && e.IsSelectable && !e.AfterSourceError).ToList();
        foreach (var table in staticTables.Where(t => pins.Contains(t.Name)))
        {
            if (!table.TryGetString("stamp", out var raw) || raw is null ||
                !ServerStampParser.TryParse(raw, out var stamp, out _) || stamp is null) return Unknown;
            relevant.Add(new ResolverListEntry(table.Name, table.Name, "", [raw], [stamp], [], true, []));
        }
        var evaluated = ServerSelection.Evaluate(relevant, settings).Evaluations.ToLookup(e => e.Entry.Name, StringComparer.OrdinalIgnoreCase);
        int supported = 0, uncheckedCount = 0, logged = 0, doh = 0, odoh = 0, count = 0;
        bool mayUseOdoh = false;
        foreach (var name in pins)
        {
            var definitions = evaluated[name];
            var candidates = definitions.Where(e => e.IsIncludedServer || e.Verdict == SelectionVerdict.Nondeterministic)
                .Select(e => e.Entry).ToArray();
            if (candidates.Length == 0 && definitions.Any()) continue;
            var stamps = candidates.SelectMany(e => e.StampStrings).Distinct(StringComparer.Ordinal).ToArray();
            var protocols = candidates.SelectMany(e => e.Stamps).Select(s => s.Protocol).Distinct().ToArray();
            if (protocols is [StampProtocol.DoH]) { doh++; continue; }
            if (protocols is [StampProtocol.ODoHTarget]) { odoh++; continue; }
            mayUseOdoh |= protocols.Contains(StampProtocol.ODoHTarget);
            count++; // Includes unresolved pins, so they cannot make a pool look fully verified.
            bool knownDnsCrypt = protocols is [StampProtocol.DnsCrypt] && stamps.Length == 1;
            if (knownDnsCrypt && confirmed.Contains(name)) logged++;
            if (routed || !knownDnsCrypt)
            {
                uncheckedCount++;
                continue;
            }
            switch (evidence.Lookup(name, stamps[0], now)?.State)
            {
                case PostQuantumState.UsesPostQuantum: supported++; break;
                case PostQuantumState.ClassicOnly:
                case PostQuantumState.OffersButNotSelected: break;
                default: uncheckedCount++; break;
            }
        }
        if (mayUseOdoh)
            return new("A selected name can resolve to different protocols, including Oblivious DoH. Its post-quantum DNSCrypt status is unknown." + Confirmation(logged));
        if (odoh > 0)
            return new(count == 0 && doh == 0
                ? "Post-quantum DNSCrypt does not apply to this Oblivious DoH pool."
                : "This pool includes Oblivious DoH, which does not use post-quantum DNSCrypt." + Confirmation(logged));
        if (count == 0 && doh > 0)
        {
            const string httpsOnly = "This pool uses DNS over HTTPS (DoH). Post-quantum DNSCrypt does not apply.";
            return new(routed ? "Post-quantum DNSCrypt: relay routes are configured. " + httpsOnly : httpsOnly, settings.DnsCryptServers && !routed);
        }
        if (count == 0) return new("Post-quantum DNSCrypt: no selected servers are eligible.", settings.DnsCryptServers && !routed);
        var summary = DescribeDnsCryptPool(count, supported, uncheckedCount, logged, routed);
        return doh == 0 ? summary : summary with { Text = summary.Text + " This count excludes DNS over HTTPS (DoH) servers in the pool." };
    }

    private static PostQuantumSummary DescribeDnsCryptPool(int count, int supported, int uncheckedCount, int logged, bool routed)
    {
        if (routed)
            return new("Post-quantum DNSCrypt: relay routes are configured. " + (logged == 0
                ? "No current proxy-log confirmation. Enable proxy log capture in Logs & Diagnostics to see confirmations."
                : $"The proxy log confirmed X-Wing for {logged} of {count} configured servers this run."));
        if (supported == count)
        {
            var selected = count == 1
                ? "The one DNSCrypt server in the pool selects a post-quantum certificate."
                : $"Post-quantum DNSCrypt: all {count} eligible servers in the pool support it.";
            return new(selected + Confirmation(logged));
        }
        if (logged > 0 && uncheckedCount > 0)
            return new($"The proxy log confirmed X-Wing for {logged} of {count} eligible server names this run. Certificates still to check: {uncheckedCount}.", true);
        if (logged > 0 && supported < count)
            return new($"The proxy log confirmed X-Wing for {logged} of {count} eligible server names this run. The latest certificate checks selected X-Wing for {supported} of {count}.", true);
        if (uncheckedCount == 0 && supported == 0)
            return new("Post-quantum DNSCrypt: none of the eligible servers in the pool select it." + Confirmation(logged), true);
        if (uncheckedCount == 0)
            return new($"Post-quantum DNSCrypt: {supported} of {count} eligible servers select a post-quantum certificate. The rest select a classic certificate." + Confirmation(logged), true);
        return new($"Post-quantum DNSCrypt: {supported} of {count} selected servers are known to support it. Still to check: {uncheckedCount}." + Confirmation(logged), true);
    }

    private static string Confirmation(int count) => count == 0 ? string.Empty
        : $" The proxy log confirmed X-Wing for {count} server{(count == 1 ? "" : "s")} this run.";
}
