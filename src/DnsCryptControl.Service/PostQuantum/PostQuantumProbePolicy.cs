using System.Net;
using System.Net.Sockets;
using DnsCryptControl.Core.AnonymizedDns;
using DnsCryptControl.Core.Sources;
using DnsCryptControl.Core.Stamps;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Core.Validation;
using DnsCryptControl.Platform;
using Tomlyn.Model;

namespace DnsCryptControl.Service.PostQuantum;

internal sealed record ProbeDecision(PostQuantumState State, string? Stamp = null, ServerStamp? DirectTarget = null);

internal sealed class PostQuantumProbePolicy
{
    private readonly ILookup<string, ResolverListEntry> _signed;
    private readonly ServerSelectionConfig _selection;
    private readonly HashSet<string> _staticNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _routedNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _routedIdentities = new(StringComparer.Ordinal);
    private readonly bool _uncertainRoute, _proxied, _disabled, _ignoreTime, _oblivious;

    public PostQuantumProbePolicy(TomlConfigDocument doc, IReadOnlyList<ResolverListEntry> signed)
    {
        string[] flags = ["pqdnscrypt", "ipv4_servers", "ipv6_servers", "dnscrypt_servers", "odoh_servers", "doh_servers",
            "offline_mode", "cert_ignore_timestamp", "require_dnssec", "require_nolog", "require_nofilter"];
        if (doc.HasErrors || flags.Any(k => doc.GetRaw(k) is not (null or bool)) ||
            doc.GetRaw("proxy") is not (null or string) || doc.GetRaw("http_proxy") is not (null or string) ||
            (doc.GetRaw("server_names") is not null && !doc.TryGetStringArray("server_names", out _)) ||
            (doc.GetRaw("disabled_server_names") is not null && !doc.TryGetStringArray("disabled_server_names", out _)) ||
            !ConfigValidator.Validate(doc).IsValid || doc.GetRaw("anonymized_dns") is not (null or TomlTable)
            || !AnonymizedDnsRoutes.TryRead(doc, out var routes, out _))
            throw new InvalidDataException("The current resolver policy is malformed.");
        _signed = signed.ToLookup(row => row.Name, StringComparer.OrdinalIgnoreCase);
        _selection = ServerSelectionConfig.FromDocument(doc);
        _proxied = NonEmpty(doc, "proxy") || NonEmpty(doc, "http_proxy");
        _disabled = (doc.TryGetBool("pqdnscrypt", out var pq) && !pq) || !_selection.DnsCryptServers ||
            (doc.TryGetBool("offline_mode", out var offline) && offline);
        _ignoreTime = doc.TryGetBool("cert_ignore_timestamp", out var ignore) && ignore;
        // Static stamps can restrict a check, but can never supply an address for direct egress.
        var stamps = signed.GroupBy(row => row.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.SelectMany(row => row.Stamps).ToList(), StringComparer.OrdinalIgnoreCase);
        if (doc.GetRaw("static") is { } statics)
        {
            if (statics is not TomlTable table) throw new InvalidDataException("Invalid static resolver table.");
            foreach (var (name, definition) in table)
            {
                _staticNames.Add(name);
                if (definition is not TomlTable fields || !fields.TryGetValue("stamp", out var raw) ||
                    raw is not string value || !ServerStampParser.TryParse(value, out var parsed, out _) || parsed is null)
                    throw new InvalidDataException("Invalid static resolver definition.");
                if (!stamps.TryGetValue(name, out var set)) stamps[name] = set = [];
                set.Add(parsed);
            }
        }

        foreach (var route in routes)
        {
            _routedNames.Add(route.ServerName);
            if (route.ServerName == "*" || !stamps.TryGetValue(route.ServerName, out var targets) || targets.Count == 0 ||
                _signed[route.ServerName].Any(row => row.StampErrors.Count != 0))
            {
                _uncertainRoute = true;
                continue;
            }
            foreach (var stamp in targets)
            {
                var identities = Identities(stamp);
                if (identities.Length == 0) _uncertainRoute = true;
                _routedIdentities.UnionWith(identities);
            }
        }
        if (!_uncertainRoute && _routedIdentities.Count != 0)
        {
            // A provider can publish another address, which is itself shared by a differently
            // named server. Follow those aliases transitively; each identity is queued once.
            var aliases = stamps.Values.SelectMany(list => list).Select(Identities)
                .SelectMany(group => group.Select(id => (id, group))).ToLookup(pair => pair.id, pair => pair.group, StringComparer.Ordinal);
            var pending = new Queue<string>(_routedIdentities);
            while (pending.TryDequeue(out var id))
                foreach (var group in aliases[id])
                    foreach (var other in group)
                        if (_routedIdentities.Add(other)) pending.Enqueue(other);
        }
        _oblivious = _selection.IsManual
            ? _selection.ServerNames.Any(name => stamps.TryGetValue(name, out var selected)
                ? selected.Any(s => s.Protocol == StampProtocol.ODoHTarget) : _selection.ODoHServers)
            : _selection.ODoHServers && stamps.Values.Any(list => list.Any(s => s.Protocol == StampProtocol.ODoHTarget));
    }

    public ProbeDecision Decide(string name, bool killSwitch)
    {
        var definitions = _signed[name].ToArray();
        if (definitions.Length != 1 || _staticNames.Contains(name)) return new(PostQuantumState.NotChecked);
        var entry = definitions[0];
        if (!entry.IsSelectable || entry.AfterSourceError || entry.StampStrings.Count != 1 || entry.Stamps.Count != 1 || entry.StampErrors.Count != 0)
            return new(PostQuantumState.NotChecked);
        string identity = entry.StampStrings[0];
        var stamp = entry.Stamps[0];
        if (stamp.Protocol != StampProtocol.DnsCrypt) return new(PostQuantumState.NotApplicable, identity);
        if (stamp.AddressIp is null || !IPAddress.TryParse(stamp.AddressIp, out var ip) || stamp.Port is < 1 or > 65535 ||
            stamp.PublicKey is not { Length: 32 } key || string.IsNullOrWhiteSpace(stamp.ProviderName))
            return new(PostQuantumState.NotChecked, identity);
        bool familyAllowed = ip.AddressFamily == AddressFamily.InterNetwork ? _selection.Ipv4Servers :
            _selection.Ipv6Servers && (!ip.IsIPv4MappedToIPv6 || _selection.Ipv4Servers);
        ip = Normalize(ip);
        if (_uncertainRoute || _routedNames.Contains(name) || (_routedIdentities.Count != 0 && Identities(stamp).Any(_routedIdentities.Contains)))
            return new(PostQuantumState.BehindRelay, identity);
        if (_disabled || _selection.DisabledServerNames.Contains(name, StringComparer.OrdinalIgnoreCase) || !familyAllowed)
            return new(PostQuantumState.Disabled, identity);
        if (_proxied || _ignoreTime || _oblivious || !IsPublicAddress(ip)) return new(PostQuantumState.NotChecked, identity);
        if (killSwitch && stamp.Port is 53 or 853) return new(PostQuantumState.BlockedByKillSwitch, identity);
        return new(PostQuantumState.NotChecked, identity, stamp);
    }

    private static bool NonEmpty(TomlConfigDocument doc, string key) => doc.TryGetString(key, out var s) && !string.IsNullOrEmpty(s);
    private static IPAddress Normalize(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    private static string[] Identities(ServerStamp stamp)
    {
        var ids = new List<string>(3);
        if (stamp.AddressIp is { } addr && IPAddress.TryParse(addr, out var ip)) ids.Add("ip:" + Normalize(ip));
        if (stamp.ProviderName is { } provider) ids.Add("provider:" + provider.TrimEnd('.').ToLowerInvariant());
        if (stamp.PublicKey is { Length: 32 } signingKey) ids.Add("key:" + Convert.ToHexString(signingKey));
        return ids.ToArray();
    }

    internal static bool IsPublicAddress(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return false;
        byte[] b = ip.GetAddressBytes();
        if (b.Length == 16)
            return ip.ScopeId == 0 && (b[0] & 0xe0) == 0x20;
        return b[0] is not (0 or 10 or 127) && b[0] < 224 &&
            !(b[0] == 169 && b[1] == 254) && !(b[0] == 192 && b[1] == 168) &&
            !(b[0] == 172 && b[1] is >= 16 and <= 31) && !(b[0] == 100 && b[1] is >= 64 and <= 127);
    }
}
