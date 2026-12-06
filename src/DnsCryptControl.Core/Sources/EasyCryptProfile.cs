using System.Globalization;
using System.Net;
using System.Net.Sockets;
using DnsCryptControl.Core.AnonymizedDns;
using DnsCryptControl.Core.Stamps;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Core.Validation;
using Tomlyn.Model;
using Tomlyn.Syntax;

namespace DnsCryptControl.Core.Sources;

public enum EasyCryptPreset { Direct, Anonymized, Oblivious, AnonymizedPostQuantum }

public sealed record EasyCryptPair(string Name, string ResolverStamp, string RelayStamp);

/// <summary>Builds a candidate configuration from validated, pretested route choices.</summary>
public static class EasyCryptProfile
{
    private const string ModeKey = "easy_crypt_mode";
    private const string AliasPrefix = "easy-crypt-";
    private const string Quad9Doh = "quad9-doh-ip4-port443-filter-pri";
    private const string Quad9DnsCrypt = "quad9-dnscrypt-ip4-filter-pri";
    private const string Quad9Pin = AliasPrefix + "1-" + Quad9DnsCrypt;
    private const string OdohTarget = "odoh-cloudflare";
    private const string OdohRelay = "odohrelay-crypto-sx";

    public static bool TryBuild(string currentToml, EasyCryptPreset preset, IReadOnlyList<EasyCryptPair> pairs,
        bool forceTcp, bool allowClassic, out string? candidate, out string? reason)
    {
        candidate = null;
        reason = null;
        var doc = TomlConfigDocument.Parse(currentToml);
        if (ConfigValidator.Validate(doc).Issues.Any(issue => issue.Severity == ValidationSeverity.Error))
            return Reject("Fix the configuration errors before applying an Easy Crypt preset.", out reason);
        if (!AnonymizedDnsRoutes.CanWrite(doc, out reason)) return false;
        AnonymizedDnsRoutes.TryRead(doc, out var currentRoutes, out _);
        if (!TryReadOwnedProfile(doc, currentRoutes, out var ownedPins))
            return Reject("Review the custom relay routes in Anonymized DNS before applying this preset.", out reason);

        var pins = new Dictionary<string, string>(StringComparer.Ordinal);
        string[] names;
        AnonRoute[] routes;
        switch (preset)
        {
            case EasyCryptPreset.Direct:
                names = [Quad9Doh];
                routes = [];
                break;
            case EasyCryptPreset.Anonymized:
                if (pairs.Count != 1 || pairs[0] is not { Name: Quad9DnsCrypt } guidePair || !IsCompatiblePair(doc, guidePair, combined: false))
                    return Reject("No tested DNSCrypt relay route is available for the guide's Quad9 resolver.", out reason);
                names = [Quad9Pin];
                pins.Add(Quad9Pin, guidePair.ResolverStamp);
                routes = [new(Quad9Pin, [guidePair.RelayStamp])];
                break;
            case EasyCryptPreset.Oblivious:
                names = [OdohTarget, Quad9DnsCrypt];
                routes = [new(OdohTarget, [OdohRelay])];
                break;
            case EasyCryptPreset.AnonymizedPostQuantum:
                if (GetCombinedConflict(doc) is { } conflict)
                    return Reject($"Review {conflict} before applying the relayed post-quantum preset.", out reason);
                if (pairs.Count == 0)
                    return Reject("No tested DNSCrypt relay route is available for the post-quantum preset.", out reason);

                names = new string[pairs.Count];
                routes = new AnonRoute[pairs.Count];
                for (int i = 0; i < pairs.Count; i++)
                {
                    var pair = pairs[i];
                    if (!IsCompatiblePair(doc, pair, combined: true))
                        return Reject("A tested resolver and relay pair conflicts with the current configuration.", out reason);

                    string alias = CreateAlias(i + 1, pair.Name);
                    names[i] = alias;
                    if (HasUnownedStaticName(doc, alias, ownedPins))
                        return Reject("A custom static resolver conflicts with a name reserved for Easy Crypt.", out reason);

                    pins.Add(alias, pair.ResolverStamp);
                    routes[i] = new AnonRoute(alias, [pair.RelayStamp]);
                }
                break;
            default:
                return Reject("This Easy Crypt preset is unknown.", out reason);
        }

        var selection = ServerSelectionConfig.FromDocument(doc);
        if (names.Any(name => selection.DisabledServerNames.Contains(name, StringComparer.OrdinalIgnoreCase)))
            return Reject("One of the preset's resolver names is disabled in Configuration.", out reason);
        if (preset == EasyCryptPreset.Oblivious && (selection.DisabledServerNames.Contains(OdohRelay, StringComparer.OrdinalIgnoreCase)
            || HasUnownedStaticName(doc, OdohRelay, ownedPins)))
            return Reject("The guide's ODoH relay is disabled or shadowed by a custom relay.", out reason);
        if (preset != EasyCryptPreset.AnonymizedPostQuantum && names.Any(name => HasUnownedStaticName(doc, name, ownedPins)))
            return Reject("A custom static resolver shadows a guide resolver name.", out reason);

        try
        {
            if (ownedPins.Any(pin => !pins.ContainsKey(pin.Key)))
            {
                foreach (var pin in ownedPins.Where(pin => !pins.ContainsKey(pin.Key)))
                    doc.Syntax.Tables.RemoveChild(pin.Value);
                doc = TomlConfigDocument.Parse(doc.ToText());
            }
            ApplyRecipe(doc, preset, names, routes, pins, currentRoutes, forceTcp, allowClassic);

            var text = doc.ToText();
            if (ConfigValidator.Validate(TomlConfigDocument.Parse(text)).Issues.Any(issue => issue.Severity == ValidationSeverity.Error))
                return Reject("Easy Crypt could not update this configuration safely.", out reason);

            candidate = text;
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return Reject("Easy Crypt could not update this configuration safely.", out reason);
        }
    }

    private static void ApplyRecipe(TomlConfigDocument doc, EasyCryptPreset preset, string[] names, AnonRoute[] routes,
        Dictionary<string, string> pins, IReadOnlyList<AnonRoute> currentRoutes, bool forceTcp, bool allowClassic)
    {
        if (!doc.TryGetStringArray("server_names", out var previousNames) || !previousNames.SequenceEqual(names, StringComparer.Ordinal))
            doc.SetStringArray("server_names", names);

        SetBool(doc, "dnscrypt_servers", preset != EasyCryptPreset.Direct);
        SetBool(doc, "doh_servers", preset == EasyCryptPreset.Direct);
        SetBool(doc, "odoh_servers", preset == EasyCryptPreset.Oblivious);
        if (preset != EasyCryptPreset.Direct)
            SetBool(doc, "force_tcp", preset != EasyCryptPreset.Oblivious && forceTcp);

        if (!RoutesMatch(currentRoutes, routes))
            AnonymizedDnsRoutes.Write(doc, routes);
        if (routes.Length > 0)
        {
            SetBool(doc, "anonymized_dns.skip_incompatible", true);
            SetBool(doc, "anonymized_dns.direct_cert_fallback", false);
        }

        foreach (var pin in pins)
        {
            string key = $"static.{pin.Key}.stamp";
            if (!doc.TryGetString(key, out var currentStamp) || currentStamp != pin.Value)
                doc.SetString(key, pin.Value);
        }

        if (preset != EasyCryptPreset.AnonymizedPostQuantum)
        {
            doc.RemoveKey(ModeKey);
            return;
        }
        SetBool(doc, "pqdnscrypt", true);
        SetBool(doc, "ignore_system_dns", true);
        string mode = allowClassic ? "prefer_xwing" : "require_xwing";
        if (!doc.TryGetString(ModeKey, out var currentMode) || currentMode != mode)
            doc.SetString(ModeKey, mode);
    }

    private static bool TryReadOwnedProfile(TomlConfigDocument doc, IReadOnlyList<AnonRoute> routes,
        out Dictionary<string, TableSyntax> ownedPins)
    {
        ownedPins = new Dictionary<string, TableSyntax>(StringComparer.Ordinal);
        doc.TryGetStringArray("server_names", out var names);
        if (doc.GetRaw(ModeKey) is null)
        {
            if (routes.Count == 0) return true;
            if (routes.Count != 1 || routes[0].Via.Count != 1) return false;

            var route = routes[0];
            if (names.SequenceEqual([Quad9Pin]) && ReadOwnedPin(doc, Quad9Pin, route) is { } pin)
                return ownedPins.TryAdd(Quad9Pin, pin);

            var relay = route.Via[0];
            return (route.ServerName == OdohTarget && relay == OdohRelay && names.SequenceEqual([OdohTarget, Quad9DnsCrypt]))
                || (route.ServerName == Quad9DnsCrypt && names.SequenceEqual([Quad9DnsCrypt])
                    && ServerStampParser.TryParse(relay, out var stamp, out _) && stamp is { Protocol: StampProtocol.DnsCryptRelay });
        }

        if (doc.GetRaw(ModeKey) is not ("require_xwing" or "prefer_xwing") || names.Count == 0 || routes.Count != names.Count)
            return false;

        for (int i = 0; i < names.Count; i++)
        {
            string name = names[i];
            string prefix = AliasPrefix + (i + 1).ToString(CultureInfo.InvariantCulture) + "-";
            if (!name.StartsWith(prefix, StringComparison.Ordinal) || name.Length == prefix.Length
                || !ServerNamePolicy.IsAllowedName(name) || name.Contains('.')
                || ReadOwnedPin(doc, name, routes[i]) is not { } pin || !ownedPins.TryAdd(name, pin))
                return false;
        }
        return true;
    }

    private static TableSyntax? ReadOwnedPin(TomlConfigDocument doc, string name, AnonRoute route)
    {
        if (route.ServerName != name || route.Via.Count != 1
            || !ServerStampParser.TryParse(route.Via[0], out var relay, out _) || relay is not { Protocol: StampProtocol.DnsCryptRelay }
            || doc.GetRaw($"static.{name}") is not TomlTable { Count: 1 } table
            || !table.TryGetValue("stamp", out var rawStamp) || rawStamp is not string stampText
            || !ServerStampParser.TryParse(stampText, out var resolver, out _) || resolver is not { Protocol: StampProtocol.DnsCrypt })
            return null;

        return doc.Syntax.Tables.OfType<TableSyntax>().FirstOrDefault(candidate => IsPinTable(candidate, name));
    }

    private static bool IsPinTable(TableSyntax table, string name) =>
        table.Name is { } key && KeyPart(key.Key) == "static" && key.DotKeys.Count() == 1 &&
        KeyPart(key.DotKeys.First().Key) == name;

    private static string? KeyPart(BareKeyOrStringValueSyntax? part) => part switch
    {
        BareKeySyntax bare => bare.Key?.Text,
        StringValueSyntax quoted => quoted.Value,
        _ => null,
    };

    private static bool RoutesMatch(IReadOnlyList<AnonRoute> previous, AnonRoute[] next)
    {
        if (previous.Count != next.Length) return false;
        return previous.Zip(next).All(pair => pair.First.ServerName == pair.Second.ServerName
            && pair.First.Via.SequenceEqual(pair.Second.Via, StringComparer.Ordinal));
    }

    private static string CreateAlias(int index, string name)
    {
        string prefix = AliasPrefix + index.ToString(CultureInfo.InvariantCulture) + "-";
        string suffix = name.Replace('.', '-');
        return prefix + suffix[..Math.Min(suffix.Length, ServerNamePolicy.MaxNameLength - prefix.Length)];
    }

    private static bool HasUnownedStaticName(TomlConfigDocument doc, string name, Dictionary<string, TableSyntax> ownedPins) =>
        doc.GetRaw("static") is TomlTable table && table.Keys.Any(key =>
            string.Equals(key, name, StringComparison.OrdinalIgnoreCase) && !ownedPins.ContainsKey(key));

    private static bool IsCompatiblePair(TomlConfigDocument doc, EasyCryptPair pair, bool combined)
    {
        if (pair is null || string.IsNullOrEmpty(pair.Name) || !ServerNamePolicy.IsAllowedName(pair.Name)
            || !ServerStampParser.TryParse(pair.ResolverStamp, out var resolver, out _) || resolver is not { Protocol: StampProtocol.DnsCrypt }
            || !ServerStampParser.TryParse(pair.RelayStamp, out var relay, out _) || relay is not { Protocol: StampProtocol.DnsCryptRelay }
            || !IPAddress.TryParse(resolver.AddressIp, out var resolverIp) || !IPAddress.TryParse(relay.AddressIp, out var relayIp)
            || resolverIp.AddressFamily != relayIp.AddressFamily || resolverIp.Equals(relayIp))
            return false;

        var selection = ServerSelectionConfig.FromDocument(doc);
        bool familyAllowed = resolverIp.AddressFamily == AddressFamily.InterNetwork ? selection.Ipv4Servers : selection.Ipv6Servers;
        if (!familyAllowed || selection.DisabledServerNames.Contains(pair.Name, StringComparer.OrdinalIgnoreCase))
            return false;

        return !combined || ((doc.GetRaw("require_dnssec") is not true || resolver.Dnssec)
            && (doc.GetRaw("require_nolog") is not true || resolver.NoLog)
            && (doc.GetRaw("require_nofilter") is not true || resolver.NoFilter));
    }

    private static string? GetCombinedConflict(TomlConfigDocument doc)
    {
        foreach (var key in new[] { "forwarding_rules", "proxy", "http_proxy" })
            if (doc.TryGetString(key, out var value) && !string.IsNullOrEmpty(value)) return key;

        foreach (var key in new[] { "cert_ignore_timestamp", "offline_mode" })
            if (doc.GetRaw(key) is true) return key;

        return doc.TryGetStringArray("dns64.resolver", out var resolvers) && resolvers.Count > 0 ? "dns64.resolver" : null;
    }

    private static void SetBool(TomlConfigDocument doc, string key, bool expected)
    {
        if (!doc.TryGetBool(key, out var current) || current != expected) doc.SetBool(key, expected);
    }

    private static bool Reject(string message, out string? reason)
    {
        reason = message;
        return false;
    }
}
