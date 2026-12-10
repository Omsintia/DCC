using DnsCryptControl.Core.AnonymizedDns;
using DnsCryptControl.Core.Sources;
using DnsCryptControl.Core.Toml;
using Xunit;

namespace DnsCryptControl.Core.Tests;

public sealed class EasyCryptProfileTests
{
    private const string Quad9DnsCrypt = "quad9-dnscrypt-ip4-filter-pri";
    private const string Quad9Pin = "easy-crypt-1-quad9-dnscrypt-ip4-filter-pri";
    private const string ResolverStamp = "sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0";
    private const string RelayStamp = "sdns://gQ8xNDYuNzAuODIuMzo0NDM";
    private const string Ipv6RelayStamp = "sdns://gR9bMjYwNDo5YTAwOjIwMTA6YTBiYjo2Ojo1M106NDQz";
    private const string OdohRelayStamp = "sdns://hQcAAAAAAAAAAAAab2RvaC1yZWxheS5lZGdlY29tcHV0ZS5hcHABLw";
    private static readonly EasyCryptPair Quad9Pair = new(Quad9DnsCrypt, ResolverStamp, RelayStamp);

    [Fact]
    public void DirectSelectsOnlyGuideQuad9DohAndKeepsUnrelatedText()
    {
        const string unrelated = "[query_log]\nfile  =  'capture.tsv' # user setting\n\n[sources.private]\ncache_file = 'custom.md'\n";
        var doc = Build("force_tcp = true\nblocked_names_file = 'block.txt'\n" + unrelated, EasyCryptPreset.Direct);

        AssertSelection(doc, ["quad9-doh-ip4-port443-filter-pri"], dnscrypt: false, doh: true, odoh: false);
        Assert.Equal(true, doc.GetRaw("force_tcp"));
        Assert.Equal("block.txt", doc.GetRaw("blocked_names_file"));
        Assert.Contains(unrelated, doc.ToText());
    }

    [Fact]
    public void ClassicAnonymizedUsesGuideResolverWithOnlyTheProvidedDnsCryptRelay()
    {
        var doc = Build("force_tcp = false\n", EasyCryptPreset.Anonymized, [Quad9Pair], forceTcp: true);

        AssertSelection(doc, [Quad9Pin], dnscrypt: true, doh: false, odoh: false);
        AssertStrictRelayFlags(doc);
        Assert.Equal(true, doc.GetRaw("force_tcp"));
        AssertRoute(doc, Quad9Pin, RelayStamp);
        Assert.Equal(ResolverStamp, doc.GetRaw($"static.{Quad9Pin}.stamp"));
        Assert.Null(doc.GetRaw("easy_crypt_mode"));
    }

    [Fact]
    public void ClassicAnonymizedUpgradesFromLegacyGuideNameAndRemovesItsPinOnExit()
    {
        var legacy = $$"""
            server_names = ['{{Quad9DnsCrypt}}']
            [anonymized_dns]
            routes = [{ server_name = '{{Quad9DnsCrypt}}', via = ['{{RelayStamp}}'] }]
            """;
        var pinned = Build(legacy, EasyCryptPreset.Anonymized, [Quad9Pair]);
        AssertRoute(pinned, Quad9Pin, RelayStamp);

        var direct = Build(pinned.ToText(), EasyCryptPreset.Direct);
        Assert.Null(direct.GetRaw($"static.{Quad9Pin}"));
        Assert.True(AnonymizedDnsRoutes.TryRead(direct, out var routes, out _));
        Assert.Empty(routes);
    }

    [Fact]
    public void ObliviousUsesSpecifiedRelayAndDirectAnchorWithTcpOff()
    {
        var classic = Build("", EasyCryptPreset.Anonymized, [Quad9Pair], forceTcp: true);
        var doc = Build(classic.ToText(), EasyCryptPreset.Oblivious, forceTcp: true);

        AssertSelection(doc, ["odoh-cloudflare", Quad9DnsCrypt], dnscrypt: true, doh: false, odoh: true);
        Assert.Equal(false, doc.GetRaw("force_tcp"));
        AssertRoute(doc, "odoh-cloudflare", "odohrelay-crypto-sx");
    }

    [Theory]
    [InlineData(false, "require_xwing")]
    [InlineData(true, "prefer_xwing")]
    public void CombinedPinsExactStampPairAndDoesNotIncludeOtherProtocols(bool allowClassic, string mode)
    {
        var doc = Build("pqdnscrypt = false\n", EasyCryptPreset.AnonymizedPostQuantum,
            [Quad9Pair], allowClassic: allowClassic);

        const string name = "easy-crypt-1-quad9-dnscrypt-ip4-filter-pri";
        AssertSelection(doc, [name], dnscrypt: true, doh: false, odoh: false);
        Assert.Equal(mode, doc.GetRaw("easy_crypt_mode"));
        Assert.Equal(true, doc.GetRaw("pqdnscrypt"));
        Assert.Equal(ResolverStamp, doc.GetRaw($"static.{name}.stamp"));
        AssertStrictRelayFlags(doc);
        AssertRoute(doc, name, RelayStamp);
    }

    [Fact]
    public void SwitchingPresetsRemovesOwnedPinsButKeepsOtherStaticEntries()
    {
        const string custom = "[static.manual]\nstamp = 'custom-stamp' # leave alone\n";
        var combined = Build(custom, EasyCryptPreset.AnonymizedPostQuantum, [Quad9Pair]);
        var direct = Build(combined.ToText(), EasyCryptPreset.Direct);

        Assert.Null(direct.GetRaw("easy_crypt_mode"));
        Assert.Null(direct.GetRaw("static.easy-crypt-1-quad9-dnscrypt-ip4-filter-pri"));
        Assert.Contains(custom, direct.ToText());
        Assert.True(AnonymizedDnsRoutes.TryRead(direct, out var routes, out _));
        Assert.Empty(routes);
    }

    [Fact]
    public void ReselectingIdenticalCombinedProfileKeepsExactConfigurationText()
    {
        string applied = Build("", EasyCryptPreset.AnonymizedPostQuantum, [Quad9Pair]).ToText();
        var reapplied = Build(applied, EasyCryptPreset.AnonymizedPostQuantum, [Quad9Pair]);

        Assert.Equal(applied, reapplied.ToText());
    }

    [Fact]
    public void SwitchingPresetsRecognizesAFormattedOwnedPinWithoutTouchingOtherStaticEntries()
    {
        string applied = Build("", EasyCryptPreset.AnonymizedPostQuantum, [Quad9Pair]).ToText();
        string formatted = applied.Replace("[static.easy-crypt-1-quad9-dnscrypt-ip4-filter-pri]",
            "['static' . 'easy-crypt-1-quad9-dnscrypt-ip4-filter-pri']", StringComparison.Ordinal);
        Assert.NotEqual(applied, formatted);

        var manual = Build(formatted, EasyCryptPreset.Direct);

        Assert.Null(manual.GetRaw("static.easy-crypt-1-quad9-dnscrypt-ip4-filter-pri"));
    }

    [Fact]
    public void ReservedAliasAlreadyUsedByCustomStaticResolverIsNotOverwritten() =>
        AssertRejected($"[static.easy-crypt-1-quad9-dnscrypt-ip4-filter-pri]\nstamp = '{ResolverStamp}'\n",
            EasyCryptPreset.AnonymizedPostQuantum, [Quad9Pair]);

    [Theory]
    [InlineData("forwarding_rules = 'forward.txt'")]
    [InlineData("proxy = 'socks5://127.0.0.1:9050'")]
    [InlineData("http_proxy = 'http://127.0.0.1:8080'")]
    [InlineData("cert_ignore_timestamp = true")]
    [InlineData("offline_mode = true")]
    [InlineData("[dns64]\nresolver = ['[2001:db8::1]:53']")]
    public void CombinedRefusesConfigThatConflictsWithRelayedPolicy(string text) =>
        AssertRejected(text, EasyCryptPreset.AnonymizedPostQuantum, [Quad9Pair]);

    [Fact]
    public void CombinedKeepsLocalDns64PrefixAndFilteringSettings()
    {
        const string settings = "cloaking_rules = 'cloak.txt'\n[dns64]\nprefix = ['64:ff9b::/96']\n";
        var doc = Build(settings, EasyCryptPreset.AnonymizedPostQuantum, [Quad9Pair]);

        Assert.Contains("cloaking_rules = 'cloak.txt'", doc.ToText());
        Assert.Contains("prefix = ['64:ff9b::/96']", doc.ToText());
    }

    [Theory]
    [InlineData("routes = [{server_name = '*', via = ['*']}]")]
    [InlineData("routes = [{server_name = 'custom', via = ['manual-relay']}]")]
    [InlineData("routes = [{server_name = 'custom', via = ['manual-relay'], custom = true}]")]
    public void GuidePresetRefusesManualOrAmbiguousRoutes(string routes) =>
        AssertRejected("[anonymized_dns]\n" + routes, EasyCryptPreset.Direct, []);

    [Theory]
    [InlineData(OdohRelayStamp)]
    [InlineData(Ipv6RelayStamp)]
    public void CombinedRejectsProtocolOrAddressFamilyMismatch(string relay) =>
        AssertRejected("", EasyCryptPreset.AnonymizedPostQuantum, [Quad9Pair with { RelayStamp = relay }]);

    [Fact]
    public void CombinedRechecksResolverRequirementsDespiteExplicitNames()
    {
        AssertRejected("require_nofilter = true\n", EasyCryptPreset.AnonymizedPostQuantum, [Quad9Pair]);
        AssertRejected("disabled_server_names = ['quad9-dnscrypt-ip4-filter-pri']\n", EasyCryptPreset.AnonymizedPostQuantum, [Quad9Pair]);
        AssertRejected("ipv4_servers = false\n", EasyCryptPreset.AnonymizedPostQuantum, [Quad9Pair]);
    }

    [Theory]
    [InlineData(EasyCryptPreset.Anonymized)]
    [InlineData(EasyCryptPreset.AnonymizedPostQuantum)]
    public void RelayedPresetsCannotApplyWithoutATestedPair(EasyCryptPreset preset) =>
        AssertRejected("", preset, []);

    private static TomlConfigDocument Build(string text, EasyCryptPreset preset, IReadOnlyList<EasyCryptPair>? pairs = null,
        bool forceTcp = false, bool allowClassic = false)
    {
        Assert.True(EasyCryptProfile.TryBuild(text, preset, pairs ?? [], forceTcp, allowClassic,
            out string? candidate, out string? reason), reason);
        return TomlConfigDocument.Parse(Assert.IsType<string>(candidate));
    }

    private static void AssertRejected(string text, EasyCryptPreset preset, IReadOnlyList<EasyCryptPair> pairs)
    {
        Assert.False(EasyCryptProfile.TryBuild(text, preset, pairs, false, false, out var candidate, out var reason));
        Assert.Null(candidate);
        Assert.False(string.IsNullOrWhiteSpace(reason));
    }

    private static void AssertSelection(TomlConfigDocument doc, string[] servers, bool dnscrypt, bool doh, bool odoh)
    {
        Assert.False(doc.HasErrors);
        Assert.True(doc.TryGetStringArray("server_names", out var names));
        Assert.Equal(servers, names);
        Assert.Equal(dnscrypt, doc.GetRaw("dnscrypt_servers"));
        Assert.Equal(doh, doc.GetRaw("doh_servers"));
        Assert.Equal(odoh, doc.GetRaw("odoh_servers"));
    }

    private static void AssertStrictRelayFlags(TomlConfigDocument doc)
    {
        Assert.Equal(true, doc.GetRaw("anonymized_dns.skip_incompatible"));
        Assert.Equal(false, doc.GetRaw("anonymized_dns.direct_cert_fallback"));
    }

    private static void AssertRoute(TomlConfigDocument doc, string name, string relay)
    {
        Assert.True(AnonymizedDnsRoutes.TryRead(doc, out var routes, out _));
        var route = Assert.Single(routes);
        Assert.Equal(name, route.ServerName);
        Assert.Equal(relay, Assert.Single(route.Via));
    }
}
