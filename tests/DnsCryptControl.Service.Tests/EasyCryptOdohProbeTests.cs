using DnsCryptControl.Core.AnonymizedDns;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Service.Windows;

namespace DnsCryptControl.Service.Tests;

public sealed class EasyCryptOdohProbeTests
{
    private const string Anchor = "sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0";
    private const string Target = "sdns://BQcAAAAAAAAAF29kb2guY2xvdWRmbGFyZS1kbnMuY29tCi9kbnMtcXVlcnk";
    private const string Relay = "sdns://hQcAAAAAAAAAAAAab2RvaC1yZWxheS5lZGdlY29tcHV0ZS5hcHABLw";

    [Fact]
    public void TheOdohListenerHasOnlyTheExactPinnedTargetAndAnExactNamedRelay()
    {
        var (anchor, target) = EasyCryptOdohProbe.BuildScratchConfigs(Anchor, Target, Relay, 45001, 45002);
        var anchorDoc = TomlConfigDocument.Parse(anchor);
        var targetDoc = TomlConfigDocument.Parse(target);

        Assert.False(targetDoc.HasErrors);
        Assert.True(targetDoc.TryGetStringArray("listen_addresses", out var listeners));
        Assert.Equal(["127.0.0.1:45002"], listeners);
        Assert.True(targetDoc.TryGetStringArray("bootstrap_resolvers", out var bootstrap));
        Assert.Equal(["127.0.0.1:45001"], bootstrap);
        Assert.True(targetDoc.TryGetStringArray("server_names", out var names));
        const string alias = "easy-crypt-odoh-target";
        Assert.Equal([alias], names);
        Assert.Equal(Target, targetDoc.GetRaw($"static.{alias}.stamp"));
        Assert.Equal(Relay, targetDoc.GetRaw("static.easy-crypt-odoh-relay.stamp"));
        Assert.Equal(false, targetDoc.GetRaw("dnscrypt_servers"));
        Assert.Equal(false, targetDoc.GetRaw("doh_servers"));
        Assert.Equal(true, targetDoc.GetRaw("odoh_servers"));
        Assert.True(AnonymizedDnsRoutes.TryRead(targetDoc, out var routes, out _));
        var route = Assert.Single(routes);
        Assert.Equal(alias, route.ServerName);
        Assert.Equal("easy-crypt-odoh-relay", Assert.Single(route.Via));
        Assert.Equal(true, targetDoc.GetRaw("anonymized_dns.skip_incompatible"));
        Assert.Equal(false, targetDoc.GetRaw("anonymized_dns.direct_cert_fallback"));

        Assert.False(anchorDoc.HasErrors);
        Assert.True(anchorDoc.TryGetStringArray("listen_addresses", out var anchorListeners));
        Assert.Equal(["127.0.0.1:45001"], anchorListeners);
        Assert.True(anchorDoc.TryGetStringArray("server_names", out var anchorNames));
        Assert.Equal(["easy-crypt-odoh-anchor"], anchorNames);
        Assert.Equal(Anchor, anchorDoc.GetRaw("static.easy-crypt-odoh-anchor.stamp"));
        Assert.Equal(true, anchorDoc.GetRaw("dnscrypt_servers"));
        Assert.Equal(false, anchorDoc.GetRaw("doh_servers"));
        Assert.Equal(false, anchorDoc.GetRaw("odoh_servers"));

        foreach (var doc in new[] { anchorDoc, targetDoc })
        {
            Assert.Equal(true, doc.GetRaw("easy_crypt_no_system_dns"));
            Assert.Equal(true, doc.GetRaw("ignore_system_dns"));
            Assert.Equal(0L, doc.GetRaw("netprobe_timeout"));
            Assert.Equal(false, doc.GetRaw("cache"));
            Assert.Equal(false, doc.GetRaw("force_tcp"));
            Assert.Equal(false, doc.GetRaw("block_undelegated"));
            Assert.Null(doc.GetRaw("sources"));
            Assert.Null(doc.GetRaw("query_log"));
            Assert.Null(doc.GetRaw("log_file"));
            Assert.Null(doc.GetRaw("forwarding_rules"));
        }
    }

    [Fact]
    public void BuilderRejectsTypesOrPortsThatCouldChangeTheIsolatedRoute()
    {
        Assert.Throws<ArgumentException>(() => EasyCryptOdohProbe.BuildScratchConfigs(Target, Anchor, Relay, 45001, 45002));
        Assert.Throws<ArgumentException>(() => EasyCryptOdohProbe.BuildScratchConfigs(Anchor, Target, Anchor, 45001, 45002));
        Assert.Throws<ArgumentException>(() => EasyCryptOdohProbe.BuildScratchConfigs(Anchor, Target, Relay, 45001, 45001));
        Assert.Throws<ArgumentException>(() => EasyCryptOdohProbe.BuildScratchConfigs(Anchor, Target, Relay, 53, 45002));
    }

    [Theory]
    [InlineData("[2026-12-04 10:00:00] [NOTICE] [easy-crypt-odoh-target] OK (ODoH) - rtt: 0ms", true)]
    [InlineData("[2026-12-04 10:00:00] [NOTICE] [easy-crypt-odoh-target] OK (ODoH) - rtt: 42ms", true)]
    [InlineData("[2026-12-04 10:00:00] [NOTICE] [easy-crypt-odoh-anchor] OK (DNSCrypt) - rtt: 42ms", false)]
    [InlineData("[2026-12-04 10:00:00] [NOTICE] [other-target] OK (ODoH) - rtt: 42ms", false)]
    [InlineData("[2026-12-04 10:00:00] [NOTICE] [easy-crypt-odoh-target] OK (DoH) - rtt: 42ms", false)]
    [InlineData("[2026-12-04 10:00:00] [NOTICE] [easy-crypt-odoh-target] OK (ODoH) - rtt: 42ms stale", false)]
    [InlineData("[2026-12-04 10:00:00] [ERROR] error: [2026-12-04 10:00:00] [NOTICE] [easy-crypt-odoh-target] OK (ODoH) - rtt: 42ms", false)]
    [InlineData("[2026-12-04 10:00:00] [NOTICE] Anonymizing queries for [easy-crypt-odoh-target] via [easy-crypt-odoh-relay]", false)]
    public void OnlyThePinnedTargetSuccessfulOdohInitializationCanSupplyProtocolProof(string diagnostic, bool expected) =>
        Assert.Equal(expected, EasyCryptOdohProbe.IsSuccessfulTargetInitialization(diagnostic));
}
